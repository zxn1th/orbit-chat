package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/turn/v5"
)

type conditions struct {
	lossPercent atomic.Int32
	rttMillis   atomic.Int32
}

type counters struct {
	ingressChannelData atomic.Uint64
	ingressMediaRTP    atomic.Uint64
	ingressDropped     atomic.Uint64
	egressChannelData  atomic.Uint64
	egressWritten      atomic.Uint64
	queueOverflow      atomic.Uint64
	writeErrors        atomic.Uint64
}

type packet struct {
	bytes []byte
	addr  net.Addr
}

type shapedPacketConn struct {
	net.PacketConn
	conditions *conditions
	counts     counters
	queue      chan packet
	done       chan struct{}
	closed     sync.Once
}

func newShapedPacketConn(conn net.PacketConn, config *conditions) *shapedPacketConn {
	shaped := &shapedPacketConn{
		PacketConn: conn,
		conditions: config,
		queue:      make(chan packet, 16384),
		done:       make(chan struct{}),
	}
	go shaped.readLoop()
	return shaped
}

func isChannelData(data []byte) bool {
	return len(data) >= 4 && data[0]&0xc0 == 0x40
}

func shouldDrop(lossPercent int32, roll int) bool {
	return roll >= 0 && roll < int(lossPercent)
}

func isMediaRTP(data []byte) bool {
	if len(data) < 16 || data[0]&0xc0 != 0x80 {
		return false
	}
	payloadType := data[1] & 0x7f
	return payloadType >= 96 && payloadType <= 127
}

func (conn *shapedPacketConn) delayPerRelayLeg() time.Duration {
	// One browser-to-browser round trip crosses the TURN listener four times:
	// ingress and egress for each one-way leg.
	return time.Duration(conn.conditions.rttMillis.Load()) * time.Millisecond / 4
}

func (conn *shapedPacketConn) enqueue(data packet, delay time.Duration) {
	queue := func() {
		select {
		case conn.queue <- data:
		case <-conn.done:
		default:
			conn.counts.queueOverflow.Add(1)
		}
	}
	if delay > 0 {
		time.AfterFunc(delay, queue)
		return
	}
	queue()
}

func (conn *shapedPacketConn) readLoop() {
	buffer := make([]byte, 65535)
	for {
		n, addr, err := conn.PacketConn.ReadFrom(buffer)
		if err != nil {
			return
		}
		data := append([]byte(nil), buffer[:n]...)
		if isChannelData(data) {
			conn.counts.ingressChannelData.Add(1)
			if len(data) >= 4 && isMediaRTP(data[4:]) {
				conn.counts.ingressMediaRTP.Add(1)
				if shouldDrop(conn.conditions.lossPercent.Load(), rand.IntN(100)) {
					conn.counts.ingressDropped.Add(1)
					continue
				}
			}
			conn.enqueue(packet{bytes: data, addr: addr}, conn.delayPerRelayLeg())
			continue
		}
		conn.enqueue(packet{bytes: data, addr: addr}, 0)
	}
}

func (conn *shapedPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	select {
	case data := <-conn.queue:
		return copy(buffer, data.bytes), data.addr, nil
	case <-conn.done:
		return 0, nil, net.ErrClosed
	}
}

func (conn *shapedPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	if !isChannelData(data) {
		return conn.PacketConn.WriteTo(data, addr)
	}
	conn.counts.egressChannelData.Add(1)
	payload := append([]byte(nil), data...)
	target := cloneAddr(addr)
	delay := conn.delayPerRelayLeg()
	if delay == 0 {
		n, err := conn.PacketConn.WriteTo(payload, target)
		if err != nil {
			conn.counts.writeErrors.Add(1)
			return n, err
		}
		conn.counts.egressWritten.Add(1)
		return n, nil
	}
	time.AfterFunc(delay, func() {
		select {
		case <-conn.done:
			return
		default:
		}
		if _, err := conn.PacketConn.WriteTo(payload, target); err != nil {
			conn.counts.writeErrors.Add(1)
			return
		}
		conn.counts.egressWritten.Add(1)
	})
	return len(data), nil
}

func cloneAddr(addr net.Addr) net.Addr {
	if udp, ok := addr.(*net.UDPAddr); ok {
		return &net.UDPAddr{IP: append(net.IP(nil), udp.IP...), Port: udp.Port, Zone: udp.Zone}
	}
	return addr
}

func (conn *shapedPacketConn) Close() error {
	var closeErr error
	conn.closed.Do(func() {
		close(conn.done)
		closeErr = conn.PacketConn.Close()
	})
	return closeErr
}

func authHandler(secret string) turn.AuthHandler {
	return func(request *turn.RequestAttributes) (string, []byte, bool) {
		parts := strings.SplitN(request.Username, ":", 2)
		if len(parts) != 2 {
			return "", nil, false
		}
		expiresAt, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || expiresAt <= time.Now().Unix() {
			return "", nil, false
		}
		userID, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || userID < 1 {
			return "", nil, false
		}
		mac := hmac.New(sha1.New, []byte(secret))
		_, _ = mac.Write([]byte(request.Username))
		password := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		return request.Username, turn.GenerateAuthKey(request.Username, request.Realm, password), true
	}
}

type impairmentRequest struct {
	LossPercent int `json:"lossPercent"`
	RttMillis   int `json:"rttMillis"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func isLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func serveStats(address string, config *conditions, conn *shapedPacketConn) (net.Listener, error) {
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ready": true})
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		rtt := int(config.rttMillis.Load())
		writeJSON(w, http.StatusOK, map[string]any{
			"lossPercent":        config.lossPercent.Load(),
			"rttTargetMs":        rtt,
			"delayPerRelayLegMs": float64(rtt) / 4,
			"ingressChannelData": conn.counts.ingressChannelData.Load(),
			"ingressMediaRtp":    conn.counts.ingressMediaRTP.Load(),
			"ingressDropped":     conn.counts.ingressDropped.Load(),
			"egressChannelData":  conn.counts.egressChannelData.Load(),
			"egressWritten":      conn.counts.egressWritten.Load(),
			"queueOverflow":      conn.counts.queueOverflow.Load(),
			"writeErrors":        conn.counts.writeErrors.Load(),
		})
	})
	mux.HandleFunc("POST /impairment", func(w http.ResponseWriter, request *http.Request) {
		var next impairmentRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, request.Body, 1024)).Decode(&next); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid impairment settings."})
			return
		}
		if next.LossPercent < 0 || next.LossPercent > 60 || next.RttMillis < 0 || next.RttMillis > 1000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Impairment settings are out of range."})
			return
		}
		config.lossPercent.Store(int32(next.LossPercent))
		config.rttMillis.Store(int32(next.RttMillis))
		writeJSON(w, http.StatusOK, map[string]int{"lossPercent": next.LossPercent, "rttMillis": next.RttMillis})
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("stats server: %v", err)
		}
	}()
	return listener, nil
}

func main() {
	listenAddress := flag.String("listen", "127.0.0.1:3478", "Local UDP TURN listener")
	relayIP := flag.String("relay-ip", "127.0.0.1", "Advertised relay address")
	statsAddress := flag.String("stats", "127.0.0.1:3479", "Local HTTP control and stats listener")
	secret := flag.String("secret", "", "Shared secret used by Orbit's TURN REST credentials")
	flag.Parse()
	if len(*secret) < 32 {
		log.Fatal("TURN REST shared secret must contain at least 32 characters")
	}
	if ip := net.ParseIP(*relayIP); ip == nil || !ip.IsLoopback() {
		log.Fatal("This test relay binds to loopback only")
	}
	if !isLoopbackAddress(*listenAddress) || !isLoopbackAddress(*statsAddress) {
		log.Fatal("This test relay binds to loopback only")
	}
	config := &conditions{}
	listener, err := net.ListenPacket("udp4", *listenAddress)
	if err != nil {
		log.Fatalf("Could not bind TURN listener: %v", err)
	}
	shaped := newShapedPacketConn(listener, config)
	statsListener, err := serveStats(*statsAddress, config, shaped)
	if err != nil {
		_ = shaped.Close()
		log.Fatalf("Could not bind local control listener: %v", err)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		Realm:       "orbit-call-test",
		AuthHandler: authHandler(*secret),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: shaped,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP(*relayIP),
				Address:      *relayIP,
			},
		}},
	})
	if err != nil {
		_ = statsListener.Close()
		_ = shaped.Close()
		log.Fatalf("Could not start TURN relay: %v", err)
	}
	fmt.Printf("READY turn=%s stats=%s\n", *listenAddress, *statsAddress)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	signal.Stop(stop)
	if err := server.Close(); err != nil {
		log.Printf("TURN shutdown: %v", err)
	}
	_ = shaped.Close()
	_ = statsListener.Close()
}
