package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/pion/turn/v5"
)

func TestChannelDataClassification(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
		want bool
	}{
		{name: "channel data", data: []byte{0x40, 0x01, 0x00, 0x04, 1, 2, 3, 4}, want: true},
		{name: "short channel data", data: []byte{0x40, 0x01}, want: false},
		{name: "binding request", data: []byte{0x00, 0x01, 0x00, 0x00}, want: false},
		{name: "rtp not wrapped in channel data", data: []byte{0x80, 0x60, 0x00, 0x01}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isChannelData(test.data); got != test.want {
				t.Fatalf("isChannelData(%v) = %t, want %t", test.data, got, test.want)
			}
		})
	}
}

func TestDropThreshold(t *testing.T) {
	if !shouldDrop(20, 0) || !shouldDrop(20, 19) || shouldDrop(20, 20) || shouldDrop(0, 0) {
		t.Fatal("20 percent loss threshold does not match the requested boundary")
	}
}

func TestLoopbackAddress(t *testing.T) {
	for _, test := range []struct {
		address string
		want    bool
	}{
		{address: "127.0.0.1:3478", want: true},
		{address: "[::1]:3478", want: true},
		{address: "0.0.0.0:3478", want: false},
		{address: "[::]:3478", want: false},
		{address: "localhost:3478", want: false},
		{address: "127.0.0.1", want: false},
	} {
		t.Run(test.address, func(t *testing.T) {
			if got := isLoopbackAddress(test.address); got != test.want {
				t.Fatalf("isLoopbackAddress(%q) = %t, want %t", test.address, got, test.want)
			}
		})
	}
}

func TestMediaRTPClassification(t *testing.T) {
	media := make([]byte, 16)
	media[0] = 0x80
	media[1] = 96
	if !isMediaRTP(media) {
		t.Fatal("dynamic VP8 payload was not recognized as media RTP")
	}
	media[1] = 0x80 | 127
	if !isMediaRTP(media) {
		t.Fatal("RTP marker bit changed media classification")
	}
	media[1] = 72
	if isMediaRTP(media) {
		t.Fatal("RTCP payload type was classified as media RTP")
	}
	media[1] = 96
	media[0] = 0x40
	if isMediaRTP(media) {
		t.Fatal("non-RTP TURN payload was classified as media RTP")
	}
}

func TestOrbitTurnRestCredentials(t *testing.T) {
	secret := "orbit-call-network-test-secret-with-32-plus-bytes"
	username := fmt.Sprintf("%d:%d", time.Now().Add(10*time.Minute).Unix(), 7)
	handler := authHandler(secret)
	user, key, ok := handler(&turn.RequestAttributes{Username: username, Realm: "orbit-call-test"})
	if !ok || user != username {
		t.Fatal("valid Orbit TURN REST credentials were rejected")
	}
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	password := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	want := turn.GenerateAuthKey(username, "orbit-call-test", password)
	if string(key) != string(want) {
		t.Fatal("TURN key does not match Orbit's REST credential format")
	}
}

func TestOrbitTurnRestCredentialsRejectExpiredOrMalformedUsernames(t *testing.T) {
	handler := authHandler("orbit-call-network-test-secret-with-32-plus-bytes")
	for _, username := range []string{
		fmt.Sprintf("%d:7", time.Now().Add(-time.Minute).Unix()),
		fmt.Sprintf("%d:0", time.Now().Add(time.Minute).Unix()),
		"not-a-rest-username",
	} {
		if _, _, ok := handler(&turn.RequestAttributes{Username: username, Realm: "orbit-call-test"}); ok {
			t.Errorf("authHandler accepted malformed or expired username %q", username)
		}
	}
}
