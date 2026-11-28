"""Optional two-client signed-in Orbit voice-call probe using fake devices."""

import json
import re
import sys
import time
import urllib.request

from playwright.sync_api import TimeoutError as PlaywrightTimeoutError, sync_playwright


def wait_for_conversation_key(page, conversation_id, timeout_seconds=30):
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        result = page.evaluate(
            """async conversationId => {
              const response = await fetch(`/api/conversations/${conversationId}/key`, { credentials: 'same-origin' });
              if (!response.ok) return false;
              const data = await response.json();
              return Boolean(data.wrappedKey) && data.wrappedFor.length === 2;
            }""",
            conversation_id,
        )
        if result:
            return
        time.sleep(0.2)
    raise TimeoutError("The encrypted conversation key was not shared with both devices.")


def wait_for_call_status(page, expected, timeout_seconds=30):
    deadline = time.monotonic() + timeout_seconds
    current = ""
    status = page.locator("#call-status")
    while time.monotonic() < deadline:
        try:
            current = status.inner_text(timeout=500)
        except PlaywrightTimeoutError:
            current = ""
        if expected in current:
            return current
        time.sleep(0.1)
    raise TimeoutError(f"Call status never contained {expected!r}; last status was {current!r}.")


def set_call_relay_only(page, enabled):
    control = page.locator("#call-relay-only")
    if control.is_checked() != enabled:
        control.set_checked(enabled)
    if enabled and not control.is_checked():
        raise RuntimeError("Relay-only mode could not be enabled for the impaired TURN call.")


def wait_for_remote_video(page, timeout_seconds=15):
    deadline = time.monotonic() + timeout_seconds
    last_state = {"width": 0, "height": 0}
    while time.monotonic() < deadline:
        last_state = page.locator("#remote-call-video").evaluate(
            "element => ({ width: element.videoWidth, height: element.videoHeight })"
        )
        if last_state["width"] > 0 and last_state["height"] > 0:
            return last_state
        time.sleep(0.1)
    raise TimeoutError(
        f"Remote video did not render a frame: {last_state}; pipeline={inspect_video_pipeline(page)}."
    )


def wait_for_group_remote_video(page, timeout_seconds=15):
    deadline = time.monotonic() + timeout_seconds
    videos = page.locator("#group-call-gallery video.group-call-media")
    last_state = {"width": 0, "height": 0}
    while time.monotonic() < deadline:
        if videos.count():
            last_state = videos.first.evaluate(
                "element => ({ width: element.videoWidth, height: element.videoHeight })"
            )
            if last_state["width"] > 0 and last_state["height"] > 0:
                return last_state
        time.sleep(0.1)
    raise TimeoutError(f"Encrypted group video did not render: {last_state}; pipeline={inspect_video_pipeline(page)}.")


def current_video_sender_track_id(page):
    return page.evaluate(
        """() => {
          const peer = (window.__orbitPeerConnections || []).find(candidate =>
            candidate.connectionState === 'connected' && candidate.getSenders().some(sender => sender.track?.kind === 'video')
          );
          return peer?.getSenders().find(sender => sender.track?.kind === 'video')?.track?.id || null;
        }"""
    )


def current_audio_sender_track_id(page):
    return page.evaluate(
        """() => {
          const peer = (window.__orbitPeerConnections || []).find(candidate =>
            candidate.connectionState === 'connected' && candidate.getSenders().some(sender => sender.track?.kind === 'audio')
          );
          return peer?.getSenders().find(sender => sender.track?.kind === 'audio')?.track?.id || null;
        }"""
    )


def switch_live_call_device(page, selector, kind):
    control = page.locator(selector)
    before_track = current_audio_sender_track_id(page) if kind == "audio" else current_video_sender_track_id(page)
    enabled = control.is_enabled()
    targets_before = page.evaluate(
        "kind => window.__orbitEncodedStreamTargets.filter(target => target.label === `sender:${kind}`).length",
        kind,
    )
    options = control.evaluate("element => [...element.options].map(option => option.value)")
    target = next((value for value in options if value), "")
    if target != control.input_value():
        control.select_option(target)
    else:
        control.dispatch_event("change")
    page.wait_for_function(
        """data => {
          const peer = (window.__orbitPeerConnections || []).find(candidate =>
            candidate.connectionState === 'connected' && candidate.getSenders().some(sender => sender.track?.kind === data.kind)
          );
          const track = peer?.getSenders().find(sender => sender.track?.kind === data.kind)?.track;
          return Boolean(track?.id && track.id !== data.beforeTrack);
        }""",
        arg={"kind": kind, "beforeTrack": before_track},
        timeout=5000,
    )
    after_track = current_audio_sender_track_id(page) if kind == "audio" else current_video_sender_track_id(page)
    targets_after = page.evaluate(
        "kind => window.__orbitEncodedStreamTargets.filter(target => target.label === `sender:${kind}`).length",
        kind,
    )
    return {
        "enabled": enabled,
        "beforeTrack": before_track,
        "afterTrack": after_track,
        "trackReplaced": bool(before_track and after_track and before_track != after_track),
        "encryptedSenderTransformPreserved": targets_before > 0 and targets_after == targets_before,
        "status": page.locator("#call-status").inner_text(),
    }


def current_peer_rtp_stats(page):
    return page.evaluate(
        """async () => {
          const peer = (window.__orbitPeerConnections || []).find(candidate => candidate.connectionState === 'connected');
          if (!peer) return { state: null, inboundAudio: null, inboundVideo: null };
          const reports = [...(await peer.getStats()).values()];
          const pair = reports.find(item => item.type === 'candidate-pair' && item.state === 'succeeded' &&
            (item.selected || item.nominated)) ||
            reports.find(item => item.type === 'candidate-pair' && item.state === 'succeeded') || null;
          const localCandidate = pair && reports.find(item => item.id === pair.localCandidateId);
          const remoteCandidate = pair && reports.find(item => item.id === pair.remoteCandidateId);
          const read = kind => {
            const matching = reports.filter(item =>
              item.type === 'inbound-rtp' && !item.isRemote && (item.kind || item.mediaType) === kind
            );
            if (!matching.length) return null;
            return matching.reduce((total, report) => ({
              packetsReceived: total.packetsReceived + (Number(report.packetsReceived) || 0),
              packetsLost: total.packetsLost + (Number(report.packetsLost) || 0),
              bytesReceived: total.bytesReceived + (Number(report.bytesReceived) || 0),
              framesDecoded: total.framesDecoded + (Number(report.framesDecoded) || 0),
              rtpStreams: total.rtpStreams + 1,
            }), { packetsReceived: 0, packetsLost: 0, bytesReceived: 0, framesDecoded: 0, rtpStreams: 0 });
          };
          return {
            state: peer.connectionState,
            route: pair ? {
              localType: localCandidate?.candidateType || null,
              remoteType: remoteCandidate?.candidateType || null,
              rttMs: Number(pair.currentRoundTripTime || 0) * 1000,
            } : null,
            inboundAudio: read('audio'),
            inboundVideo: read('video'),
          };
        }"""
    )


def set_turn_impairment(control_url, loss_percent, rtt_millis):
    if not control_url:
        return None
    request = urllib.request.Request(
        f"{control_url.rstrip('/')}/impairment",
        data=json.dumps({"lossPercent": loss_percent, "rttMillis": rtt_millis}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def read_turn_stats(control_url):
    if not control_url:
        return None
    with urllib.request.urlopen(f"{control_url.rstrip('/')}/stats", timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def current_video_sender_profile(page):
    return page.evaluate(
        """() => {
          const peer = (window.__orbitPeerConnections || []).find(candidate => candidate.connectionState === 'connected');
          const transceiver = peer?.getTransceivers().find(item =>
            item.sender?.track?.kind === 'video' || item.receiver?.track?.kind === 'video'
          );
          if (!transceiver) return null;
          const sender = transceiver.sender;
          const encoding = sender.getParameters().encodings?.[0] || {};
          return {
            trackAttached: Boolean(sender.track),
            trackEnabled: sender.track?.enabled ?? null,
            maxBitrate: encoding.maxBitrate ?? null,
            maxFramerate: encoding.maxFramerate ?? null,
            scaleResolutionDownBy: encoding.scaleResolutionDownBy ?? null,
          };
        }"""
    )


def call_quality_score(label):
    match = re.search(r"Quality\s+(\d)/4", label or "", re.IGNORECASE)
    return int(match.group(1)) if match else 0


def inspect_video_pipeline(page):
    return page.evaluate(
        """async () => {
          const video = document.querySelector('#remote-call-video');
          const localVideo = document.querySelector('#local-call-video');
          const peers = await Promise.all((window.__orbitPeerConnections || []).map(async pc => {
            const reports = [...(await pc.getStats()).values()];
            return {
              state: pc.connectionState,
              iceState: pc.iceConnectionState,
              senders: pc.getSenders().map(sender => ({
                kind: sender.track?.kind || null,
                readyState: sender.track?.readyState || null,
                enabled: sender.track?.enabled ?? null,
              })),
              receivers: pc.getReceivers().map(receiver => ({
                kind: receiver.track?.kind || null,
                trackId: receiver.track?.id || null,
                readyState: receiver.track?.readyState || null,
                muted: receiver.track?.muted ?? null,
              })),
              transceivers: pc.getTransceivers().map(transceiver => ({
                mid: transceiver.mid,
                direction: transceiver.direction,
                currentDirection: transceiver.currentDirection,
                senderKind: transceiver.sender?.track?.kind || null,
                senderTrackId: transceiver.sender?.track?.id || null,
                receiverKind: transceiver.receiver?.track?.kind || null,
                receiverTrackId: transceiver.receiver?.track?.id || null,
              })),
              rtp: reports.filter(report => ['outbound-rtp', 'inbound-rtp'].includes(report.type))
                .map(report => ({
                  type: report.type,
                  kind: report.kind || report.mediaType || null,
                  framesEncoded: report.framesEncoded ?? null,
                  framesDecoded: report.framesDecoded ?? null,
                  framesReceived: report.framesReceived ?? null,
                  bytesSent: report.bytesSent ?? null,
                  bytesReceived: report.bytesReceived ?? null,
                  packetsLost: report.packetsLost ?? null,
                })),
              codecs: reports.filter(report => report.type === 'codec').map(report => report.mimeType),
            };
          }));
          return {
            video: {
              className: video?.className || null,
              width: video?.videoWidth || 0,
              height: video?.videoHeight || 0,
              readyState: video?.readyState || 0,
              paused: video?.paused ?? true,
              tracks: video?.srcObject?.getTracks().map(track => ({
                kind: track.kind,
                readyState: track.readyState,
                enabled: track.enabled,
                muted: track.muted,
              })) || [],
            },
            localVideo: {
              className: localVideo?.className || null,
              width: localVideo?.videoWidth || 0,
              height: localVideo?.videoHeight || 0,
              tracks: localVideo?.srcObject?.getTracks().map(track => ({
                kind: track.kind,
                readyState: track.readyState,
                enabled: track.enabled,
                muted: track.muted,
              })) || [],
            },
            mediaRequests: window.__orbitMediaRequests || [],
            encodedStreams: window.__orbitEncodedStreams || [],
            encodedStreamTargets: (window.__orbitEncodedStreamTargets || []).map(target => ({
              ...target,
              currentTrackId: target.endpoint?.track?.id || null,
            })),
            transformStats: window.__orbitTransformStats || {},
            trackEvents: window.__orbitTrackEvents || [],
            call: state?.call ? {
              role: state.call.role,
              mode: state.call.mode,
              lifecycle: state.call.lifecycle,
              peerId: state.call.peer?.id || null,
              localUserId: state.me?.id || null,
            } : null,
            peers,
          };
        }"""
    )


def main():
    payload = json.load(sys.stdin)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel="chrome",
            headless=True,
            args=[
                "--autoplay-policy=no-user-gesture-required",
                "--disable-background-timer-throttling",
                "--disable-renderer-backgrounding",
                "--disable-backgrounding-occluded-windows",
                "--use-fake-device-for-media-stream",
                "--use-fake-ui-for-media-stream",
            ],
        )
        pages = []
        cdp_sessions = []
        errors = []
        try:
            for username in [payload["bobUsername"], payload["aliceUsername"]]:
                context = browser.new_context()
                context.grant_permissions(["microphone", "camera"], origin=payload["appUrl"])
                page = context.new_page()
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.add_init_script(
                    """(() => {
                      const NativePeerConnection = window.RTCPeerConnection;
                      window.__orbitPeerConnections = [];
                      window.__orbitTrackEvents = [];
                      window.__orbitMediaRequests = [];
                      window.__orbitMediaStreams = [];
                      window.__orbitScreenShareRequests = [];
                      window.__orbitScreenShareStreams = [];
                      window.__orbitEncodedStreamTargets = [];
                      window.__orbitEncodedStreams = [];
                      window.__orbitTransformStats = {};
                      const containsOrbitEnvelope = data => {
                        if (!data) return false;
                        const bytes = new Uint8Array(data);
                        return [0, 3, 10].some(offset =>
                          bytes.slice(offset, offset + 4).join(',') === '79,82,66,49'
                        );
                      };
                      const nativeGetUserMedia = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
                      navigator.mediaDevices.getUserMedia = async constraints => {
                        const stream = await nativeGetUserMedia(constraints);
                        window.__orbitMediaStreams.push(stream);
                        window.__orbitMediaRequests.push({
                          constraints,
                          tracks: stream.getTracks().map(track => ({
                            kind: track.kind,
                            readyState: track.readyState,
                            enabled: track.enabled,
                          })),
                        });
                        return stream;
                      };
                      Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
                        configurable: true,
                        value: async constraints => {
                          window.__orbitScreenShareRequests.push(constraints);
                          const stream = await nativeGetUserMedia({ audio: true, video: true });
                          window.__orbitMediaStreams.push(stream);
                          window.__orbitScreenShareStreams.push(stream);
                          return stream;
                        },
                      });
                      const wrapEncodedStreams = (prototype, role) => {
                        const original = prototype?.createEncodedStreams;
                        if (typeof original !== 'function') return;
                        prototype.createEncodedStreams = function(...args) {
                          const peers = window.__orbitPeerConnections || [];
                          const peerIndex = peers.findIndex(peer =>
                            (role === 'sender' ? peer.getSenders() : peer.getReceivers()).includes(this)
                          );
                          const peer = peers[peerIndex];
                          const transceiver = peer?.getTransceivers().find(item =>
                            (role === 'sender' ? item.sender : item.receiver) === this
                          );
                          const label = `${role}:${this.track?.kind || transceiver?.receiver?.track?.kind || 'unknown'}`;
                          const target = {
                            label,
                            trackId: this.track?.id || null,
                            peerIndex: peerIndex >= 0 ? peerIndex : null,
                            transceiverMid: transceiver?.mid ?? null,
                            currentDirection: transceiver?.currentDirection ?? null,
                          };
                          Object.defineProperty(target, 'endpoint', { value: this });
                          window.__orbitEncodedStreamTargets.push(target);
                          window.__orbitStreamTarget = target;
                          window.__orbitStreamLabel = label;
                          window.__orbitEncodedStreams.push(label);
                          return original.apply(this, args);
                        };
                      };
                      wrapEncodedStreams(window.RTCRtpSender?.prototype, 'sender');
                      wrapEncodedStreams(window.RTCRtpReceiver?.prototype, 'receiver');
                      const NativeTransformStream = window.TransformStream;
                      window.TransformStream = new Proxy(NativeTransformStream, {
                        construct(target, args, newTarget) {
                          const label = window.__orbitStreamLabel;
                          const transformer = args[0];
                          if (label && typeof transformer?.transform === 'function') {
                            const record = window.__orbitTransformStats[label] || {
                              framesIn: 0,
                              framesOut: 0,
                              bytesIn: 0,
                              bytesOut: 0,
                              firstBytesIn: null,
                              firstBytesOut: null,
                              envelopeSeenIn: false,
                              envelopeSeenOut: false,
                              errors: 0,
                              attachedTargets: [],
                            };
                            record.attachedTargets ||= [];
                            if (window.__orbitStreamTarget) record.attachedTargets.push(window.__orbitStreamTarget);
                            window.__orbitTransformStats[label] = record;
                            const transform = transformer.transform;
                            transformer.transform = async function(frame, controller) {
                              record.framesIn += 1;
                              record.bytesIn += frame?.data?.byteLength || 0;
                                      if (label.startsWith('receiver:') && containsOrbitEnvelope(frame?.data))
                                record.envelopeSeenIn = true;
                              if (record.firstBytesIn === null && frame?.data)
                                record.firstBytesIn = [...new Uint8Array(frame.data).slice(0, 20)];
                              const tappedController = new Proxy(controller, {
                                get(targetController, property) {
                                  if (property === 'enqueue') {
                                    return chunk => {
                                      record.framesOut += 1;
                                      record.bytesOut += chunk?.data?.byteLength || 0;
                                      if (label.startsWith('sender:') && containsOrbitEnvelope(chunk?.data))
                                        record.envelopeSeenOut = true;
                                      if (record.firstBytesOut === null && chunk?.data)
                                        record.firstBytesOut = [...new Uint8Array(chunk.data).slice(0, 20)];
                                      return targetController.enqueue(chunk);
                                    };
                                  }
                                  const value = targetController[property];
                                  return typeof value === 'function' ? value.bind(targetController) : value;
                                },
                              });
                              try {
                                return await transform.call(this, frame, tappedController);
                              } catch (error) {
                                record.errors += 1;
                                throw error;
                              }
                            };
                          }
                          return Reflect.construct(target, args, newTarget);
                        },
                      });
                      window.RTCPeerConnection = new Proxy(NativePeerConnection, {
                        construct(target, args, newTarget) {
                          const peer = Reflect.construct(target, args, newTarget);
                          window.__orbitPeerConnections.push(peer);
                          peer.addEventListener('track', event => {
                            const transceiver = peer.getTransceivers().find(item => item.receiver === event.receiver);
                            window.__orbitTrackEvents.push({
                              kind: event.track.kind,
                              trackId: event.track.id,
                              receiverTrackId: event.receiver.track?.id || null,
                              receiverIndex: peer.getReceivers().indexOf(event.receiver),
                              transceiverMid: transceiver?.mid ?? null,
                              currentDirection: transceiver?.currentDirection ?? null,
                              readyState: event.track.readyState,
                              muted: event.track.muted,
                            });
                          });
                          return peer;
                        },
                      });
                    })();"""
                )
                pages.append((context, page))
                page.goto(
                    f'{payload["appUrl"]}/?openConversation={payload["conversationId"]}',
                    wait_until="domcontentloaded",
                )
                page.locator('#auth-form input[name="username"]').fill(username)
                page.locator('#auth-form input[name="password"]').fill(payload["password"])
                page.locator("#auth-submit").click()
                page.locator("#app-screen").wait_for(state="visible", timeout=20000)
                page.locator("#auth-screen").wait_for(state="hidden", timeout=20000)
                page.locator(
                    f'#conversation-list button[data-conversation="{payload["conversationId"]}"]'
                ).wait_for(
                    state="visible", timeout=30000
                )

            alice_page = pages[1][1]
            alice_page.set_viewport_size({"width": 360, "height": 780})
            alice_page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
            mobile_navigation = alice_page.evaluate(
                """() => ({
                  appVisible: !document.querySelector('#app-screen').classList.contains('hidden'),
                  railDisplay: getComputedStyle(document.querySelector('.sidebar')).display,
                  bottomBarDisplay: getComputedStyle(document.querySelector('.mobile-bottom-nav')).display,
                  noHorizontalOverflow: document.documentElement.scrollWidth <= innerWidth,
                })"""
            )
            alice_page.set_viewport_size({"width": 1440, "height": 900})
            alice_page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
            desktop_navigation = alice_page.evaluate(
                """() => ({
                  appVisible: !document.querySelector('#app-screen').classList.contains('hidden'),
                  railDisplay: getComputedStyle(document.querySelector('.sidebar')).display,
                  bottomBarDisplay: getComputedStyle(document.querySelector('.mobile-bottom-nav')).display,
                  noHorizontalOverflow: document.documentElement.scrollWidth <= innerWidth,
                })"""
            )
            alice_page.set_viewport_size({"width": 1280, "height": 720})
            alice_page.evaluate("() => new Promise(resolve => requestAnimationFrame(resolve))")
            responsive_navigation = {"mobile": mobile_navigation, "desktop": desktop_navigation}

            for _, page in pages:
                wait_for_conversation_key(page, payload["conversationId"])
                conversation = page.locator(
                    f'#conversation-list button[data-conversation="{payload["conversationId"]}"]'
                )
                conversation.click()
                page.locator("#audio-call").wait_for(state="visible", timeout=10000)

            for _, page in pages:
                page.evaluate(
                    """() => {
                      window.__orbitCallKeyDiagnostics = [];
                      const original = window.OrbitCallMedia.deriveCallMediaRoot;
                      window.OrbitCallMedia.deriveCallMediaRoot = async (...args) => {
                        const shape = {
                          conversationKeyIsBytes: args[0] instanceof Uint8Array,
                          conversationKeyLength: args[0]?.length ?? null,
                          callSecretIsBytes: args[1] instanceof Uint8Array,
                          callSecretLength: args[1]?.length ?? null,
                          conversationId: args[2],
                          conversationEpoch: args[3],
                          callId: args[4],
                          callEpoch: args[5],
                        };
                        try {
                          return await original(...args);
                        } catch (error) {
                          window.__orbitCallKeyDiagnostics.push({ ...shape, error: error.message });
                          throw error;
                        }
                      };
                    }"""
                )

            bob_page = pages[0][1]
            alice_page = pages[1][1]
            alice_page.locator("#audio-call").click()
            relay_only_enabled = bool(payload.get("relayOnly"))
            set_call_relay_only(alice_page, relay_only_enabled)
            alice_page.locator("#call-device-check").click()
            wait_for_call_status(alice_page, "Devices ready", timeout_seconds=15)
            alice_page.locator("#start-outgoing-call").click()
            bob_page.locator("#call-dialog").wait_for(state="visible", timeout=20000)
            wait_for_call_status(bob_page, "Incoming encrypted voice call", timeout_seconds=5)
            set_call_relay_only(bob_page, relay_only_enabled)
            bob_page.locator("#accept-call").click()
            for page in [alice_page, bob_page]:
                wait_for_call_status(page, "End-to-end encrypted")
            states = [page.locator("#call-status").inner_text(timeout=3000) for page in [alice_page, bob_page]]

            alice_page.locator("#call-close").focus()
            alice_page.keyboard.press("Enter")
            alice_page.locator("#call-dialog").wait_for(state="hidden", timeout=5000)
            alice_page.locator("#mini-call-bar").wait_for(state="visible", timeout=5000)
            minimized_call = alice_page.evaluate(
                """() => {
                  const call = state.call;
                  const peer = (window.__orbitPeerConnections || []).find(candidate =>
                    candidate.connectionState === 'connected'
                  );
                  const track = peer?.getSenders().find(sender => sender.track?.kind === 'audio')?.track;
                  return {
                    callId: call?.id || null,
                    lifecycle: call?.lifecycle || null,
                    status: document.querySelector('#mini-call-status')?.textContent || '',
                    restoreLabel: document.querySelector('#restore-call')?.getAttribute('aria-label') || '',
                    trackId: track?.id || null,
                    trackReadyState: track?.readyState || null,
                  };
                }"""
            )

            def mini_call_geometry(page):
                return page.evaluate(
                    """() => {
                      const rect = selector => {
                        const element = document.querySelector(selector);
                        if (!element || !element.getClientRects().length) return null;
                        const { x, y, width, height, top, right, bottom, left } = element.getBoundingClientRect();
                        return { x, y, width, height, top, right, bottom, left };
                      };
                      const intersects = (first, second) => Boolean(first && second &&
                        first.left < second.right && first.right > second.left &&
                        first.top < second.bottom && first.bottom > second.top);
                      const bar = rect('#mini-call-bar');
                      const nav = rect('.mobile-bottom-nav');
                      const header = rect('.chat-header');
                      const composer = rect('.composer');
                      const mainButton = rect('#restore-call');
                      const endButton = rect('#mini-call-end');
                      return {
                        viewport: { width: innerWidth, height: innerHeight },
                        bar,
                        nav,
                        header,
                        composer,
                        intersectsNav: intersects(bar, nav),
                        intersectsHeader: intersects(bar, header),
                        intersectsComposer: intersects(bar, composer),
                        controlsAtLeast44px: Boolean(mainButton && endButton && mainButton.height >= 44 && endButton.height >= 44),
                        noHorizontalOverflow: document.documentElement.scrollWidth <= innerWidth,
                        chatOpen: document.querySelector('#app-screen').classList.contains('chat-open'),
                      };
                    }"""
                )

            alice_page.set_viewport_size({"width": 360, "height": 780})
            alice_page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
            mini_call_mobile_chat = mini_call_geometry(alice_page)
            alice_page.locator("#mobile-back").click()
            alice_page.wait_for_function(
                "() => !document.querySelector('#app-screen').classList.contains('chat-open')",
                timeout=5000,
            )
            mini_call_mobile_list = mini_call_geometry(alice_page)
            group_id = int(payload["groupConversationId"])
            alice_page.locator(f'#conversation-list button[data-conversation="{group_id}"]').click()
            alice_page.wait_for_function(
                "conversationId => Number(state.activeId) === Number(conversationId)",
                arg=group_id,
                timeout=10000,
            )
            alice_page.locator("#mobile-back").click()
            alice_page.locator(f'#conversation-list button[data-conversation="{payload["conversationId"]}"]').click()
            alice_page.wait_for_function(
                "conversationId => Number(state.activeId) === Number(conversationId)",
                arg=int(payload["conversationId"]),
                timeout=10000,
            )
            call_after_browsing = alice_page.evaluate(
                """originalCall => {
                  const call = state.call;
                  const peer = (window.__orbitPeerConnections || []).find(candidate =>
                    candidate.connectionState === 'connected'
                  );
                  const track = peer?.getSenders().find(sender => sender.track?.kind === 'audio')?.track;
                  return {
                    sameCall: Boolean(call && call.id === originalCall.callId),
                    lifecycle: call?.lifecycle || null,
                    sameLiveTrack: Boolean(track && track.id === originalCall.trackId && track.readyState === 'live'),
                    activeConversation: Number(state.activeId),
                  };
                }""",
                minimized_call,
            )

            alice_page.set_viewport_size({"width": 1440, "height": 900})
            alice_page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
            mini_call_desktop = mini_call_geometry(alice_page)
            alice_page.locator("#restore-call").focus()
            alice_page.keyboard.press("Enter")
            alice_page.locator("#call-dialog").wait_for(state="visible", timeout=5000)
            alice_page.locator("#mini-call-bar").wait_for(state="hidden", timeout=5000)
            keyboard_restored_call = alice_page.evaluate(
                """originalCall => ({
                  sameCall: Boolean(state.call && state.call.id === originalCall.callId),
                  lifecycle: state.call?.lifecycle || null,
                  dialogOpen: document.querySelector('#call-dialog').open,
                  miniBarHidden: document.querySelector('#mini-call-bar').classList.contains('hidden'),
                })""",
                minimized_call,
            )
            alice_page.locator("#end-call").click()
            for page in [alice_page, bob_page]:
                page.locator("#call-dialog").wait_for(state="hidden", timeout=10000)

            alice_page.locator("#video-call").click()
            set_call_relay_only(alice_page, relay_only_enabled)
            alice_page.locator("#call-hd-video").check()
            alice_page.locator("#call-device-check").click()
            wait_for_call_status(alice_page, "Devices ready", timeout_seconds=15)
            hd_video_capture_requested = alice_page.evaluate(
                """() => window.__orbitMediaRequests.some(({ constraints }) =>
                  constraints?.video?.width?.ideal === 1280 && constraints?.video?.height?.ideal === 720
                )"""
            )
            video_setup_label = alice_page.locator("#start-outgoing-call").inner_text()
            alice_page.locator("#start-outgoing-call").click()
            bob_page.locator("#call-dialog").wait_for(state="visible", timeout=20000)
            wait_for_call_status(bob_page, "Incoming encrypted video call", timeout_seconds=5)
            set_call_relay_only(bob_page, relay_only_enabled)
            bob_page.locator("#accept-call").click()
            video_states = [
                wait_for_call_status(page, "End-to-end encrypted")
                for page in [alice_page, bob_page]
            ]
            video_sizes = [wait_for_remote_video(page) for page in [alice_page, bob_page]]
            live_device_switches = {
                "oneToOneMicrophone": switch_live_call_device(
                    alice_page, "#call-microphone", "audio"
                ),
                "oneToOneCamera": switch_live_call_device(
                    alice_page, "#call-camera", "video"
                ),
            }
            quality_deadline = time.monotonic() + 5
            baseline_quality = [page.locator("#call-quality-status").inner_text() for page in [alice_page, bob_page]]
            while time.monotonic() < quality_deadline and not all(
                call_quality_score(status) for status in baseline_quality
            ):
                time.sleep(0.1)
                baseline_quality = [
                    page.locator("#call-quality-status").inner_text() for page in [alice_page, bob_page]
                ]
            turn_control_url = payload.get("turnControlUrl")
            if turn_control_url:
                turn_baseline = read_turn_stats(turn_control_url)
                condition_command_responses = set_turn_impairment(turn_control_url, 0, 0)
            else:
                turn_baseline = None
                condition_command_responses = []
            network_sessions = []
            if not turn_control_url:
                for context, page in pages:
                    cdp = context.new_cdp_session(page)
                    cdp.send("Network.enable")
                    network_sessions.append(cdp)
                    cdp_sessions.append(cdp)
            baseline_network_stats = [current_peer_rtp_stats(page) for page in [alice_page, bob_page]]
            baseline_video_profiles = [current_video_sender_profile(page) for page in [alice_page, bob_page]]
            if turn_control_url:
                condition_command_responses = set_turn_impairment(turn_control_url, 20, 300)
            else:
                loss_conditions = {
                    "offline": False,
                    "latency": 300,
                    "downloadThroughput": -1,
                    "uploadThroughput": -1,
                    "packetLoss": 20,
                    "packetQueueLength": 0,
                    "packetReordering": False,
                }
                for cdp in network_sessions:
                    condition_command_responses.append(cdp.send("Network.emulateNetworkConditions", loss_conditions))
            impairment_duration_seconds = 15
            time.sleep(impairment_duration_seconds)
            impaired_network_stats = [current_peer_rtp_stats(page) for page in [alice_page, bob_page]]
            turn_impaired = read_turn_stats(turn_control_url) if turn_control_url else None
            impaired_quality = [page.locator("#call-quality-status").inner_text() for page in [alice_page, bob_page]]
            impaired_video_profiles = [current_video_sender_profile(page) for page in [alice_page, bob_page]]
            audio_only_after_impairment = [
                "audio only" in status.lower()
                for status in [page.locator("#call-quality-status").inner_text() for page in [alice_page, bob_page]]
            ]
            rtp_loss_by_client = [
                any(
                    before.get(track) and after.get(track)
                    and after[track]["packetsLost"] > before[track]["packetsLost"]
                    for track in ["inboundAudio", "inboundVideo"]
                )
                for before, after in zip(baseline_network_stats, impaired_network_stats, strict=True)
            ]
            rtp_loss_observed = all(rtp_loss_by_client)
            relay_media_drops = (
                int(turn_impaired.get("ingressDropped", 0)) - int((turn_baseline or {}).get("ingressDropped", 0))
                if turn_impaired else None
            )
            relay_media_packets = (
                int(turn_impaired.get("ingressMediaRtp", 0)) - int((turn_baseline or {}).get("ingressMediaRtp", 0))
                if turn_impaired else None
            )
            relay_loss_percent = (
                round(100 * relay_media_drops / relay_media_packets, 2)
                if relay_media_packets and relay_media_drops is not None else None
            )
            network_loss_observed = rtp_loss_observed and (
                relay_media_drops is None or relay_media_drops > 0
            )
            relay_routes_used = all(
                stats.get("route", {}).get("localType") == "relay"
                and stats.get("route", {}).get("remoteType") == "relay"
                for stats in baseline_network_stats
            ) if turn_control_url else None
            network_call_stayed_active = all(
                page.locator("#call-dialog").is_visible()
                and stats["state"] == "connected"
                for page, stats in zip([alice_page, bob_page], impaired_network_stats, strict=True)
            )
            network_quality_degraded = all(
                call_quality_score(impaired) < call_quality_score(baseline)
                for baseline, impaired in zip(baseline_quality, impaired_quality, strict=True)
            )
            video_adapted = all(
                audio_only or (
                    baseline is not None
                    and impaired is not None
                    and (
                        (baseline.get("maxBitrate") is not None and impaired.get("maxBitrate") is not None
                         and impaired["maxBitrate"] < baseline["maxBitrate"])
                        or (baseline.get("maxFramerate") is not None and impaired.get("maxFramerate") is not None
                            and impaired["maxFramerate"] < baseline["maxFramerate"])
                        or (baseline.get("scaleResolutionDownBy") is not None
                            and impaired.get("scaleResolutionDownBy") is not None
                            and impaired["scaleResolutionDownBy"] > baseline["scaleResolutionDownBy"])
                    )
                )
                for baseline, impaired, audio_only in zip(
                    baseline_video_profiles, impaired_video_profiles, audio_only_after_impairment, strict=True
                )
            )
            if turn_control_url:
                set_turn_impairment(turn_control_url, 0, 0)
            else:
                for cdp in network_sessions:
                    cdp.send(
                        "Network.emulateNetworkConditions",
                        {
                            "offline": False,
                            "latency": 0,
                            "downloadThroughput": -1,
                            "uploadThroughput": -1,
                            "packetLoss": 0,
                            "packetQueueLength": 0,
                            "packetReordering": False,
                        },
                    )
            recovery_deadline = time.monotonic() + 25
            network_recovered = False
            network_recovery_seconds = None
            recovered_quality = []
            turn_recovered = None
            while time.monotonic() < recovery_deadline:
                current_stats = [current_peer_rtp_stats(page) for page in [alice_page, bob_page]]
                recovered_quality = [page.locator("#call-quality-status").inner_text() for page in [alice_page, bob_page]]
                media_resumed = all(
                    current.get("state") == "connected"
                    and current.get("inboundAudio")
                    and current["inboundAudio"]["bytesReceived"] > impaired.get("inboundAudio", {}).get("bytesReceived", 0)
                    and current.get("inboundVideo")
                    and current["inboundVideo"]["framesDecoded"] > impaired.get("inboundVideo", {}).get("framesDecoded", 0)
                    for current, impaired in zip(current_stats, impaired_network_stats, strict=True)
                )
                quality_recovered = all(
                    call_quality_score(quality) >= call_quality_score(baseline)
                    for quality, baseline in zip(recovered_quality, baseline_quality, strict=True)
                )
                if media_resumed and quality_recovered:
                    network_recovered = True
                    network_recovery_seconds = round(25 - max(0, recovery_deadline - time.monotonic()), 1)
                    turn_recovered = read_turn_stats(turn_control_url) if turn_control_url else None
                    break
                time.sleep(1)
            camera = alice_page.locator("#toggle-call-camera")
            camera.click()
            camera.wait_for(state="visible")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and camera.get_attribute("aria-pressed") != "true":
                time.sleep(0.1)
            camera_toggle_worked = (
                camera.get_attribute("aria-pressed") == "true"
                and camera.locator("span").last.inner_text() == "Turn camera on"
            )
            camera.click()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and camera.get_attribute("aria-pressed") != "false":
                time.sleep(0.1)
            camera_track_before_share = current_video_sender_track_id(alice_page)
            sender_targets_before_share = alice_page.evaluate("() => window.__orbitEncodedStreamTargets.length")
            bob_page.wait_for_function(
                """() => {
                  const peers = window.__orbitPeerConnections || [];
                  const peerIndex = peers.findLastIndex(peer => peer.connectionState === 'connected');
                  return peerIndex >= 0 && window.__orbitEncodedStreamTargets.filter(target =>
                    target.peerIndex === peerIndex && target.label === 'receiver:audio').length >= 2;
                }""",
                timeout=5000,
            )
            receiver_peer_index = bob_page.evaluate(
                "() => (window.__orbitPeerConnections || []).findLastIndex(peer => peer.connectionState === 'connected')"
            )
            receiver_audio_targets_before_share = bob_page.evaluate(
                "peerIndex => window.__orbitEncodedStreamTargets.filter(target => target.peerIndex === peerIndex && target.label === 'receiver:audio').length",
                receiver_peer_index,
            )
            screen_share = alice_page.locator("#share-call-screen")
            screen_share.click()
            screen_share_audio_status = alice_page.locator("#call-status").inner_text()
            deadline = time.monotonic() + 10
            screen_track_id = current_video_sender_track_id(alice_page)
            while time.monotonic() < deadline and (
                screen_share.get_attribute("aria-pressed") != "true"
                or screen_track_id == camera_track_before_share
            ):
                time.sleep(0.1)
                screen_track_id = current_video_sender_track_id(alice_page)
            screen_share_pressed_during = screen_share.get_attribute("aria-pressed")
            screen_share_status_during = alice_page.locator("#call-status").inner_text()
            screen_share_request_count = alice_page.evaluate("window.__orbitScreenShareRequests.length")
            screen_share_started = (
                screen_share_pressed_during == "true"
                and screen_share_request_count == 1
                and screen_track_id
                and screen_track_id != camera_track_before_share
            )
            camera_selector_disabled_during_share = alice_page.locator("#call-camera").is_disabled()
            alice_page.wait_for_function(
                """beforeCount => {
                  const stream = window.__orbitScreenShareStreams.at(-1);
                  const trackId = stream?.getAudioTracks()[0]?.id;
                  return Boolean(trackId) && window.__orbitEncodedStreamTargets
                    .slice(0, beforeCount)
                    .some(target => target.label === 'sender:audio' && target.endpoint?.track?.id === trackId);
                }""",
                arg=sender_targets_before_share,
                timeout=5000,
            )
            screen_share_audio = alice_page.evaluate(
                """beforeCount => {
                  const stream = window.__orbitScreenShareStreams.at(-1);
                  const track = stream?.getAudioTracks()[0];
                  const senderTargets = window.__orbitEncodedStreamTargets.slice(0, beforeCount);
                  const stats = window.__orbitTransformStats['sender:audio'] || {};
                  return {
                    audioRequested: window.__orbitScreenShareRequests.at(-1)?.audio === true,
                    audioTrackCaptured: Boolean(track && track.readyState === 'live'),
                    encryptedSenderAttached: Boolean(track && senderTargets.some(target =>
                      target.label === 'sender:audio' && target.endpoint?.track?.id === track.id)),
                    audioEnvelopeObserved: Boolean(stats.envelopeSeenOut),
                    status: document.querySelector('#call-status').textContent,
                  };
                }""",
                sender_targets_before_share,
            )
            screen_share_audio["receiverEncryptedTransformAttached"] = bob_page.evaluate(
                """args => window.__orbitEncodedStreamTargets.filter(target =>
                  target.peerIndex === args.peerIndex && target.label === 'receiver:audio').length >= args.beforeCount""",
                {"peerIndex": receiver_peer_index, "beforeCount": receiver_audio_targets_before_share},
            )
            screen_share_audio["status"] = screen_share_audio_status
            alice_page.locator("#call-dialog .call-stage.is-presenting-local").wait_for(
                state="visible", timeout=5000
            )
            bob_page.locator("#call-dialog .call-stage.is-presenting-remote").wait_for(
                state="visible", timeout=5000
            )
            presenter_layout_worked = alice_page.evaluate(
                """() => document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-local')"""
            ) and bob_page.evaluate(
                """() => document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-remote')"""
            )
            screen_video_sizes = [wait_for_remote_video(page, timeout_seconds=10) for page in [alice_page, bob_page]]
            screen_share.click()
            deadline = time.monotonic() + 5
            restored_track_id = current_video_sender_track_id(alice_page)
            while time.monotonic() < deadline and (
                screen_share.get_attribute("aria-pressed") != "false"
                or restored_track_id != camera_track_before_share
            ):
                time.sleep(0.1)
                restored_track_id = current_video_sender_track_id(alice_page)
            bob_page.wait_for_function(
                "() => !document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-remote')",
                timeout=5000,
            )
            screen_share_stopped = (
                screen_share.get_attribute("aria-pressed") == "false"
                and restored_track_id == camera_track_before_share
                and not alice_page.evaluate(
                    """() => document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-local')"""
                )
                and not bob_page.evaluate(
                    """() => document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-remote')"""
                )
            )
            camera_selector_restored_after_share = alice_page.locator("#call-camera").is_enabled()
            video_encryption_observed = [
                page.evaluate(
                    """() => {
                      const stats = window.__orbitTransformStats || {};
                      const sender = stats['sender:video'] || {};
                      const receiver = stats['receiver:video'] || {};
                      return {
                        passed: sender.framesIn > 0 && sender.envelopeSeenOut &&
                          receiver.framesIn > 0 && receiver.envelopeSeenIn,
                        senderFrames: sender.framesIn || 0,
                        senderEnvelopeObserved: Boolean(sender.envelopeSeenOut),
                        receiverFrames: receiver.framesIn || 0,
                        receiverEnvelopeObserved: Boolean(receiver.envelopeSeenIn),
                      };
                    }"""
                )
                for page in [alice_page, bob_page]
            ]
            alice_page.locator("#end-call").click()
            for page in [alice_page, bob_page]:
                page.locator("#call-dialog").wait_for(state="hidden", timeout=10000)

            group_id = int(payload["groupConversationId"])
            for _, page in pages:
                group = page.locator(f'#conversation-list button[data-conversation="{group_id}"]')
                group.wait_for(state="visible", timeout=15000)
                group.click()
                page.locator("#group-video-call").wait_for(state="visible", timeout=10000)
            wait_for_conversation_key(alice_page, group_id)
            wait_for_conversation_key(bob_page, group_id)
            alice_page.locator("#group-video-call").click()
            alice_page.locator("#call-dialog").wait_for(state="visible", timeout=10000)
            alice_page.locator("#call-device-check").click()
            wait_for_call_status(alice_page, "Devices ready", timeout_seconds=15)
            group_video_setup_label = alice_page.locator("#start-outgoing-call").inner_text()
            alice_page.locator("#start-outgoing-call").click()
            bob_page.locator("#call-dialog").wait_for(state="visible", timeout=20000)
            wait_for_call_status(bob_page, "encrypted group video call", timeout_seconds=10)
            bob_page.locator("#call-device-check").click()
            wait_for_call_status(bob_page, "Devices ready", timeout_seconds=15)
            bob_page.locator("#accept-call").click()
            bob_page.locator("#call-waiting-actions").wait_for(state="visible", timeout=20000)
            group_waiting_status = bob_page.locator("#call-waiting-status").inner_text()
            alice_admit_button = alice_page.locator('#call-lobby-requests button[aria-label^="Admit "]')
            alice_admit_button.wait_for(state="visible", timeout=20000)
            alice_admit_button.click()
            bob_page.locator("#join-admitted-group-call").wait_for(state="visible", timeout=15000)
            group_admission_approved = "approved" in bob_page.locator("#call-waiting-status").inner_text().lower()
            bob_page.locator("#join-admitted-group-call").click()
            group_statuses = [
                wait_for_call_status(page, "Encrypted group media", timeout_seconds=30)
                for page in [alice_page, bob_page]
            ]
            group_remote_video_sizes = [wait_for_group_remote_video(page) for page in [alice_page, bob_page]]
            live_device_switches["groupMicrophone"] = switch_live_call_device(
                alice_page, "#call-microphone", "audio"
            )
            live_device_switches["groupCamera"] = switch_live_call_device(
                alice_page, "#call-camera", "video"
            )
            group_encrypted_video_observed = [
                page.evaluate(
                    """() => {
                      const envelope = bytes => [3, 10].some(offset =>
                        bytes?.slice(offset, offset + 4).join(',') === '79,82,66,49'
                      );
                      const stats = window.__orbitTransformStats || {};
                      return Boolean(
                        stats['sender:video']?.framesIn > 0 &&
                        envelope(stats['sender:video']?.firstBytesOut) &&
                        stats['receiver:video']?.framesIn > 0 &&
                        envelope(stats['receiver:video']?.firstBytesIn)
                      );
                    }"""
                )
                for page in [alice_page, bob_page]
            ]
            group_verification_dialogs = []
            group_verification_cards = []
            group_verification_locally_saved = []
            group_verification_fits_viewport = []
            group_call_dialog_fits_viewport = []
            group_verification_viewports = []
            group_verification_key_change_detected = []
            group_verification_resaved_after_change = []
            for page, viewport in zip(
                [alice_page, bob_page],
                [{"width": 360, "height": 780}, {"width": 1440, "height": 900}],
                strict=True,
            ):
                page.set_viewport_size(viewport)
                group_verification_viewports.append(viewport)
                group_call_dialog_fits_viewport.append(
                    page.locator("#call-dialog").evaluate(
                        "element => { const rect = element.getBoundingClientRect(); return "
                        "rect.left >= 0 && rect.top >= 0 && rect.right <= innerWidth + 1 && "
                        "rect.bottom <= innerHeight + 1; }"
                    )
                )
                page.locator("#call-verify-members").click()
                dialog = page.locator("#group-call-verification-dialog")
                dialog.wait_for(state="visible", timeout=10000)
                dialog.locator(".group-call-verification-card").first.wait_for(state="visible", timeout=10000)
                group_verification_dialogs.append(dialog.evaluate("element => element.open"))
                group_verification_cards.append(
                    dialog.locator(".group-call-verification-card").evaluate_all(
                        "cards => cards.map(card => ({"
                        "code: card.querySelector('.group-call-verification-code')?.textContent || '',"
                        "planet: card.querySelector('.group-call-verification-planet')?.getAttribute('aria-label') || '',"
                        "state: card.querySelector('.group-call-verification-state')?.textContent || ''"
                        "}))"
                    )
                )
                group_verification_fits_viewport.append(
                    dialog.evaluate(
                        "element => { const rect = element.getBoundingClientRect(); return "
                        "rect.left >= 0 && rect.top >= 0 && rect.right <= innerWidth + 1 && "
                        "rect.bottom <= innerHeight + 1 && element.scrollHeight <= element.clientHeight + 1; }"
                    )
                )
                dialog.locator(".group-call-verification-card button").click()
                group_verification_locally_saved.append(
                    dialog.locator(".group-call-verification-state").inner_text() == "Verified on this device"
                    and dialog.locator(".group-call-verification-card button").get_attribute("aria-pressed") == "true"
                )
                dialog.locator('[data-close="group-call-verification-dialog"]').click()
                fingerprint_changed = page.evaluate(
                    """async () => {
                      const me = await fetch('/api/me', { credentials: 'same-origin' }).then(response => response.json());
                      const prefix = `orbit:safety-verified:v1:${me.user.id}:`;
                      const key = Object.keys(localStorage).find(item => item.startsWith(prefix));
                      const saved = key ? JSON.parse(localStorage.getItem(key) || 'null') : null;
                      if (!key || !/^\\d{60}$/.test(saved?.fingerprint || '')) return false;
                      const first = saved.fingerprint[0] === '0' ? '1' : '0';
                      localStorage.setItem(key, JSON.stringify({ ...saved, fingerprint: first + saved.fingerprint.slice(1) }));
                      return true;
                    }"""
                )
                if not fingerprint_changed:
                    raise AssertionError("The browser-local group identity marker did not contain a full safety fingerprint.")
                page.locator("#call-verify-members").click()
                dialog.wait_for(state="visible", timeout=10000)
                changed_state = "Identity key changed · compare again"
                dialog.get_by_text(changed_state, exact=True).wait_for(state="visible", timeout=10000)
                group_verification_key_change_detected.append(
                    dialog.locator(".group-call-verification-state").inner_text() == changed_state
                )
                dialog.locator(".group-call-verification-card button").click()
                group_verification_resaved_after_change.append(
                    dialog.locator(".group-call-verification-state").inner_text() == "Verified on this device"
                )
                dialog.locator('[data-close="group-call-verification-dialog"]').click()
            spotlight_button = alice_page.locator("#call-layout-toggle")
            spotlight_button.wait_for(state="visible", timeout=5000)
            spotlight_state = alice_page.evaluate(
                """() => {
                  const call = state.call;
                  const speaker = [...(call.groupTiles?.keys() || [])][0];
                  if (!speaker) return false;
                  call.activeSpeakerId = String(speaker);
                  setGroupActiveSpeakers(call, [speaker]);
                  return true;
                }"""
            )
            spotlight_button.click()
            spotlight_diagnostics = alice_page.evaluate(
                """() => {
                  const call = state.call;
                  const gallery = document.querySelector('#group-call-gallery');
                  const button = document.querySelector('#call-layout-toggle');
                  return {
                    groupCall: Boolean(call?.groupCall),
                    spotlightEnabled: Boolean(call?.spotlightEnabled),
                    activeSpeakerId: call?.activeSpeakerId || null,
                    activeSpeakerOnStage: [...(call?.groupTiles?.keys() || [])].some(identity =>
                      String(identity) === String(call?.activeSpeakerId)),
                    presenterCount: call?.presenters?.size || 0,
                    galleryClasses: gallery?.className || '',
                    activeSpeakerTiles: gallery?.querySelectorAll('.active-speaker').length || 0,
                    buttonPressed: button?.getAttribute('aria-pressed') || null,
                  };
                }"""
            )
            spotlight_layout_worked = spotlight_state and alice_page.evaluate(
                """() => document.querySelector('#group-call-gallery').classList.contains('is-spotlight') &&
                  document.querySelector('#group-call-gallery .active-speaker') !== null &&
                  document.querySelector('#call-layout-toggle').getAttribute('aria-pressed') === 'true'"""
            )
            spotlight_button.click()
            group_screen_share = alice_page.locator("#share-call-screen")
            group_screen_share.click()
            alice_page.locator("#call-dialog .call-stage.is-presenting-group").wait_for(
                state="visible", timeout=10000
            )
            group_camera_selector_disabled_during_share = alice_page.locator("#call-camera").is_disabled()
            bob_page.locator("#group-call-gallery .group-call-tile.is-presenting").wait_for(
                state="visible", timeout=10000
            )
            group_presenter_started = alice_page.evaluate(
                """() => document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-group')"""
            ) and bob_page.evaluate(
                """() => document.querySelector('#group-call-gallery').classList.contains('has-presenter') &&
                  document.querySelector('#group-call-gallery .group-call-tile.is-presenting') !== null"""
            )
            group_screen_share.click()
            alice_page.wait_for_function(
                "() => !document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-group')",
                timeout=10000,
            )
            bob_page.wait_for_function(
                "() => !document.querySelector('#group-call-gallery').classList.contains('has-presenter')",
                timeout=10000,
            )
            group_presenter_stopped = not alice_page.evaluate(
                """() => document.querySelector('#call-dialog .call-stage').classList.contains('is-presenting-group')"""
            ) and not bob_page.evaluate(
                """() => document.querySelector('#group-call-gallery').classList.contains('has-presenter')"""
            )
            group_camera_selector_restored_after_share = alice_page.locator("#call-camera").is_enabled()
            group_presenter_layout_worked = group_presenter_started and group_presenter_stopped
            alice_page.set_viewport_size({"width": 360, "height": 780})
            alice_page.evaluate(
                """() => {
                  window.__callFollowupMessageEmits = 0;
                  window.__callFollowupMessageBodies = [];
                  window.__callFollowupMessageIds = [];
                  state.socket.onAnyOutgoing((event, ...args) => {
                    if (event !== 'send-message') return;
                    window.__callFollowupMessageEmits += 1;
                    window.__callFollowupMessageBodies.push(String(args[0]?.body || ''));
                    window.__callFollowupMessageIds.push(String(args[0]?.clientMessageId || ''));
                  });
                  state.call.captionLines = [
                    "I'll send the draft tomorrow.",
                    'Could you check the dates?',
                    "Let's book a table.",
                  ];
                }"""
            )
            group_peer_removal_timers = [
                page.evaluate(
                    """() => {
                      const activeCall = state.call;
                      if (!activeCall?.meshPeers) return { peerFound: false };
                      const call = {
                        ...activeCall,
                        lifecycle: 'connected',
                        meshPeers: new Map(),
                      };
                      const peerId = Number.MAX_SAFE_INTEGER;
                      const peer = { connectionState: 'disconnected', close() {} };
                      call.meshPeers.set(peerId, peer);
                      state.call = call;
                      handleGroupMeshPeerConnectionState(call, peerId, peer);
                      const recoveryScheduled = Boolean(peer.orbitReconnectTimer);
                      const failureScheduled = Boolean(peer.orbitDisconnectTimer);
                      removeGroupMeshPeer(call, peerId);
                      const timersCleared = !peer.orbitReconnectTimer && !peer.orbitDisconnectTimer;
                      state.call = activeCall;
                      updateGroupParticipantCount(activeCall);
                      return { peerFound: true, recoveryScheduled, failureScheduled, timersCleared };
                    }"""
                )
                for _, page in pages
            ]
            alice_page.locator("#end-call").click()
            for page in [alice_page, bob_page]:
                page.locator("#call-dialog").wait_for(state="hidden", timeout=10000)
            after_card = alice_page.locator("#call-after-card")
            after_card.wait_for(state="visible", timeout=10000)
            media_resource_cleanup = [
                page.evaluate(
                    """() => {
                      const streams = window.__orbitMediaStreams || [];
                      const tracks = streams.flatMap(stream => stream.getTracks());
                      const peers = window.__orbitPeerConnections || [];
                      return {
                        trackCount: tracks.length,
                        liveTrackCount: tracks.filter(track => track.readyState === 'live').length,
                        peerCount: peers.length,
                        openPeerCount: peers.filter(peer => peer.connectionState !== 'closed').length,
                      };
                    }"""
                )
                for page in [alice_page, bob_page]
            ]
            followup_suggestions = after_card.locator("#call-after-suggestions button")
            alice_page.locator("#call-after-close").focus()
            followup_keyboard_sequence = []
            for _ in range(followup_suggestions.count() + 1):
                alice_page.keyboard.press("Tab")
                followup_keyboard_sequence.append(
                    alice_page.evaluate(
                        """() => document.activeElement?.getAttribute('aria-label') ||
                          document.activeElement?.id || ''"""
                    )
                )
            media_session = alice_page.context.new_cdp_session(alice_page)
            media_session.send(
                "Emulation.setEmulatedMedia",
                {
                    "features": [
                        {"name": "forced-colors", "value": "active"},
                        {"name": "prefers-reduced-motion", "value": "reduce"},
                    ]
                },
            )
            alice_page.wait_for_function(
                "() => matchMedia('(forced-colors: active)').matches && matchMedia('(prefers-reduced-motion: reduce)').matches",
                timeout=5000,
            )
            alice_page.evaluate(
                "() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))"
            )
            after_call_accessibility = alice_page.evaluate(
                """keyboardSequence => {
                  const card = document.querySelector('#call-after-card');
                  const suggestionGroup = document.querySelector('#call-after-suggestions');
                  const note = document.querySelector('#call-after-note');
                  const status = document.querySelector('#call-after-status');
                  const forcedBorder = getComputedStyle(card);
                  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;
                  const animationDuration = parseFloat(getComputedStyle(card.querySelector('button')).animationDuration);
                  return {
                    accessibleStructure: card.getAttribute('role') === 'region' &&
                      Boolean(document.querySelector(`label[for="${note.id}"]`)?.textContent.trim()) &&
                      suggestionGroup.getAttribute('role') === 'group' &&
                      Boolean(suggestionGroup.getAttribute('aria-label')) &&
                      status.getAttribute('role') === 'status' && status.getAttribute('aria-live') === 'polite',
                    keyboardSequence,
                    expectedKeyboardSequence: [...[...suggestionGroup.querySelectorAll('button')].map(button =>
                      button.getAttribute('aria-label')), note.id],
                    forcedColors: matchMedia('(forced-colors: active)').matches &&
                      forcedBorder.borderTopWidth === '2px' && forcedBorder.borderTopStyle === 'solid',
                    forcedColorsMatched: matchMedia('(forced-colors: active)').matches,
                    forcedBorderWidth: forcedBorder.borderTopWidth,
                    forcedBorderStyle: forcedBorder.borderTopStyle,
                    viewportWidth: innerWidth,
                    reducedMotion: reducedMotion && animationDuration <= 0.00002,
                    animationDuration,
                  };
                }""",
                followup_keyboard_sequence,
            )
            media_session.send(
                "Emulation.setEmulatedMedia",
                {
                    "features": [
                        {"name": "forced-colors", "value": "none"},
                        {"name": "prefers-reduced-motion", "value": "no-preference"},
                    ]
                },
            )
            followup_suggestions.first.click()
            followup_note = alice_page.locator("#call-after-note")
            selected_suggestion = followup_note.input_value()
            followup_note.fill("Please send the final draft by Friday.")
            after_call_followup = after_card.evaluate(
                """card => {
                  const rect = card.getBoundingClientRect();
                  const note = document.querySelector('#call-after-note');
                  const suggestions = [...card.querySelectorAll('#call-after-suggestions button')].map(button => button.textContent);
                  const plainValues = Object.values(localStorage);
                  const wasVisible = !card.classList.contains('hidden');
                  const beforeSaveMessageCount = window.__callFollowupMessageEmits;
                  const noPlaintextPersisted = !plainValues.some(value =>
                    value.includes("I'll send the draft tomorrow.") ||
                    value.includes('Could you check the dates?') ||
                    value.includes('Please send the final draft by Friday.')
                  );
                  document.querySelector('#call-after-close').click();
                  return {
                    wasVisible,
                    suggestions,
                    groupSaveAvailable: !document.querySelector('#call-after-save-constellation').classList.contains('hidden'),
                    unsavedBeforeDismiss: !card.dataset.saved && !card.dataset.callNoteSaved,
                    boundsFitViewport: rect.left >= 0 && rect.top >= 0 && rect.right <= innerWidth + 1 && rect.bottom <= innerHeight + 1,
                    noMessageSentBeforeSave: beforeSaveMessageCount === 0,
                    noPlaintextPersisted,
                    dismissed: card.classList.contains('hidden'),
                    noteCleared: note.value === '' && !note.readOnly,
                    suggestionsCleared: card.querySelectorAll('#call-after-suggestions button').length === 0,
                    callMetadataCleared: !card.dataset.callId && !card.dataset.conversationId,
                  };
                }"""
            )
            after_call_followup["selectedSuggestion"] = selected_suggestion
            after_call_followup["messageEmitsAfterDismiss"] = alice_page.evaluate(
                "window.__callFollowupMessageEmits"
            )
            alice_page.evaluate(
                """() => renderCallAfterCard({
                  conversationId: state.activeId,
                  id: 'after-call-loop-probe',
                  mode: 'video',
                  groupCall: true,
                  connectedAt: Date.now(),
                  captionLines: [],
                })"""
            )
            after_card.wait_for(state="visible", timeout=5000)
            loop_note = "Send the final project notes by Friday."
            followup_note.fill(loop_note)
            alice_page.locator("#call-after-save-loop").click()
            alice_page.get_by_text("Saved as an encrypted Open Loop.", exact=True).wait_for(timeout=10000)
            after_call_loop_save = alice_page.evaluate(
                """async note => {
                  const outgoing = window.__callFollowupMessageBodies.slice();
                  const response = await fetch(`/api/conversations/${state.activeId}/messages`, {
                    credentials: 'same-origin',
                  });
                  const result = await response.json();
                  const rows = result.messages || [];
                  return {
                    sentCount: outgoing.length,
                    encrypted: outgoing.length === 1 && outgoing[0].startsWith('e2:v2:'),
                    noPlaintextInEnvelope: outgoing.length === 1 && !outgoing[0].includes(note),
                    persistedCiphertext: outgoing.length === 1 && rows.some(row => row.body === outgoing[0]),
                    status: document.querySelector('#call-after-status').textContent,
                    saved: document.querySelector('#call-after-card').dataset.saved === 'true',
                  };
                }""",
                loop_note,
            )
            after_card.locator("#call-after-close").click()
            alice_page.evaluate(
                """() => renderCallAfterCard({
                  conversationId: state.activeId,
                  id: 'after-call-constellation-probe',
                  mode: 'video',
                  groupCall: true,
                  connectedAt: Date.now(),
                  captionLines: [],
                })"""
            )
            after_card.wait_for(state="visible", timeout=5000)
            constellation_note = "Review the launch plan with the group."
            followup_note.fill(constellation_note)
            alice_page.locator("#call-after-save-constellation").click()
            alice_page.get_by_text("Encrypted call note saved to Constellation.", exact=True).wait_for(timeout=10000)
            after_call_constellation_save = alice_page.evaluate(
                """async note => {
                  const outgoing = window.__callFollowupMessageBodies.slice(1);
                  const response = await fetch(`/api/conversations/${state.activeId}/messages`, {
                    credentials: 'same-origin',
                  });
                  const result = await response.json();
                  const rows = result.messages || [];
                  return {
                    sentCount: outgoing.length,
                    encrypted: outgoing.length === 2 && outgoing.every(body => body.startsWith('e2:v2:')),
                    noPlaintextInEnvelopes: outgoing.length === 2 && outgoing.every(body => !body.includes(note)),
                    persistedCiphertexts: outgoing.length === 2 && outgoing.every(body => rows.some(row => row.body === body)),
                    status: document.querySelector('#call-after-status').textContent,
                    saved: document.querySelector('#call-after-card').dataset.saved === 'true',
                  };
                }""",
                constellation_note,
            )
            after_card.locator("#call-after-close").click()
            alice_page.evaluate("state.socket.disconnect()")
            alice_page.wait_for_function("() => !state.socket?.connected", timeout=5000)
            alice_page.evaluate(
                """() => renderCallAfterCard({
                  conversationId: state.activeId,
                  id: 'after-call-offline-probe',
                  mode: 'audio',
                  groupCall: true,
                  connectedAt: Date.now(),
                  captionLines: [],
                })"""
            )
            after_card.wait_for(state="visible", timeout=5000)
            offline_note = "Share the revised agenda with the group."
            followup_note.fill(offline_note)
            alice_page.locator("#call-after-save-loop").click()
            alice_page.get_by_text("Encrypted Open Loop queued on this device.", exact=True).wait_for(timeout=10000)
            after_call_offline_queued = alice_page.evaluate(
                """async note => {
                  const card = document.querySelector('#call-after-card');
                  const key = `orbit:outbox:v1:${state.me.id}:${state.activeId}`;
                  const localOutbox = localStorage.getItem(key) || '';
                  const queuedMessages = await readMessageOutbox(state.activeId);
                  const response = await fetch(`/api/conversations/${state.activeId}/messages`, {
                    credentials: 'same-origin',
                  });
                  const result = await response.json();
                  const rows = result.messages || [];
                  return {
                    queued: card.dataset.saved === 'true' && card.dataset.callId === 'after-call-offline-probe',
                    encryptedLocalOutbox: localOutbox.length > 0 && !localOutbox.includes(note),
                    oneEncryptedQueuedEnvelope: queuedMessages.length === 1 &&
                      queuedMessages[0].body.startsWith('e2:v2:') && !queuedMessages[0].body.includes(note),
                    noSendWhileOffline: window.__callFollowupMessageBodies.length === 3,
                    notPersistedBeforeReconnect: !rows.some(row => row.body === queuedMessages[0]?.body),
                    queuedClientMessageId: queuedMessages[0]?.clientMessageId || null,
                    serverMessageCount: rows.length,
                    status: document.querySelector('#call-after-status').textContent,
                  };
                }""",
                offline_note,
            )
            alice_page.reload(wait_until="domcontentloaded")
            alice_page.locator("#app-screen").wait_for(state="visible", timeout=20000)
            alice_page.wait_for_function(
                "() => state?.me && state?.socket?.connected && !OrbitE2EE.isUnlocked()",
                timeout=15000,
            )
            alice_page.locator(
                f'#conversation-list button[data-conversation="{payload["groupConversationId"]}"]'
            ).wait_for(state="visible", timeout=20000)
            after_call_offline_restart = alice_page.evaluate(
                """async data => {
                  const key = `orbit:outbox:v1:${state.me.id}:${data.conversationId}`;
                  const localOutbox = localStorage.getItem(key) || '';
                  const response = await fetch(`/api/conversations/${data.conversationId}/messages`, {
                    credentials: 'same-origin',
                  });
                  const result = await response.json();
                  return {
                    stayedLocked: !OrbitE2EE.isUnlocked(),
                    noActiveConversation: !state.activeId,
                    socketConnectedWhileLocked: Boolean(state.socket?.connected),
                    encryptedOutboxSurvivedReload: localOutbox.length > 0 && !localOutbox.includes(data.note),
                    serverUnchangedWhileLocked: (result.messages || []).length === data.serverMessageCount,
                  };
                }""",
                {
                    "conversationId": int(payload["groupConversationId"]),
                    "note": offline_note,
                    "serverMessageCount": after_call_offline_queued["serverMessageCount"],
                },
            )
            alice_page.evaluate(
                """() => {
                  window.__callFollowupMessageEmits = 0;
                  window.__callFollowupMessageBodies = [];
                  window.__callFollowupMessageIds = [];
                  state.socket.onAnyOutgoing((event, ...args) => {
                    if (event !== 'send-message') return;
                    window.__callFollowupMessageEmits += 1;
                    window.__callFollowupMessageBodies.push(String(args[0]?.body || ''));
                    window.__callFollowupMessageIds.push(String(args[0]?.clientMessageId || ''));
                  });
                  ensureE2EE();
                }"""
            )
            alice_page.locator("#e2ee-unlock-dialog").wait_for(state="visible", timeout=5000)
            alice_page.locator('#e2ee-unlock-form input[name="password"]').fill(payload["password"])
            alice_page.locator('#e2ee-unlock-form button[type="submit"]').click()
            alice_page.wait_for_function(
                "() => OrbitE2EE.isUnlocked() && !state.activeId",
                timeout=15000,
            )
            alice_page.wait_for_function(
                """async conversationId => {
                  if (!state.socket?.connected || window.__callFollowupMessageBodies.length !== 1) return false;
                  const response = await fetch(`/api/conversations/${conversationId}/messages`, {
                    credentials: 'same-origin',
                  });
                  const result = await response.json();
                  const body = window.__callFollowupMessageBodies[0];
                  const key = `orbit:outbox:v1:${state.me.id}:${conversationId}`;
                  return (result.messages || []).some(row => row.body === body) && !localStorage.getItem(key);
                }""",
                arg=int(payload["groupConversationId"]),
                timeout=15000,
            )
            after_call_offline_retry = alice_page.evaluate(
                """async data => {
                  const note = data.note;
                  const outgoing = window.__callFollowupMessageBodies.slice();
                  const response = await fetch(`/api/conversations/${data.conversationId}/messages`, {
                    credentials: 'same-origin',
                  });
                  const result = await response.json();
                  const rows = result.messages || [];
                  const key = `orbit:outbox:v1:${state.me.id}:${data.conversationId}`;
                  return {
                    sentCount: outgoing.length,
                    encrypted: outgoing.length === 1 && outgoing[0].startsWith('e2:v2:'),
                    noPlaintextInEnvelope: outgoing.length === 1 && !outgoing[0].includes(note),
                    persistedCiphertext: outgoing.length === 1 && rows.some(row => row.body === outgoing[0]),
                    outboxCleared: !localStorage.getItem(key),
                    socketReconnected: Boolean(state.socket?.connected),
                    unlockedWithoutActiveConversation: OrbitE2EE.isUnlocked() && !state.activeId,
                    stableClientMessageId: outgoing.length === 1 &&
                      window.__callFollowupMessageIds[0] === data.clientMessageId,
                  };
                }""",
                {
                    "note": offline_note,
                    "clientMessageId": after_call_offline_queued["queuedClientMessageId"],
                    "conversationId": int(payload["groupConversationId"]),
                },
            )
            alice_page.evaluate(
                """conversationId => renderCallAfterCard({
                  conversationId,
                  id: 'after-call-lock-probe',
                  mode: 'audio',
                  groupCall: true,
                  connectedAt: Date.now(),
                  captionLines: [],
                })""",
                int(payload["groupConversationId"]),
            )
            after_card.wait_for(state="visible", timeout=5000)
            lock_followup_note = "This private follow-up must disappear when Orbit locks."
            followup_note.fill(lock_followup_note)
            alice_page.evaluate("lockAppNow()")
            alice_page.wait_for_function(
                "() => document.querySelector('#call-after-card').classList.contains('hidden')",
                timeout=5000,
            )
            after_call_lock_clears_unsaved = alice_page.evaluate(
                """note => {
                  const card = document.querySelector('#call-after-card');
                  const input = document.querySelector('#call-after-note');
                  return {
                    locked: !OrbitE2EE.isUnlocked(),
                    hidden: card.classList.contains('hidden'),
                    noteCleared: input.value === '',
                    metadataCleared: !card.dataset.callId && !card.dataset.conversationId,
                    suggestionsCleared: document.querySelectorAll('#call-after-suggestions button').length === 0,
                    noPlaintextPersisted: !Object.values(localStorage).some(value => value.includes(note)),
                  };
                }""",
                lock_followup_note,
            )
            group_page_errors = list(errors)
            print(
                json.dumps(
                    {
                        "connected": True,
                        "responsiveNavigation": responsive_navigation,
                        "miniCallBar": {
                            "minimizedByKeyboard": minimized_call,
                            "mobileChat": mini_call_mobile_chat,
                            "mobileList": mini_call_mobile_list,
                            "callPreservedAfterBrowsing": call_after_browsing,
                            "desktop": mini_call_desktop,
                            "restoredByKeyboard": keyboard_restored_call,
                        },
                        "voiceStatuses": states,
                        "videoSetupLabel": video_setup_label,
                        "videoStatuses": video_states,
                        "remoteVideoSizes": video_sizes,
                        "networkImpairment": {
                        "requestedPacketLossPercent": 20,
                        "requestedLatencyMs": 300,
                        "impairmentDurationSeconds": impairment_duration_seconds,
                            "turnRelayRequired": bool(turn_control_url),
                            "relayOnly": bool(payload.get("relayOnly")),
                            "relayRoutesUsed": relay_routes_used,
                            "relayMediaDrops": relay_media_drops,
                            "relayMediaPackets": relay_media_packets,
                            "relayLossPercent": relay_loss_percent,
                            "rtpLossByClient": rtp_loss_by_client,
                            "impairedRelayRttMs": [stats.get("route", {}).get("rttMs") for stats in impaired_network_stats],
                            "turnRelay": {
                                "baseline": turn_baseline,
                                "impaired": turn_impaired,
                                "recovered": turn_recovered,
                            } if turn_control_url else None,
                            "observedPacketLoss": network_loss_observed,
                            "qualityDegraded": network_quality_degraded,
                        "videoAdapted": video_adapted,
                        "audioOnlyAfterImpairment": audio_only_after_impairment,
                        "baselineVideoProfiles": baseline_video_profiles,
                        "impairedVideoProfiles": impaired_video_profiles,
                            "callStayedActive": network_call_stayed_active,
                            "recovered": network_recovered,
                            "recoverySeconds": network_recovery_seconds,
                            "baselineQuality": baseline_quality,
                            "impairedQuality": impaired_quality,
                            "recoveredQuality": recovered_quality,
                            "baselineRtpStats": baseline_network_stats,
                            "impairedRtpStats": impaired_network_stats,
                            "conditionCommandResponses": condition_command_responses,
                        },
                        "videoEncryptionObserved": video_encryption_observed,
                        "cameraToggleWorked": camera_toggle_worked,
                        "liveDeviceSwitches": live_device_switches,
                        "cameraSelectorDisabledDuringShare": camera_selector_disabled_during_share,
                        "cameraSelectorRestoredAfterShare": camera_selector_restored_after_share,
                        "hdVideoCaptureRequested": hd_video_capture_requested,
                        "presenterLayoutWorked": presenter_layout_worked,
                        "screenShareStarted": screen_share_started,
                        "screenShareStopped": screen_share_stopped,
                        "screenShareAudio": screen_share_audio,
                        "screenVideoSizes": screen_video_sizes,
                        "screenShareTrackCheck": {
                            "cameraTrackId": camera_track_before_share,
                            "displayTrackId": screen_track_id,
                            "restoredTrackId": restored_track_id,
                            "pressedDuringShare": screen_share_pressed_during,
                            "statusDuringShare": screen_share_status_during,
                            "displayRequestCount": screen_share_request_count,
                        },
                        "groupCall": {
                            "connected": True,
                            "videoSetupLabel": group_video_setup_label,
                            "waitingStatus": group_waiting_status,
                            "admissionApproved": group_admission_approved,
                            "statuses": group_statuses,
                            "cameraSelectorDisabledDuringShare": group_camera_selector_disabled_during_share,
                            "cameraSelectorRestoredAfterShare": group_camera_selector_restored_after_share,
                            "remoteVideoSizes": group_remote_video_sizes,
                            "encryptedVideoObserved": group_encrypted_video_observed,
                            "spotlightLayoutWorked": spotlight_layout_worked,
                            "spotlightDiagnostics": spotlight_diagnostics,
                            "presenterLayoutWorked": group_presenter_layout_worked,
                            "identityVerification": {
                                "dialogsOpen": group_verification_dialogs,
                                "codesMatch": len(group_verification_cards) == 2
                                and len(group_verification_cards[0]) == 1
                                and len(group_verification_cards[1]) == 1
                                and group_verification_cards[0][0]["code"]
                                == group_verification_cards[1][0]["code"],
                                "memberCounts": [len(cards) for cards in group_verification_cards],
                                "planetLabelsPresent": [
                                    bool(cards and cards[0]["planet"]) for cards in group_verification_cards
                                ],
                                "locallySaved": group_verification_locally_saved,
                                "fitsViewport": group_verification_fits_viewport,
                                "callDialogFitsViewport": group_call_dialog_fits_viewport,
                                "viewports": group_verification_viewports,
                                "keyChangeDetected": group_verification_key_change_detected,
                                "resavedAfterChange": group_verification_resaved_after_change,
                            },
                            "peerRemovalTimers": group_peer_removal_timers,
                            "afterCallFollowUp": after_call_followup,
                            "afterCallAccessibility": after_call_accessibility,
                            "afterCallLoopSave": after_call_loop_save,
                            "afterCallConstellationSave": after_call_constellation_save,
                            "afterCallOfflineQueued": after_call_offline_queued,
                            "afterCallOfflineRestart": after_call_offline_restart,
                            "afterCallOfflineRetry": after_call_offline_retry,
                            "afterCallLockClearsUnsaved": after_call_lock_clears_unsaved,
                            "pageErrors": group_page_errors,
                        },
                        "mediaResourceCleanup": media_resource_cleanup,
                        "pageErrors": errors,
                    }
                )
            )
        except Exception as error:
            statuses = [
                {
                    "url": page.url,
                    "status": page.locator("#call-status").inner_text(timeout=1000)
                    if page.locator("#call-status").count()
                    else None,
                    "groupCall": page.locator("#group-call-gallery").inner_text(timeout=1000)
                    if page.locator("#group-call-gallery").count()
                    else None,
                    "authStatus": page.locator("#auth-status").inner_text(timeout=1000)
                    if page.locator("#auth-status").count()
                    else None,
                    "chatTitle": page.locator("#chat-title").inner_text(timeout=1000)
                    if page.locator("#chat-title").count()
                    else None,
                    "identityVerification": page.evaluate(
                        """() => {
                          const dialog = document.querySelector('#group-call-verification-dialog');
                          return {
                            open: Boolean(dialog?.open),
                            status: document.querySelector('#group-call-verification-status')?.textContent || null,
                            cards: document.querySelector('#group-call-verification-list')?.innerText || null,
                          };
                        }"""
                    ),
                    "conversations": page.locator("#conversation-list").inner_text(timeout=1000)
                    if page.locator("#conversation-list").count()
                    else None,
                    "screenClasses": page.evaluate(
                        """() => ({
                          auth: document.querySelector('#auth-screen')?.className || null,
                          app: document.querySelector('#app-screen')?.className || null,
                        })"""
                    ),
                    "apiState": page.evaluate(
                        """async () => {
                          const [me, conversations] = await Promise.all([
                            fetch('/api/me').then(response => response.json()).catch(() => null),
                            fetch('/api/conversations').then(response => response.json()).catch(() => null),
                          ]);
                          return { me, conversations };
                        }"""
                    ),
                    "videoPipeline": inspect_video_pipeline(page),
                    "callKeyDiagnostics": page.evaluate("() => window.__orbitCallKeyDiagnostics || []"),
                }
                for _, page in pages
            ]
            raise RuntimeError(
                json.dumps({"error": str(error), "pages": statuses, "pageErrors": errors})
            ) from error
        finally:
            if payload.get("turnControlUrl"):
                try:
                    set_turn_impairment(payload["turnControlUrl"], 0, 0)
                except Exception:
                    pass
            for cdp in cdp_sessions:
                try:
                    cdp.send(
                        "Network.emulateNetworkConditions",
                        {
                            "offline": False,
                            "latency": 0,
                            "downloadThroughput": -1,
                            "uploadThroughput": -1,
                            "packetLoss": 0,
                            "packetQueueLength": 0,
                            "packetReordering": False,
                        },
                    )
                except Exception:
                    pass
            for context, _ in pages:
                context.close()
            browser.close()


if __name__ == "__main__":
    main()
