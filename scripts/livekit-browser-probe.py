"""Optional headless Chrome probe for Orbit-issued LiveKit room tokens.

Reads a JSON object from stdin and writes connection and media observations to
stdout. This uses local Chrome and Python Playwright only when explicitly
enabled by the LiveKit smoke test.
"""

import json
import re
import sys

from playwright.sync_api import sync_playwright


def main():
    payload = json.load(sys.stdin)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel="chrome",
            headless=True,
            args=["--autoplay-policy=no-user-gesture-required"],
        )
        context = browser.new_context(service_workers="block")

        def instrument_livekit_worker(route):
            response = route.fetch()
            source = response.text()
            pipe_pattern = re.compile(
                r"([A-Za-z_$][\w$]*)\.pipeThrough\(([A-Za-z_$][\w$]*)\)\.pipeTo\(([A-Za-z_$][\w$]*)\)"
            )
            pipe_matches = list(pipe_pattern.finditer(source))
            if len(pipe_matches) != 1:
                raise RuntimeError("The pinned LiveKit worker changed; update the test-only frame tap.")
            pipe_match = pipe_matches[0]
            readable, transformer, writable = pipe_match.groups()
            helper = (
                'const __orbitFrameBoundaryTap=(trackId,stage)=>{let count=0,replayInjected=false;'
                'return new TransformStream({async transform(frame,controller){'
                'const mediaKind=String(frame.constructor?.name||"").includes("Audio")?"audio":"video";'
                'if(count++<64){const digest=await crypto.subtle.digest("SHA-256",new Uint8Array(frame.data));'
                'const sha256=Array.from(new Uint8Array(digest),value=>value.toString(16).padStart(2,"0")).join("");'
                'postMessage({kind:"orbitSfuBoundaryFrame",data:{trackId,stage,mediaKind,sha256,timestamp:frame.timestamp}})}'
                'const injectReplay=stage==="sfu-egress-ciphertext"&&!replayInjected;'
                'const replay=injectReplay?new frame.constructor(frame,{data:frame.data.slice(0)}):null;'
                'if(injectReplay){replayInjected=true;postMessage({kind:"orbitSfuReplayInjected",data:{trackId,mediaKind,timestamp:frame.timestamp}})}'
                'controller.enqueue(frame);if(replay)controller.enqueue(replay)}})};'
            )
            instrumented_pipe = (
                'const __orbitTrackId=this.trackId;'
                'const __orbitDirection=this.retainedStreams.operation;'
                f'(__orbitDirection==="decode"?{readable}.pipeThrough(__orbitFrameBoundaryTap(__orbitTrackId,"sfu-egress-ciphertext")):{readable})'
                f'.pipeThrough({transformer})'
                '.pipeThrough(__orbitDirection==="encode"?__orbitFrameBoundaryTap(__orbitTrackId,"sfu-ingress-ciphertext"):__orbitFrameBoundaryTap(__orbitTrackId,"sfu-decoded-plaintext"))'
                f".pipeTo({writable})"
            )
            source = source.replace(pipe_match.group(0), helper + instrumented_pipe, 1)
            route.fulfill(response=response, body=source)

        context.route("**/livekit-e2ee-worker.js", instrument_livekit_worker)
        cookie_name, cookie_value = payload["bobCookie"].split("=", 1)
        context.add_cookies([{"name": cookie_name, "value": cookie_value, "url": payload["appUrl"]}])
        page = context.new_page()
        page.set_default_timeout(90_000)
        page.goto(payload["appUrl"], wait_until="domcontentloaded")
        page.wait_for_function("typeof window.OrbitLiveKit?.Room === 'function'", timeout=15000)
        page.emulate_media(reduced_motion="reduce")
        page.set_viewport_size({"width": 360, "height": 780})
        page.evaluate(
            """() => {
              const dialog = document.querySelector('#call-dialog');
              if (!dialog) throw new Error('The call dialog is missing.');
              dialog.showModal();
              dialog.querySelector('#call-incoming-actions').classList.remove('hidden');
              const motionProbe = document.createElement('span');
              motionProbe.id = 'motion-probe';
              motionProbe.className = 'typing-dots';
              motionProbe.innerHTML = '<i></i>';
              document.body.append(motionProbe);
            }"""
        )
        named_call_buttons = {}
        for name in ["Minimize call", "Decline", "Answer"]:
            named_call_buttons[name] = page.get_by_role("button", name=name, exact=True).count() == 1
        page.evaluate(
            """() => {
              const dialog = document.querySelector('#call-dialog');
              dialog.querySelector('#call-incoming-actions').classList.add('hidden');
              dialog.querySelector('#call-setup-actions').classList.remove('hidden');
            }"""
        )
        for name in ["Start call", "Cancel"]:
            named_call_buttons[name] = page.get_by_role("button", name=name, exact=True).count() == 1
        page.evaluate(
            """() => {
              const dialog = document.querySelector('#call-dialog');
              dialog.querySelector('#call-setup-actions').classList.add('hidden');
              dialog.querySelector('#call-connected-actions').classList.remove('hidden');
              dialog.querySelector('#call-reactions').classList.remove('hidden');
              dialog.querySelectorAll('#call-connected-actions .hidden').forEach((element) => element.classList.remove('hidden'));
              dialog.querySelector('#call-verify-members')?.classList.remove('hidden');
            }"""
        )
        for name in [
            "Mute mic",
            "Turn camera off",
            "Flip camera",
            "Share screen",
            "Picture in picture",
            "Captions",
            "Raise hand",
            "Mute members",
            "2-minute call",
            "Chat",
            "End call",
            "React with thumbs up",
        ]:
            named_call_buttons[name] = page.get_by_role("button", name=name, exact=True).count() == 1
        call_dialog_named = page.get_by_role("dialog", name="Call", exact=True).count() == 1
        call_status_regions = page.get_by_role("status").count()
        call_focusables = page.locator("#call-dialog button:visible:not([disabled]), "
            "#call-dialog input:visible:not([disabled]), #call-dialog select:visible:not([disabled]), "
            "#call-dialog summary:visible, #call-dialog [tabindex]:visible:not([tabindex='-1'])").count()
        page.locator("#call-close").focus()
        call_focus_leak = None
        for tab_index in range(call_focusables + 1):
            page.keyboard.press("Tab")
            if not page.evaluate("document.querySelector('#call-dialog').contains(document.activeElement)"):
                call_focus_leak = page.evaluate(
                    """index => ({
                      tabIndex: index,
                      tagName: document.activeElement?.tagName || null,
                      id: document.activeElement?.id || null,
                    })""",
                    tab_index + 1,
                )
                break
        mobile_call_rect = page.locator("#call-dialog").evaluate(
            "element => { const rect = element.getBoundingClientRect(); return { left: rect.left, right: rect.right, width: rect.width, height: rect.height }; }"
        )
        reduced_motion_duration = page.locator("#motion-probe i").evaluate(
            "element => parseFloat(getComputedStyle(element).animationDuration)"
        )
        page.set_viewport_size({"width": 1440, "height": 900})
        desktop_call_rect = page.locator("#call-dialog").evaluate(
            "element => { const rect = element.getBoundingClientRect(); return { left: rect.left, right: rect.right, width: rect.width, height: rect.height }; }"
        )
        call_ui = {
            "dialogNamed": call_dialog_named,
            "namedButtons": named_call_buttons,
            "liveStatusRegions": call_status_regions,
            "tabFocusStayedInside": call_focus_leak is None,
            "focusableCount": call_focusables,
            "focusLeak": call_focus_leak,
            "mobileDialogFits": mobile_call_rect["left"] >= 0
            and mobile_call_rect["right"] <= 361
            and mobile_call_rect["height"] <= 781,
            "mobileDialogRect": mobile_call_rect,
            "desktopDialogCentered": abs(
                desktop_call_rect["left"] - (1440 - desktop_call_rect["width"]) / 2
            ) <= 2
            and desktop_call_rect["width"] <= 980,
            "desktopDialogRect": desktop_call_rect,
            "reducedMotionApplied": reduced_motion_duration <= 0.001,
        }
        page.evaluate(
            """() => {
              document.querySelector('#call-dialog')?.close();
              document.querySelector('#motion-probe')?.remove();
            }"""
        )
        result = page.evaluate(
            """async ({ serverUrl, aliceToken, bobToken, daveToken, erinToken, callId, csrfToken, media }) => {
              const { Room, RoomEvent, ExternalE2EEKeyProvider, Track } = window.OrbitLiveKit;
              const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
              const waitUntil = async (predicate, timeoutMs) => {
                const deadline = Date.now() + timeoutMs;
                while (!predicate() && Date.now() < deadline) await pause(100);
                return Boolean(predicate());
              };
              if (!media) {
                const alice = new Room();
                const bob = new Room();
                let bobDisconnectedByServer = false;
                bob.on(RoomEvent.Disconnected, () => { bobDisconnectedByServer = true; });
                try {
                  await Promise.all([
                    alice.connect(serverUrl, aliceToken),
                    bob.connect(serverUrl, bobToken),
                  ]);
                  const bothSawEachOther = await waitUntil(
                    () => alice.remoteParticipants.size > 0 && bob.remoteParticipants.size > 0,
                    12000,
                  );
                  const aliceIdentity = alice.localParticipant.identity;
                  const bobIdentity = bob.localParticipant.identity;
                  const aliceRemotes = [...alice.remoteParticipants.values()].map((participant) => participant.identity);
                  const bobRemotes = [...bob.remoteParticipants.values()].map((participant) => participant.identity);
                  const leaveResponse = await fetch('/api/calls/group/leave', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
                    body: JSON.stringify({ callId }),
                  });
                  const bobDisconnected = await waitUntil(
                    () => bobDisconnectedByServer || bob.state !== 'connected',
                    8000,
                  );
                  await waitUntil(() => !alice.remoteParticipants.has(bobIdentity), 4000);
                  return {
                    aliceIdentity,
                    bobIdentity,
                    aliceRemotes,
                    bobRemotes,
                    aliceRemotesAfterLeave: [...alice.remoteParticipants.values()].map((participant) => participant.identity),
                    leaveStatus: leaveResponse.status,
                    bobDisconnectedByServer: bobDisconnected,
                    bothSawEachOther,
                    media: null,
                  };
                } finally {
                  await Promise.allSettled([alice.disconnect(), bob.disconnect()]);
                }
              }
              const fromB64 = (value) => window.OrbitCrypto.b64ToBytes(value);
              const keyInput = {
                conversationKey: fromB64(media.conversationKeyB64),
                callSecret: fromB64(media.callSecretB64),
                conversationId: media.conversationId,
                conversationEpoch: media.conversationEpoch,
                callId: media.callId,
              };
              const deriveRoot = (epoch) => window.OrbitCallMedia.deriveCallMediaRoot(
                keyInput.conversationKey,
                keyInput.callSecret,
                keyInput.conversationId,
                keyInput.conversationEpoch,
                keyInput.callId,
                epoch,
              );
              const initialRoot = await deriveRoot(media.callEpoch);
              const wrongRoot = window.OrbitCrypto.randomBytes(32);
              const rooms = [];
              const audioContexts = [];
              const metrics = {};
              let bobDisconnectedByServer = false;

              const makeRoom = async (name, token, keyBytes) => {
                const keyProvider = new ExternalE2EEKeyProvider();
                if (keyBytes) {
                  const keyBuffer = keyBytes.slice().buffer;
                  await keyProvider.setKey(keyBuffer);
                  new Uint8Array(keyBuffer).fill(0);
                }
                const worker = new Worker('/livekit-e2ee-worker.js', { type: 'module' });
                const room = new Room({
                  adaptiveStream: true,
                  dynacast: true,
                  encryption: { keyProvider, worker },
                  videoCaptureDefaults: { resolution: { width: 640, height: 360, frameRate: 15 } },
                });
                rooms.push({ name, room, keyProvider, worker });
                metrics[name] = {
                  videoFrames: 0,
                  audioActive: 0,
                  audioSamplesReceived: 0,
                  audioInboundBytes: 0,
                  audioInboundPackets: 0,
                  videoInboundBytes: 0,
                  videoInboundPackets: 0,
                  videoSubscriptions: 0,
                  audioSubscriptions: 0,
                  ciphertextBoundary: {
                    ingress: { audio: [], video: [] },
                    egress: { audio: [], video: [] },
                    plaintext: { audio: [], video: [] },
                  },
                  replayInjections: { audio: [], video: [] },
                };
                worker.addEventListener('message', (event) => {
                  if (event.data?.kind === 'orbitSfuReplayInjected') {
                    metrics[name].replayInjections[event.data.data.mediaKind].push(event.data.data.timestamp);
                    return;
                  }
                  if (event.data?.kind !== 'orbitSfuBoundaryFrame') return;
                  const frame = event.data.data;
                  const direction = frame.stage === 'sfu-ingress-ciphertext'
                    ? 'ingress'
                    : frame.stage === 'sfu-egress-ciphertext' ? 'egress' : 'plaintext';
                  const frames = metrics[name].ciphertextBoundary[direction][frame.mediaKind];
                  if (frames && frames.length < 256) frames.push({ sha256: frame.sha256, timestamp: frame.timestamp });
                });
                room.on(RoomEvent.TrackSubscribed, (track, publication, participant) => {
                  if (participant.identity !== rooms[0]?.room.localParticipant.identity) return;
                  if (track.kind === 'video') {
                    metrics[name].videoSubscriptions += 1;
                    const video = document.createElement('video');
                    video.autoplay = true;
                    video.muted = true;
                    video.playsInline = true;
                    video.srcObject = new MediaStream([track.mediaStreamTrack]);
                    document.body.append(video);
                    video.play().catch(() => {});
                    const countFrame = () => {
                      metrics[name].videoFrames += 1;
                      video.requestVideoFrameCallback(countFrame);
                    };
                    video.requestVideoFrameCallback(countFrame);
                    const sampleVideo = async () => {
                      const report = await track.getRTCStatsReport();
                      const inboundVideo = [...(report?.values?.() || [])].find(
                        (stat) => stat.type === 'inbound-rtp' && (stat.kind === 'video' || stat.mediaType === 'video'),
                      );
                      if (!inboundVideo) return;
                      metrics[name].videoInboundBytes = Math.max(
                        metrics[name].videoInboundBytes,
                        Number(inboundVideo.bytesReceived) || 0,
                      );
                      metrics[name].videoInboundPackets = Math.max(
                        metrics[name].videoInboundPackets,
                        Number(inboundVideo.packetsReceived) || 0,
                      );
                    };
                    const timer = setInterval(() => sampleVideo().catch(() => {}), 250);
                    sampleVideo().catch(() => {});
                    room.on(RoomEvent.Disconnected, () => clearInterval(timer));
                  }
                  if (track.kind === 'audio') {
                    const audioElement = track.attach();
                    audioElement.autoplay = true;
                    audioElement.playsInline = true;
                    audioElement.muted = false;
                    document.body.append(audioElement);
                    audioElement.play().catch(() => {});
                    metrics[name].audioSubscriptions += 1;
                    const sampleAudio = async () => {
                      const report = await track.getRTCStatsReport();
                      const inboundAudio = [...(report?.values?.() || [])].find(
                        (stat) => stat.type === 'inbound-rtp' && (stat.kind === 'audio' || stat.mediaType === 'audio'),
                      );
                      if (!inboundAudio) return;
                      metrics[name].audioSamplesReceived = Math.max(
                        metrics[name].audioSamplesReceived,
                        Number(inboundAudio.totalSamplesReceived) || 0,
                      );
                      metrics[name].audioInboundBytes = Math.max(
                        metrics[name].audioInboundBytes,
                        Number(inboundAudio.bytesReceived) || 0,
                      );
                      metrics[name].audioInboundPackets = Math.max(
                        metrics[name].audioInboundPackets,
                        Number(inboundAudio.packetsReceived) || 0,
                      );
                      if (Number(inboundAudio.audioLevel) > 0.012) metrics[name].audioActive += 1;
                    };
                    const timer = setInterval(() => sampleAudio().catch(() => {}), 250);
                    sampleAudio().catch(() => {});
                    room.on(RoomEvent.Disconnected, () => clearInterval(timer));
                  }
                });
                await room.setE2EEEnabled(true);
                await room.connect(serverUrl, token);
                return { room, keyProvider, worker };
              };

              const alice = await makeRoom('alice', aliceToken, initialRoot);
              const bob = await makeRoom('bob', bobToken, initialRoot);
              const dave = await makeRoom('wrongKey', daveToken, wrongRoot);
              const erin = await makeRoom('missingKey', erinToken, null);
              bob.room.on(RoomEvent.Disconnected, () => { bobDisconnectedByServer = true; });

              const allConnected = await waitUntil(
                () => rooms.every(({ room }) => room.remoteParticipants.size === 3),
                15000,
              );
              const aliceIdentity = alice.room.localParticipant.identity;
              const bobIdentity = bob.room.localParticipant.identity;
              const aliceRemotes = [...alice.room.remoteParticipants.values()].map((participant) => participant.identity);
              const bobRemotes = [...bob.room.remoteParticipants.values()].map((participant) => participant.identity);

              const canvas = document.createElement('canvas');
              canvas.width = 640;
              canvas.height = 360;
              document.body.append(canvas);
              const context2d = canvas.getContext('2d');
              let hue = 0;
              const drawVideo = () => {
                context2d.fillStyle = `hsl(${hue++ % 360} 75% 48%)`;
                context2d.fillRect(0, 0, canvas.width, canvas.height);
                context2d.fillStyle = 'white';
                context2d.font = '32px sans-serif';
                context2d.fillText(String(Date.now()), 24, 54);
                requestAnimationFrame(drawVideo);
              };
              drawVideo();
              const videoTrack = canvas.captureStream(15).getVideoTracks()[0];
              const sourceAudioContext = new AudioContext();
              audioContexts.push(sourceAudioContext);
              await sourceAudioContext.resume();
              const oscillator = sourceAudioContext.createOscillator();
              oscillator.frequency.value = 440;
              const gain = sourceAudioContext.createGain();
              gain.gain.value = 0.18;
              const audioDestination = sourceAudioContext.createMediaStreamDestination();
              oscillator.connect(gain).connect(audioDestination);
              const sourceAnalyser = sourceAudioContext.createAnalyser();
              sourceAnalyser.fftSize = 512;
              const sourceMeter = sourceAudioContext.createMediaStreamSource(audioDestination.stream);
              const sourceSilentSink = sourceAudioContext.createGain();
              sourceSilentSink.gain.value = 0;
              sourceMeter.connect(sourceAnalyser);
              sourceAnalyser.connect(sourceSilentSink);
              sourceSilentSink.connect(sourceAudioContext.destination);
              oscillator.start();
              const audioTrack = audioDestination.stream.getAudioTracks()[0];
              const audioPublication = await alice.room.localParticipant.publishTrack(audioTrack, {
                source: Track.Source.Microphone,
              });
              await alice.room.localParticipant.publishTrack(videoTrack, {
                source: Track.Source.Camera,
                simulcast: false,
              });
              await pause(5500);
              const publisherStatsReport = await audioPublication.track.getRTCStatsReport();
              const publisherAudioStats = [...(publisherStatsReport?.values?.() || [])]
                .filter((stat) => stat.kind === 'audio' || stat.mediaType === 'audio')
                .map((stat) => ({ type: stat.type, bytesSent: stat.bytesSent, packetsSent: stat.packetsSent }));
              const bobAudioTrack = bob.room.remoteParticipants.get(aliceIdentity)
                ?.getTrackPublication(Track.Source.Microphone)?.track;
              const bobAudioStatsReport = await bobAudioTrack?.getRTCStatsReport();
              const bobAudioStats = [...(bobAudioStatsReport?.values?.() || [])]
                .filter((stat) => stat.kind === 'audio' || stat.mediaType === 'audio')
                .map((stat) => ({
                  type: stat.type,
                  bytesReceived: stat.bytesReceived,
                  packetsReceived: stat.packetsReceived,
                  packetsLost: stat.packetsLost,
                  totalSamplesReceived: stat.totalSamplesReceived,
                  concealedSamples: stat.concealedSamples,
                  audioLevel: stat.audioLevel,
                }));
              const localSamples = new Float32Array(sourceAnalyser.fftSize);
              sourceAnalyser.getFloatTimeDomainData(localSamples);
              let localSquareSum = 0;
              for (const sample of localSamples) localSquareSum += sample * sample;
              const localAudioRms = Math.sqrt(localSquareSum / localSamples.length);
              const beforeRotation = Object.fromEntries(
                Object.entries(metrics).map(([name, value]) => [name, { ...value }]),
              );
              const frameHashMatches = (sent, received) => {
                const sentSet = new Set(sent.map((frame) => frame.sha256));
                return received.filter((frame) => sentSet.has(frame.sha256)).length;
              };
              const repeatedFrames = (frames) => {
                const seen = new Set();
                let repeats = 0;
                for (const frame of frames) {
                  const key = `${frame.timestamp}:${frame.sha256}`;
                  if (seen.has(key)) repeats += 1;
                  else seen.add(key);
                }
                return repeats;
              };
              const ciphertextForwarding = {
                publisherCiphertext: {
                  audioFrames: beforeRotation.alice.ciphertextBoundary.ingress.audio.length,
                  videoFrames: beforeRotation.alice.ciphertextBoundary.ingress.video.length,
                },
                matchingKey: {
                  audioHashMatches: frameHashMatches(
                    beforeRotation.alice.ciphertextBoundary.ingress.audio,
                    beforeRotation.bob.ciphertextBoundary.egress.audio,
                  ),
                  videoHashMatches: frameHashMatches(
                    beforeRotation.alice.ciphertextBoundary.ingress.video,
                    beforeRotation.bob.ciphertextBoundary.egress.video,
                  ),
                },
                wrongKey: {
                  audioHashMatches: frameHashMatches(
                    beforeRotation.alice.ciphertextBoundary.ingress.audio,
                    beforeRotation.wrongKey.ciphertextBoundary.egress.audio,
                  ),
                  videoHashMatches: frameHashMatches(
                    beforeRotation.alice.ciphertextBoundary.ingress.video,
                    beforeRotation.wrongKey.ciphertextBoundary.egress.video,
                  ),
                },
                missingKey: {
                  audioHashMatches: frameHashMatches(
                    beforeRotation.alice.ciphertextBoundary.ingress.audio,
                    beforeRotation.missingKey.ciphertextBoundary.egress.audio,
                  ),
                  videoHashMatches: frameHashMatches(
                    beforeRotation.alice.ciphertextBoundary.ingress.video,
                    beforeRotation.missingKey.ciphertextBoundary.egress.video,
                  ),
                },
              };
              const sfuReplayCheck = {
                injectedAudioFrames: beforeRotation.bob.replayInjections.audio.length,
                injectedVideoFrames: beforeRotation.bob.replayInjections.video.length,
                decodedAudioFrames: beforeRotation.bob.ciphertextBoundary.plaintext.audio.length,
                decodedVideoFrames: beforeRotation.bob.ciphertextBoundary.plaintext.video.length,
                duplicatePlaintextAudioFrames: repeatedFrames(beforeRotation.bob.ciphertextBoundary.plaintext.audio),
                duplicatePlaintextVideoFrames: repeatedFrames(beforeRotation.bob.ciphertextBoundary.plaintext.video),
              };

              const leaveResponse = await fetch('/api/calls/group/leave', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
                body: JSON.stringify({ callId }),
              });
              const leftRoom = await waitUntil(
                () => bobDisconnectedByServer || bob.room.state !== 'connected',
                8000,
              );
              await waitUntil(() => !alice.room.remoteParticipants.has(bobIdentity), 4000);
              const aliceRemotesAfterLeave = [...alice.room.remoteParticipants.values()].map((participant) => participant.identity);

              const nextRoot = await deriveRoot(media.callEpoch + 1);
              for (const current of [alice, dave]) {
                const keyBuffer = nextRoot.slice().buffer;
                await current.keyProvider.setKey(keyBuffer);
                new Uint8Array(keyBuffer).fill(0);
              }
              const decodedNextEpoch = await waitUntil(
                () => metrics.wrongKey.videoFrames > beforeRotation.wrongKey.videoFrames &&
                  metrics.wrongKey.audioActive > beforeRotation.wrongKey.audioActive,
                10000,
              );

              let staleTokenJoined = false;
              let staleTokenJoinError = null;
              let staleTokenIdentity = null;
              try {
                const stale = await makeRoom('staleToken', bobToken, initialRoot);
                staleTokenIdentity = stale.room.localParticipant.identity;
                staleTokenJoined = await waitUntil(() => stale.room.remoteParticipants.size > 0, 8000);
                await pause(2500);
              } catch (error) {
                staleTokenJoinError = String(error?.message || error).slice(0, 240);
              }
              const staleMetrics = { ...(metrics.staleToken || { videoFrames: 0, audioActive: 0 }) };
              const staleSawAlice = rooms.find((entry) => entry.name === 'staleToken')?.room.remoteParticipants.has(aliceIdentity) || false;

              const mediaResult = {
                allFourConnected: allConnected,
                matchingVideoFrames: beforeRotation.bob.videoFrames,
                matchingVideoInboundBytes: beforeRotation.bob.videoInboundBytes,
                matchingVideoInboundPackets: beforeRotation.bob.videoInboundPackets,
                matchingAudioActive: beforeRotation.bob.audioActive,
                matchingAudioSamplesReceived: beforeRotation.bob.audioSamplesReceived,
                matchingAudioInboundBytes: beforeRotation.bob.audioInboundBytes,
                matchingAudioInboundPackets: beforeRotation.bob.audioInboundPackets,
                matchingVideoSubscriptions: beforeRotation.bob.videoSubscriptions,
                matchingAudioSubscriptions: beforeRotation.bob.audioSubscriptions,
                wrongVideoFrames: beforeRotation.wrongKey.videoFrames,
                wrongVideoInboundBytes: beforeRotation.wrongKey.videoInboundBytes,
                wrongVideoInboundPackets: beforeRotation.wrongKey.videoInboundPackets,
                wrongAudioActive: beforeRotation.wrongKey.audioActive,
                wrongAudioSamplesReceived: beforeRotation.wrongKey.audioSamplesReceived,
                wrongAudioInboundBytes: beforeRotation.wrongKey.audioInboundBytes,
                wrongAudioInboundPackets: beforeRotation.wrongKey.audioInboundPackets,
                wrongVideoSubscriptions: beforeRotation.wrongKey.videoSubscriptions,
                wrongAudioSubscriptions: beforeRotation.wrongKey.audioSubscriptions,
                missingVideoFrames: beforeRotation.missingKey.videoFrames,
                missingVideoInboundBytes: beforeRotation.missingKey.videoInboundBytes,
                missingVideoInboundPackets: beforeRotation.missingKey.videoInboundPackets,
                missingAudioActive: beforeRotation.missingKey.audioActive,
                missingAudioSamplesReceived: beforeRotation.missingKey.audioSamplesReceived,
                missingAudioInboundBytes: beforeRotation.missingKey.audioInboundBytes,
                missingAudioInboundPackets: beforeRotation.missingKey.audioInboundPackets,
                missingVideoSubscriptions: beforeRotation.missingKey.videoSubscriptions,
                missingAudioSubscriptions: beforeRotation.missingKey.audioSubscriptions,
                nextEpochVideoFrames: metrics.wrongKey.videoFrames - beforeRotation.wrongKey.videoFrames,
                nextEpochAudioActive: metrics.wrongKey.audioActive - beforeRotation.wrongKey.audioActive,
                nextEpochAudioSamplesReceived: metrics.wrongKey.audioSamplesReceived,
                nextEpochDecoded: decodedNextEpoch,
                localAudioRms,
                publisherAudioTrackMuted: Boolean(audioTrack.muted),
                publisherAudioTrackReadyState: audioTrack.readyState,
                publisherAudioStats,
                matchingAudioStats: bobAudioStats,
                staleTokenJoined,
                staleTokenJoinError,
                staleTokenIdentity,
                staleTokenSawAlice: staleSawAlice,
                staleTokenVideoFrames: staleMetrics.videoFrames,
                staleTokenAudioActive: staleMetrics.audioActive,
                staleTokenAudioSamplesReceived: staleMetrics.audioSamplesReceived,
                staleTokenVideoSubscriptions: staleMetrics.videoSubscriptions,
                staleTokenAudioSubscriptions: staleMetrics.audioSubscriptions,
                ciphertextForwarding,
                sfuReplayCheck,
              };
              const result = {
                aliceIdentity,
                bobIdentity,
                aliceRemotes,
                bobRemotes,
                aliceRemotesAfterLeave,
                leaveStatus: leaveResponse.status,
                bobDisconnectedByServer: leftRoom,
                media: mediaResult,
              };

              for (const { room } of rooms) await room.disconnect().catch(() => {});
              for (const audioContext of audioContexts) await audioContext.close().catch(() => {});
              for (const { worker } of rooms) worker.terminate();
              initialRoot.fill(0);
              nextRoot.fill(0);
              wrongRoot.fill(0);
              keyInput.conversationKey.fill(0);
              keyInput.callSecret.fill(0);
              return result;
            }""",
            payload,
        )
        result["callUi"] = call_ui
        context.close()
        browser.close()

    if payload.get("media") and not result.get("media", {}).get("allFourConnected"):
        raise RuntimeError(f"The four Orbit-issued clients did not join the same SFU room: {result}")
    if not payload.get("media") and not result.get("bothSawEachOther"):
        raise RuntimeError(f"Both Orbit-issued clients did not join the same SFU room: {result}")
    if payload.get("media"):
        forwarding = result.get("media", {}).get("ciphertextForwarding", {})
        for client in ("matchingKey", "wrongKey", "missingKey"):
            evidence = forwarding.get(client, {})
            if evidence.get("audioHashMatches", 0) < 1 or evidence.get("videoHashMatches", 0) < 1:
                raise RuntimeError(
                    f"SFU did not forward matching encrypted audio and video frame hashes to {client}: {result}"
                )
        replay = result.get("media", {}).get("sfuReplayCheck", {})
        if (
            replay.get("injectedAudioFrames", 0) < 1
            or replay.get("injectedVideoFrames", 0) < 1
            or replay.get("decodedAudioFrames", 0) < 1
            or replay.get("decodedVideoFrames", 0) < 1
            or replay.get("duplicatePlaintextAudioFrames") != 0
            or replay.get("duplicatePlaintextVideoFrames") != 0
        ):
            raise RuntimeError(f"A replayed SFU frame reached the valid-key decoder: {result}")
    if result["leaveStatus"] != 200 or not result["bobDisconnectedByServer"]:
        raise RuntimeError(f"Orbit leave did not remove the connected SFU client: {result}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
