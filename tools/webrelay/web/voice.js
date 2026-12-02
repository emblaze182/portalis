// Voice on the test desk (Stage 7): the operator's microphone with
// the browser's own echo cancellation, noise suppression and gain control,
// encoded by WebCodecs to Opus in 20 ms packets, sent to the doorbell as
// datagram objects on `<doorbell>/audio-in`; the doorbell's `audio-out`
// decoded by WebCodecs and played with a small jitter buffer.
//
// Playing and sending are independent: a browser that can decode but
// not capture still plays the doorbell. The microphone is read with
// MediaStreamTrackProcessor where it exists (Chrome, Edge), otherwise with an
// AudioWorklet (Safari). The AudioContext is the page's own, created at the
// login click: Safari keeps audio silent unless it was started by a click.

const JITTER_S = 0.06;          // playout delay after a gap
const PUBLISH_RETRY_MS = 500;   // the doorbell subscribes when it goes green
const FRAME = 960;              // 20 ms at 48 kHz, for the AudioWorklet path

// Copies the microphone in 128-sample blocks to the main thread.
const TAP_WORKLET = `
class Tap extends AudioWorkletProcessor {
  process(inputs) {
    const ch = inputs[0] && inputs[0][0];
    if (ch) this.port.postMessage(ch.slice(0));
    return true;
  }
}
registerProcessor('doorbell-tap', Tap);
`;

// The microphone on the AudioWorklet path, opened once per page and kept:
// Safari delivers silence from a microphone opened again in the same
// AudioContext after the previous one was stopped.
let sharedMic = null;

async function openSharedMic(ctx) {
  if (sharedMic && sharedMic.ctx === ctx && sharedMic.stream.getAudioTracks().some((t) => t.readyState === 'live')) {
    return sharedMic;
  }
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
  });
  if (!sharedMic || sharedMic.ctx !== ctx) {
    const url = URL.createObjectURL(new Blob([TAP_WORKLET], { type: 'text/javascript' }));
    await ctx.audioWorklet.addModule(url);
  }
  const source = ctx.createMediaStreamSource(stream);
  const node = new AudioWorkletNode(ctx, 'doorbell-tap');
  const mute = ctx.createGain();
  mute.gain.value = 0;                            // pulls the worklet without playing the microphone
  source.connect(node).connect(mute).connect(ctx.destination);
  sharedMic = { ctx, stream, source, node, mute };
  return sharedMic;
}

export function voiceSupport() {
  return {
    AudioDecoder: 'AudioDecoder' in window,
    AudioEncoder: 'AudioEncoder' in window,
    MediaStreamTrackProcessor: 'MediaStreamTrackProcessor' in window,
    AudioWorklet: typeof AudioWorkletNode !== 'undefined',
  };
}

// One 20 ms Opus frame of silence, sent when nothing else went out for
// SILENCE_AFTER_MS.
const OPUS_SILENCE = new Uint8Array([0xf8, 0xff, 0xfe]);
const SILENCE_AFTER_MS = 900;

export class Voice {
  constructor(session, doorbell, ctx, log, onStats) {
    this.session = session;
    this.doorbell = doorbell;
    this.ctx = ctx;
    this.log = log;
    this.onStats = onStats;
    this.stats = { sent: 0, received: 0, lost: 0, decoded: 0, played: 0, encoded: 0, silence: 0 };
    this.sentAt = 0;
    this.micSq = 0; this.micN = 0; this.chunkBytes = 0; this.chunkMax = 0;   // debug
    this.micBlocks = 0;
    this.sendErrors = 0;
    this.stopped = false;
    this.group = 0;
    this.next = 0;
    this.lastGroup = null;
  }

  // send = false: only play (a monitor desk).
  async start(alias, send = true) {
    const can = voiceSupport();
    this.log(`voice: ${Object.entries(can).map(([k, v]) => `${k} ${v ? 'yes' : 'NO'}`).join(', ')}, audio ${this.ctx.state} at ${this.ctx.sampleRate} Hz`);
    this.ctx.resume().catch(() => {});
    let ticks = 0;
    this.statsTimer = setInterval(() => {
      if (send) this.keepAlive();
      this.onStats(this.stats);
      if (++ticks % 5 === 0) this.report();
    }, 1000);
    const cfg = { codec: 'opus', sampleRate: 48000, numberOfChannels: 1 };
    if (can.AudioDecoder) AudioDecoder.isConfigSupported(cfg).then(
      (r) => this.log(`voice: Opus decoding supported: ${r.supported}`), (e) => this.log(`voice: Opus decoding check failed: ${e.message}`, 'err'));
    if (can.AudioEncoder) AudioEncoder.isConfigSupported({ ...cfg, bitrate: 24000 }).then(
      (r) => this.log(`voice: Opus encoding supported: ${r.supported}`), (e) => this.log(`voice: Opus encoding check failed: ${e.message}`, 'err'));
    this.ctx.onstatechange = () => this.log(`voice: audio is ${this.ctx.state}`);

    // Playing: needs only AudioDecoder.
    if (can.AudioDecoder) {
      this.decoder = new AudioDecoder({
        output: (data) => this.play(data),
        error: (e) => this.log(`voice: decoder: ${e.message}`, 'err'),
      });
      try {
        this.decoder.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 1 });
      } catch (e) {
        this.log(`voice: this browser cannot decode Opus: ${e.message}`, 'err');
        this.decoder = null;
      }
    } else {
      this.log('voice: this browser has no AudioDecoder: the doorbell cannot be heard', 'err');
    }

    if (!send) return;
    // The track to the doorbell in any case: without a microphone it
    // carries silence, so the doorbell sees that the desk is there.
    this.publish(alias);
    // Sending: AudioEncoder, and a way to read the microphone.
    if (!can.AudioEncoder || !(can.MediaStreamTrackProcessor || can.AudioWorklet)) {
      this.log('voice: this browser cannot send voice (no AudioEncoder or no way to read the microphone): silence is sent', 'err');
      return;
    }
    this.encoder = new AudioEncoder({
      output: (chunk) => this.sendChunk(chunk),
      error: (e) => this.log(`voice: encoder: ${e.message}`, 'err'),
    });
    try {
      if (can.MediaStreamTrackProcessor) {
        this.stream = await navigator.mediaDevices.getUserMedia({
          audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
        });
        if (this.stopped) { this.stopTracks(); return; }
        const track = this.stream.getAudioTracks()[0];
        this.reader = new MediaStreamTrackProcessor({ track }).readable.getReader();
        this.pump();
      } else {
        await this.tap();
      }
    } catch (e) {
      this.log(`voice: no microphone: ${e.message}: silence is sent`, 'err');
    }
  }

  configureEncoder(sampleRate, channels) {
    this.encoder.configure({
      codec: 'opus', sampleRate, numberOfChannels: channels,
      bitrate: 24000, opus: { frameDuration: 20000, usedtx: true, useinbandfec: true, packetlossperc: 5 },
    });
  }

  async publish(alias) {
    while (!this.stopped) {
      try {
        this.pub = await this.session.publish(this.doorbell, 'audio-in', alias, {
          onEnd: () => { this.pub = null; if (!this.stopped) this.publish(alias); },
        });
        if (this.stopped) { this.pub.done(); return; }
        this.log(`voice: sending to ${this.doorbell}/audio-in`);
        return;
      } catch (e) {
        await new Promise((r) => setTimeout(r, PUBLISH_RETRY_MS));
      }
    }
  }

  // Chrome, Edge: AudioData straight from the microphone track.
  async pump() {
    let configured = false;
    for (;;) {
      const { value, done } = await this.reader.read().catch(() => ({ done: true }));
      if (done || this.stopped) { if (value) value.close(); return; }
      if (!configured) {
        this.configureEncoder(value.sampleRate, value.numberOfChannels);
        configured = true;
      }
      this.encoder.encode(value);
      value.close();
    }
  }

  // Safari: an AudioWorklet copies the microphone out (kept open across
  // calls); 20 ms at a time it becomes an AudioData for the encoder.
  async tap() {
    const mic = await openSharedMic(this.ctx);
    const rate = this.ctx.sampleRate;
    const frame = Math.round(rate / 50);
    this.configureEncoder(rate, 1);
    this.mic = mic;
    let buf = new Float32Array(frame), fill = 0, timestamp = 0;
    mic.node.port.onmessage = ({ data }) => {
      if (this.stopped) return;
      this.micBlocks++;
      let i = 0;
      while (i < data.length) {
        const n = Math.min(frame - fill, data.length - i);
        buf.set(data.subarray(i, i + n), fill);
        for (let k = i; k < i + n; k++) this.micSq += data[k] * data[k];
        this.micN += n;
        fill += n;
        i += n;
        if (fill === frame) {
          this.encoder.encode(new AudioData({
            format: 'f32-planar', sampleRate: rate, numberOfFrames: frame, numberOfChannels: 1, timestamp, data: buf,
          }));
          timestamp += Math.round(frame * 1e6 / rate);
          buf = new Float32Array(frame);
          fill = 0;
        }
      }
    };
    this.log(`voice: microphone through an AudioWorklet at ${rate} Hz (${mic.stream.getAudioTracks()[0].label || 'microphone'})`);
  }

  report(prefix = 'voice: stats') {
    const v = this.stats;
    const mic = this.micN ? (10 * Math.log10(this.micSq / this.micN + 1e-12)).toFixed(1) : 'n/a';
    const avg = v.encoded ? (this.chunkBytes / v.encoded).toFixed(1) : 0;
    this.log(`${prefix}: mic blocks ${this.micBlocks}, sent ${v.sent} + ${v.silence} silence (encoded ${v.encoded}, ${avg} B avg, max ${this.chunkMax}), received ${v.received}, decoded ${v.decoded}, played ${v.played}, lost ${v.lost}, microphone ${mic} dBFS, audio ${this.ctx.state}, published ${!!(this.pub && this.pub.live)}`);
    this.micSq = 0; this.micN = 0;
  }

  sendChunk(chunk) {
    this.stats.encoded++;
    this.chunkBytes += chunk.byteLength;
    this.chunkMax = Math.max(this.chunkMax, chunk.byteLength);
    if (!this.pub || !this.pub.live || chunk.byteLength <= 2) return;   // DTX frames are not sent
    const data = new Uint8Array(chunk.byteLength);
    chunk.copyTo(data);
    const ts48 = Math.round(chunk.timestamp * 48 / 1000);              // µs to 48 kHz
    try {
      this.pub.sendDatagram(this.group++, ts48, data).catch((e) => this.sendError(e));
      this.stats.sent++;
      this.sentAt = performance.now();
    } catch (e) {
      this.sendError(e);
    }
  }

  // The doorbell takes 11 s without a voice packet as a desk that is gone.
  // The encoder pauses while the operator is silent (DTX), and
  // there may be no microphone at all: when nothing went out for
  // SILENCE_AFTER_MS, one Opus frame of silence goes out.
  keepAlive() {
    if (!this.pub || !this.pub.live || performance.now() - this.sentAt < SILENCE_AFTER_MS) return;
    this.sentAt = performance.now();
    const ts48 = Math.round(performance.now() * 48);
    try {
      this.pub.sendDatagram(this.group++, ts48, OPUS_SILENCE).catch((e) => this.sendError(e));
      this.stats.silence++;
    } catch (e) {
      this.sendError(e);
    }
  }

  sendError(e) {
    if (this.sendErrors++ === 0) this.log(`voice: sending failed: ${e.message || e}`, 'err');
  }

  // A datagram object of the doorbell's `audio-out`.
  receive(group, ts48, payload) {
    if (this.stopped || !this.decoder || this.decoder.state !== 'configured') return;
    if (this.lastGroup !== null && group > this.lastGroup + 1 && group - this.lastGroup < 50) {
      this.stats.lost += group - this.lastGroup - 1;
    }
    this.lastGroup = group;
    this.stats.received++;
    const timestamp = ts48 !== null ? Math.round(ts48 * 1000 / 48) : group * 20000;
    this.decoder.decode(new EncodedAudioChunk({ type: 'key', timestamp, data: payload }));
  }

  play(data) {
    this.stats.decoded++;
    const buffer = this.ctx.createBuffer(1, data.numberOfFrames, data.sampleRate);
    try {
      data.copyTo(buffer.getChannelData(0), { planeIndex: 0, format: 'f32-planar' });
    } catch {
      data.copyTo(buffer.getChannelData(0), { planeIndex: 0 });         // already mono float
    }
    data.close();
    // Test hook: tools/webrelay/test records what the desk plays.
    if (globalThis.voiceRecord) globalThis.voiceRecord.push(Array.from(buffer.getChannelData(0)));
    const src = this.ctx.createBufferSource();
    src.buffer = buffer;
    src.connect(this.ctx.destination);
    const now = this.ctx.currentTime;
    if (this.next < now + 0.005) this.next = now + JITTER_S;           // after a gap or DTX
    src.start(this.next);
    this.next += buffer.duration;
    this.stats.played++;
  }

  stopTracks() {
    if (this.stream) for (const t of this.stream.getTracks()) t.stop();
  }

  stop() {
    this.report('voice: call ended');
    this.stopped = true;
    clearInterval(this.statsTimer);
    if (this.reader) this.reader.cancel().catch(() => {});
    if (this.mic) this.mic.node.port.onmessage = null;   // the shared microphone stays open
    this.stopTracks();
    for (const c of [this.encoder, this.decoder]) {
      if (c && c.state !== 'closed') c.close();
    }
    if (this.pub) this.pub.done();
    // The AudioContext is the page's; it stays.
  }
}
