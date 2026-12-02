// Video on the test desk (Stage 8): the doorbell's `video` track, one
// group per keyframe interval on its own subgroup stream, each object an
// H.264 access unit in Annex B form. Decoded by WebCodecs VideoDecoder and
// drawn on a canvas. Decoding starts at the first keyframe.

export class VideoView {
  constructor(canvas, log, onStats) {
    this.canvas = canvas;
    this.ctx2d = canvas.getContext('2d');
    this.log = log;
    this.onStats = onStats;
    this.stats = { frames: 0, keys: 0, decoded: 0, bytes: 0 };
    this.decoder = null;
    this.waitKey = true;
    this.statsTimer = setInterval(() => this.onStats(this.stats), 1000);
  }

  // The codec string from the SPS: avc1.PPCCLL (profile, constraints, level).
  static codecFrom(au) {
    for (let i = 0; i + 7 < au.length; i++) {
      if (au[i] === 0 && au[i + 1] === 0 && au[i + 2] === 1 && (au[i + 3] & 0x1f) === 7) {
        const hex = (b) => b.toString(16).padStart(2, '0');
        return `avc1.${hex(au[i + 4])}${hex(au[i + 5])}${hex(au[i + 6])}`;
      }
    }
    return null;
  }

  static isKey(au) {
    for (let i = 0; i + 3 < au.length; i++) {
      if (au[i] === 0 && au[i + 1] === 0 && au[i + 2] === 1) {
        const t = au[i + 3] & 0x1f;
        if (t === 5) return true;
        if (t === 1) return false;
      }
    }
    return false;
  }

  receive(group, object, payload, ts48) {
    this.stats.frames++;
    // Test hook: tools/webrelay/test saves the H.264 stream it receives.
    if (globalThis.videoRecord) globalThis.videoRecord.push(Array.from(payload));
    this.stats.bytes += payload.length;
    const key = VideoView.isKey(payload);
    if (key) this.stats.keys++;
    if (this.waitKey && !key) return;
    if (!this.decoder || this.decoder.state === 'closed') {
      const codec = VideoView.codecFrom(payload);
      if (!codec) return;
      this.decoder = new VideoDecoder({
        output: (frame) => this.draw(frame),
        error: (e) => { this.log(`video: decoder: ${e.message}`, 'err'); this.waitKey = true; },
      });
      this.decoder.configure({ codec, optimizeForLatency: true });   // no description: Annex B
      this.log(`video: decoding ${codec}`);
    }
    this.waitKey = false;
    const timestamp = ts48 !== null ? Math.round(ts48 * 1000 / 48) : (group * 15 + object) * 66667;
    try {
      this.decoder.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp, data: payload }));
    } catch (e) {
      this.log(`video: ${e.message}`, 'err');
      this.waitKey = true;
    }
  }

  draw(frame) {
    if (this.canvas.width !== frame.displayWidth) {
      this.canvas.width = frame.displayWidth;
      this.canvas.height = frame.displayHeight;
    }
    this.ctx2d.drawImage(frame, 0, 0);
    frame.close();
    this.stats.decoded++;
  }

  stop() {
    clearInterval(this.statsTimer);
    if (this.decoder && this.decoder.state !== 'closed') this.decoder.close();
    this.ctx2d.clearRect(0, 0, this.canvas.width, this.canvas.height);
  }
}
