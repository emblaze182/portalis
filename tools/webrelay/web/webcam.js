// Pictures to the doorbell: the operator's webcam as JPEG
// frames, 400 x 300 (4:3; the space below the doorbell's bell button), 4 a second,
// each frame one object in its own group on `<doorbell>/video-in`. The
// doorbell's JPEG hardware decodes them; a frame still on its way when the
// next is due is skipped, so a slow line never builds a backlog.

const WIDTH = 400;
const HEIGHT = 300;
const FPS = 4;
const QUALITY = 0.7;
const PUBLISH_RETRY_MS = 1000;

export class Webcam {
  constructor(session, doorbell, log, preview) {
    this.session = session;
    this.doorbell = doorbell;
    this.log = log;
    this.preview = preview;           // a small canvas showing what is sent, or null
    this.stopped = false;
    this.pub = null;
    this.busy = false;
    this.stats = { sent: 0, skipped: 0, bytes: 0 };
    this.lastReported = 0;
  }

  async start(alias) {
    try {
      this.stream = await navigator.mediaDevices.getUserMedia({
        video: { width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 15 } },
      });
    } catch (e) {
      this.log(`webcam: none: ${e.message}`, 'err');
      return;
    }
    if (this.stopped) { this.stopTracks(); return; }
    this.video = document.createElement('video');
    this.video.muted = true;
    this.video.playsInline = true;
    this.video.srcObject = this.stream;
    await this.video.play().catch(() => {});
    // Stopped while the camera was starting (the call ended or changed):
    // close it and start no timers, else they would run on for good.
    if (this.stopped) {
      this.video.srcObject = null;
      this.stopTracks();
      return;
    }
    this.canvas = document.createElement('canvas');
    this.canvas.width = WIDTH;
    this.canvas.height = HEIGHT;
    this.ctx2d = this.canvas.getContext('2d');
    this.publish(alias);
    this.timer = setInterval(() => this.grab(), 1000 / FPS);
    this.statTimer = setInterval(() => this.report(), 5000);
  }

  async publish(alias) {
    while (!this.stopped) {
      try {
        this.pub = await this.session.publish(this.doorbell, 'video-in', alias, {
          onEnd: () => { this.pub = null; if (!this.stopped) this.publish(alias); },
        });
        if (this.stopped) { this.pub.done(); return; }
        this.log(`webcam: sending to ${this.doorbell}/video-in, ${WIDTH} x ${HEIGHT} at ${FPS} frames a second`);
        return;
      } catch {
        await new Promise((r) => setTimeout(r, PUBLISH_RETRY_MS));
      }
    }
  }

  // The camera picture, cropped to 4:3 and scaled, as one JPEG.
  async grab() {
    if (this.stopped || !this.pub || !this.pub.live || this.video.readyState < 2) return;
    if (this.busy) { this.stats.skipped++; return; }
    this.busy = true;
    try {
      const vw = this.video.videoWidth, vh = this.video.videoHeight;
      const scale = Math.max(WIDTH / vw, HEIGHT / vh);
      const sw = WIDTH / scale, sh = HEIGHT / scale;
      this.ctx2d.drawImage(this.video, (vw - sw) / 2, (vh - sh) / 2, sw, sh, 0, 0, WIDTH, HEIGHT);
      if (this.preview) this.preview.getContext('2d').drawImage(this.canvas, 0, 0, this.preview.width, this.preview.height);
      const blob = await new Promise((r) => this.canvas.toBlob(r, 'image/jpeg', QUALITY));
      if (!blob || this.stopped || !this.pub) return;
      const bytes = new Uint8Array(await blob.arrayBuffer());
      await this.pub.send(bytes);
      this.stats.sent++;
      this.stats.bytes += bytes.length;
    } catch (e) {
      this.log(`webcam: ${e.message}`, 'err');
    } finally {
      this.busy = false;
    }
  }

  report(prefix = 'webcam: stats') {
    const s = this.stats;
    // Only while frames go out, or once at the end: a sender that sends
    // nothing stays quiet.
    if (prefix === 'webcam: stats' && s.sent === this.lastReported) return;
    this.lastReported = s.sent;
    const avg = s.sent ? Math.round(s.bytes / s.sent / 1024) : 0;
    this.log(`${prefix}: sent ${s.sent} (${avg} KB avg), skipped ${s.skipped}`);
  }

  stopTracks() {
    if (this.stream) this.stream.getTracks().forEach((t) => t.stop());
    this.stream = null;
  }

  stop() {
    if (this.stopped) return;
    this.stopped = true;
    clearInterval(this.timer);
    clearInterval(this.statTimer);
    if (this.stats.sent) this.report('webcam: call ended');
    if (this.pub) this.pub.done();
    this.pub = null;
    this.stopTracks();
    if (this.video) this.video.srcObject = null;
  }
}
