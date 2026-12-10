/**
 * Sub-cell half-block pixel renderer & Bayer-dithered glowing area curve engine
 * inspired by `tui-sdk.dev`'s `dashboard.ts` example.
 *
 * Every terminal cell holds two truecolor pixels (`▀` upper half-block) plus
 * eighth-block antialiased curve edges (`▁`..`█`) and soft radial glow.
 */

import { type Frame, type Rect, setCell } from "tui";

export const GROUND = 0x050608;
export const PANEL = 0x0c0e12;
export const RAISED = 0x191d24;
export const GRID = 0x1c2028;
export const WHITE = 0xffffff;
export const TEXT = 0xededed;
export const MUTED = 0x939ba6;
export const FAINT = 0x5c6470;
export const GREEN = 0x62c073;
export const TEAL = 0x0ac7b4;
export const BLUE = 0x52a8ff;
export const AMBER = 0xffb224;
export const RED = 0xff6166;

const UPPER = 0x2580;
const SMOOTH = 0x1000000;
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

export function hexColor(color: number): `#${string}` {
  return `#${(color & WHITE).toString(16).padStart(6, "0")}`;
}

export function mixColor(from: number, to: number, share: number): number {
  const s = share <= 0 ? 0 : share >= 1 ? 1 : share;
  const r = (from >> 16) & 255;
  const g = (from >> 8) & 255;
  const b = from & 255;
  return (
    (Math.round(r + (((to >> 16) & 255) - r) * s) << 16) |
    (Math.round(g + (((to >> 8) & 255) - g) * s) << 8) |
    Math.round(b + ((to & 255) - b) * s)
  );
}

/**
 * Reusable pixel canvas scoped to one TUI instance (zero global mutable state so
 * parallel Vitest / `createTestApp` runs never interfere with each other).
 */
export class PixelSurface {
  private pixels = new Uint32Array(0);
  private across = 0;
  private down = 0;
  private edgeX = new Int32Array(2048);
  private edgeY = new Float32Array(2048);
  private edgeColor = new Uint32Array(2048);
  private edgeAbove = new Uint32Array(2048);
  private edgeCount = 0;

  /** Prepares the pixel buffer for the current terminal frame dimensions. */
  begin(columns: number, rows: number, ground = GROUND) {
    const w = Math.max(1, columns);
    const h = Math.max(2, rows * 2);
    if (w !== this.across || h !== this.down) {
      this.across = w;
      this.down = h;
      this.pixels = new Uint32Array(w * h);
    }
    this.pixels.fill(ground);
    this.edgeCount = 0;
  }

  /** Fills a pixel rectangle `[left, right) × [top, bottom)`. */
  block(left: number, top: number, right: number, bottom: number, color: number) {
    const x0 = Math.max(0, Math.floor(left));
    const x1 = Math.min(this.across, Math.floor(right));
    const y0 = Math.max(0, Math.floor(top));
    const y1 = Math.min(this.down, Math.floor(bottom));
    for (let y = y0; y < y1; y++) {
      const row = y * this.across;
      for (let x = x0; x < x1; x++) {
        this.pixels[row + x] = color;
      }
    }
  }

  /** Alpha-blends a single pixel onto the surface, tagging partial alpha for Bayer dithering. */
  dot(x: number, y: number, color: number, alpha: number) {
    if (x < 0 || y < 0 || x >= this.across || y >= this.down || alpha <= 0) {
      return;
    }
    const at = y * this.across + x;
    const base = (this.pixels[at] ?? GROUND) & WHITE;
    this.pixels[at] = alpha >= 1 ? color : SMOOTH | mixColor(base, color, alpha);
  }

  /** Draws an elevated dark card with crisp 1-pixel chamfered corners and subtle top sheen. */
  panel(rect: Rect, fill = PANEL, accentTop?: number) {
    if (rect.columns < 2 || rect.rows < 1) return;
    const left = rect.x;
    const right = rect.x + rect.columns;
    const top = rect.y * 2;
    const bottom = (rect.y + rect.rows) * 2;
    this.block(left, top, right, bottom, fill);
    // Cut 1px corners so cards look softly rounded against GROUND
    this.block(left, top, left + 1, top + 1, GROUND);
    this.block(right - 1, top, right, top + 1, GROUND);
    this.block(left, bottom - 1, left + 1, bottom, GROUND);
    this.block(right - 1, bottom - 1, right, bottom, GROUND);
    if (accentTop !== undefined && rect.columns > 4) {
      this.block(left + 1, top, right - 1, top + 1, mixColor(fill, accentTop, 0.38));
    }
  }

  /** Draws a 1-pixel tall thin progress bar with a luminous leading edge. */
  bar(left: number, py: number, width: number, share: number, color: number, track = RAISED) {
    if (width <= 0) return;
    this.block(left, py, left + width, py + 1, track);
    const clamped = Math.max(0, Math.min(1, share));
    const filled = clamped * width;
    for (let x = 0; x < filled; x++) {
      const tone = mixColor(mixColor(color, PANEL, 0.55), mixColor(color, WHITE, 0.18), (x + 1) / Math.max(1, filled));
      this.dot(left + x, py, tone, Math.min(0.999, filled - x));
    }
  }

  /** Draws a soft radial glow clipped to a pixel rectangle. */
  glow(
    cx: number,
    cy: number,
    radius: number,
    color: number,
    strength: number,
    clip: { left: number; top: number; right: number; bottom: number },
  ) {
    const top = Math.max(clip.top, Math.floor(cy - radius));
    const bottom = Math.min(clip.bottom - 1, Math.ceil(cy + radius));
    const left = Math.max(clip.left, Math.floor(cx - radius));
    const right = Math.min(clip.right - 1, Math.ceil(cx + radius));
    for (let py = top; py <= bottom; py++) {
      for (let px = left; px <= right; px++) {
        const share = 1 - Math.hypot(px - cx, py + 0.5 - cy) / radius;
        if (share > 0) {
          this.dot(px, py, color, strength * share * share);
        }
      }
    }
  }

  /** Draws an alpha-blended pixel line clipped to `clip`. */
  line(
    x0: number,
    y0: number,
    x1: number,
    y1: number,
    color: number,
    alpha: number,
    clip: { left: number; top: number; right: number; bottom: number },
  ) {
    const dx = x1 - x0;
    const dy = y1 - y0;
    const steps = Math.max(1, Math.ceil(Math.hypot(dx, dy) * 1.4));
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const px = Math.round(x0 + dx * t);
      const py = Math.round(y0 + dy * t);
      if (px >= clip.left && px < clip.right && py >= clip.top && py < clip.bottom) {
        this.dot(px, py, color, alpha);
      }
    }
  }

  /** Draws an elliptical ring (used for Stealth onion relays & Panic shockwave blast). */
  ring(
    cx: number,
    cy: number,
    rx: number,
    ry: number,
    color: number,
    alpha: number,
    clip: { left: number; top: number; right: number; bottom: number },
  ) {
    if (rx <= 0.5 || ry <= 0.5 || alpha <= 0.01) return;
    const steps = Math.max(18, Math.ceil(Math.PI * 2 * Math.max(rx, ry) * 1.5));
    for (let i = 0; i < steps; i++) {
      const a = (i / steps) * Math.PI * 2;
      const px = Math.round(cx + Math.cos(a) * rx);
      const py = Math.round(cy + Math.sin(a) * ry);
      if (px >= clip.left && px < clip.right && py >= clip.top && py < clip.bottom) {
        this.dot(px, py, color, alpha);
      }
    }
  }

  /**
   * Draws a smooth glowing area curve with dotted horizontal gridlines, Bayer-dithered gradient
   * fill beneath the curve, eighth-block antialiased top edges, and a live tip glow.
   */
  areaCurve(rect: Rect, samples: readonly number[], maxValue: number, color: number, pulse = 0) {
    if (rect.columns < 4 || rect.rows < 2) return;
    const left = rect.x;
    const width = rect.columns;
    const top = rect.y * 2;
    const height = rect.rows * 2;
    const bottom = top + height;

    // Subtle dotted horizontal gridlines
    const midY = top + Math.floor(height * 0.5);
    for (let x = left; x < left + width; x += 2) {
      this.dot(x, midY, GRID, 0.9);
    }

    const scale = Math.max(1, maxValue);
    const bright = mixColor(color, WHITE, 0.36);
    const n = samples.length;
    const fadePx = Math.min(6, Math.floor(width / 5));

    let lastY = bottom - 0.5;
    for (let x = 0; x < width; x++) {
      // Smooth linear interpolation across history buffer
      let value = 0;
      if (n === 1) {
        value = samples[0] ?? 0;
      } else if (n > 1) {
        const pos = (x / Math.max(1, width - 1)) * (n - 1);
        const i0 = Math.floor(pos);
        const i1 = Math.min(n - 1, i0 + 1);
        const frac = pos - i0;
        // Cosine easing between adjacent points for a silky waveform
        const smooth = (1 - Math.cos(frac * Math.PI)) * 0.5;
        value = (samples[i0] ?? 0) * (1 - smooth) + (samples[i1] ?? 0) * smooth;
      }

      const norm = Math.max(0, Math.min(1, value / scale));
      const line = Math.max(top + 0.35, Math.min(bottom - 0.35, bottom - 0.5 - norm * (height - 1.2)));
      lastY = line;
      const share = x < fadePx ? x / Math.max(1, fadePx) : 1;
      const above = (this.pixels[Math.floor(line) * this.across + left + x] ?? PANEL) & WHITE;

      for (let y = Math.floor(line); y < bottom; y++) {
        const under = y + 0.5 - line;
        if (under > 0) {
          const depth = under / Math.max(1, bottom - line);
          const alpha = 0.42 * (1 - depth) ** 1.65 + 0.65 * Math.exp(-under / 1.25);
          this.dot(left + x, y, color, Math.min(0.94, alpha) * share);
        }
      }

      if (this.edgeCount < this.edgeX.length) {
        this.edgeX[this.edgeCount] = left + x;
        this.edgeY[this.edgeCount] = line;
        this.edgeColor[this.edgeCount] = mixColor(above, bright, share);
        this.edgeAbove[this.edgeCount] = above;
        this.edgeCount++;
      }
    }

    // Soft glowing beacon at the rightmost live telemetry edge
    const glowStrength = 0.42 + 0.14 * Math.sin(pulse);
    this.glow(left + width - 1, lastY, 4.2, bright, glowStrength, {
      left,
      top,
      right: left + width,
      bottom,
    });
  }

  /** Flushes the pixel buffer into terminal half-block cells, then draws antialiased curve edges. */
  flush(frame: Frame, rect: Rect) {
    const rEnd = Math.min(frame.rect.y + frame.rect.rows, rect.y + rect.rows);
    const cEnd = Math.min(frame.rect.x + frame.rect.columns, rect.x + rect.columns);
    for (let row = Math.max(0, rect.y); row < rEnd; row++) {
      for (let col = Math.max(0, rect.x); col < cEnd; col++) {
        const at = row * 2 * this.across + col;
        const upper = this.pixels[at] ?? GROUND;
        const lower = this.pixels[at + this.across] ?? GROUND;
        if (upper === lower && (upper & SMOOTH) === 0) {
          const style = frame.styles.style({ bg: hexColor(upper) });
          setCell(frame.cells, col, row, 0x20, style);
          continue;
        }
        const cell = ((row & 1) << 3) | (col & 3);
        const style = frame.styles.rgb(
          upper & WHITE,
          lower & WHITE,
          upper & SMOOTH ? ((BAYER[cell] ?? 0) + 0.5) / 16 : 0.5,
          lower & SMOOTH ? ((BAYER[cell + 4] ?? 0) + 0.5) / 16 : 0.5,
        );
        setCell(frame.cells, col, row, UPPER, style);
      }
    }
    this.flushEdges(frame);
  }

  private flushEdges(frame: Frame) {
    for (let i = 0; i < this.edgeCount; i++) {
      const x = this.edgeX[i] ?? 0;
      const y = (this.edgeY[i] ?? 0) / 2;
      const cell = Math.floor(y);
      const filled = Math.round((1 - (y - cell)) * 8);
      const row = filled > 0 ? cell : cell + 1;
      if (row >= 0 && row < frame.rect.rows && x >= 0 && x < frame.rect.columns) {
        const style = frame.styles.rgb(this.edgeColor[i] ?? 0, this.edgeAbove[i] ?? 0);
        setCell(frame.cells, x, row, UPPER + (filled > 0 ? filled : 8), style);
      }
    }
  }
}
