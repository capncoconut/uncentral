/**
 * Real-time 2D force-directed P2P swarm physics simulation for `uncentral-tui`.
 *
 * Models connected BitTorrent peers as spring-tethered orbiting particles with mutual
 * Coulomb repulsion, ballistic data-piece packets with luminous comet trails & arrival
 * ripples, Stealth onion-relay ring geometry, and an explosive radial Panic shockwave.
 */

import type { Rect } from "tui";
import {
  AMBER,
  BLUE,
  FAINT,
  GREEN,
  mixColor,
  type PixelSurface,
  RED,
  TEAL,
  WHITE,
} from "./canvas.ts";

export interface PeerParticle {
  id: number;
  /** Normalized coordinates relative to center (`[-1, 1]` horizontally & vertically). */
  x: number;
  y: number;
  vx: number;
  vy: number;
  orbitRadius: number;
  orbitAngle: number;
  orbitSpeed: number;
  /** Impact glow energy `[0, 1]` spiked whenever an uploaded piece lands on this peer. */
  flash: number;
}

export interface PiecePacket {
  peerId: number;
  progress: number;
  speed: number;
  arcSign: number;
  color: number;
}

export interface SwarmStepInput {
  dtSec: number;
  peerCount: number;
  uploadBps: number;
  maxUploadBps: number;
  stealthMode: boolean;
  paused: boolean;
  panicActive: boolean;
}

/** Deterministic fast PRNG so tests and visual runs stay reproducible and allocation-free. */
function nextRand(seed: number): [number, number] {
  const next = (seed * 1664525 + 1013904223) % 4294967296;
  return [next, next / 4294967296];
}

export class SwarmSimulation {
  peers: PeerParticle[] = [];
  packets: PiecePacket[] = [];
  /** Shockwave radius `[0, 2.2]` triggered on Panic stop or manual impulse. */
  shockwaveRadius = 0;
  shockwaveEnergy = 0;
  shockwaveColor = GREEN;
  private nextPeerId = 1;
  private seed = 0x5eed1234;
  private spawnAccum = 0;
  private wasPanic = false;

  private rand(): number {
    const [next, val] = nextRand(this.seed);
    this.seed = next;
    return val;
  }

  /** Fires a radial kinetic shockwave outward from the local node (e.g. Panic or Rescan pulse). */
  triggerImpulse(strength: number, color: number) {
    this.shockwaveRadius = 0.06;
    this.shockwaveEnergy = Math.min(1, Math.max(0.25, strength));
    this.shockwaveColor = color;
    for (const p of this.peers) {
      const dist = Math.max(0.12, Math.hypot(p.x, p.y));
      p.vx += (p.x / dist) * strength * 2.8;
      p.vy += (p.y / dist) * strength * 2.8;
      p.flash = Math.min(1, p.flash + strength * 0.7);
    }
  }

  /** Advances spring-tether, repulsion, orbital drift, ballistic packets, and shockwaves. */
  step(input: SwarmStepInput) {
    const dt = Math.min(0.05, Math.max(0.001, input.dtSec));

    if (input.panicActive && !this.wasPanic) {
      this.triggerImpulse(1.0, RED);
      this.packets = [];
    }
    this.wasPanic = input.panicActive;

    // 1. Reconcile active peer particle count (0..14)
    const targetCount = input.panicActive ? 0 : Math.min(14, Math.max(0, Math.round(input.peerCount)));
    while (this.peers.length < targetCount) {
      const angle = (this.nextPeerId * 2.399963) % (Math.PI * 2); // golden angle spread
      const orbitRadius = 0.54 + this.rand() * 0.32;
      const sign = this.nextPeerId % 2 === 0 ? 1 : -1;
      this.peers.push({
        id: this.nextPeerId++,
        x: Math.cos(angle) * 0.14,
        y: Math.sin(angle) * 0.14,
        vx: Math.cos(angle) * 1.15,
        vy: Math.sin(angle) * 1.15,
        orbitRadius,
        orbitAngle: angle,
        orbitSpeed: sign * (0.28 + this.rand() * 0.25),
        flash: 0.85,
      });
    }
    if (this.peers.length > targetCount) {
      this.peers = this.peers.slice(0, targetCount);
    }

    // 2. Peer forces: radial spring tether + mutual Coulomb repulsion + angular drift + damping
    const stiffness = input.stealthMode ? 10.5 : 7.5;
    const damping = input.paused ? 5.8 : 3.2;

    for (let i = 0; i < this.peers.length; i++) {
      const p = this.peers[i];
      if (!p) continue;
      if (!input.paused) {
        p.orbitAngle += p.orbitSpeed * dt * (input.stealthMode ? 0.65 : 1.0);
      }
      // In Stealth mode, peers align cleanly onto a single crisp onion relay ring
      const desiredR = input.stealthMode ? 0.72 : p.orbitRadius;
      const tx = Math.cos(p.orbitAngle) * desiredR;
      const ty = Math.sin(p.orbitAngle) * desiredR;

      let fx = (tx - p.x) * stiffness;
      let fy = (ty - p.y) * stiffness;

      // Mutual repulsion so peers organically space out without clumping
      for (let j = 0; j < this.peers.length; j++) {
        if (i === j) continue;
        const other = this.peers[j];
        if (!other) continue;
        const dx = p.x - other.x;
        const dy = p.y - other.y;
        const d2 = dx * dx + dy * dy + 0.035;
        if (d2 < 0.36) {
          const force = 0.085 / d2;
          const invD = 1 / Math.sqrt(d2);
          fx += dx * invD * force;
          fy += dy * invD * force;
        }
      }

      // Semi-implicit Euler integration with exponential damping
      p.vx = (p.vx + fx * dt) * Math.exp(-damping * dt);
      p.vy = (p.vy + fy * dt) * Math.exp(-damping * dt);
      p.x = Math.max(-0.96, Math.min(0.96, p.x + p.vx * dt));
      p.y = Math.max(-0.92, Math.min(0.92, p.y + p.vy * dt));
      p.flash = Math.max(0, p.flash - dt * 2.2);
    }

    // 3. Emit ballistic piece packets proportional to live upload bandwidth
    if (!input.paused && !input.panicActive && this.peers.length > 0 && input.uploadBps > 0) {
      const load = Math.min(1, input.uploadBps / Math.max(1_000_000, input.maxUploadBps));
      const packetsPerSec = 1.4 + load * 6.5;
      this.spawnAccum += packetsPerSec * dt;
      while (this.spawnAccum >= 1 && this.packets.length < 22) {
        this.spawnAccum -= 1;
        const idx = Math.floor(this.rand() * this.peers.length);
        const target = this.peers[idx];
        if (target) {
          this.packets.push({
            peerId: target.id,
            progress: 0,
            speed: 1.15 + load * 0.9 + this.rand() * 0.4,
            arcSign: this.rand() > 0.5 ? 1 : -1,
            color: input.stealthMode ? BLUE : this.rand() > 0.35 ? GREEN : TEAL,
          });
        }
      }
    } else {
      this.spawnAccum = 0;
    }

    // 4. Advance packets along curved arcs and trigger peer arrival flash
    const alive: PiecePacket[] = [];
    for (const pkt of this.packets) {
      pkt.progress += pkt.speed * dt;
      const peer = this.peers.find((p) => p.id === pkt.peerId);
      if (!peer) continue;
      if (pkt.progress >= 1) {
        peer.flash = 1.0;
        // Subtle momentum kick on piece delivery!
        const dist = Math.max(0.15, Math.hypot(peer.x, peer.y));
        peer.vx += (peer.x / dist) * 0.22;
        peer.vy += (peer.y / dist) * 0.22;
      } else {
        alive.push(pkt);
      }
    }
    this.packets = alive;

    // 5. Expand & decay shockwave ring
    if (this.shockwaveEnergy > 0.01) {
      this.shockwaveRadius += dt * 2.4;
      this.shockwaveEnergy *= Math.exp(-3.1 * dt);
      if (this.shockwaveEnergy <= 0.02 || this.shockwaveRadius > 1.8) {
        this.shockwaveEnergy = 0;
      }
    }
  }

  /** Renders the live force-directed peer constellation onto `surface` inside `rect`. */
  draw(
    surface: PixelSurface,
    rect: Rect,
    state: {
      stealthMode: boolean;
      paused: boolean;
      panicActive: boolean;
      pulse: number;
    },
  ) {
    if (rect.columns < 6 || rect.rows < 3) return;
    const clip = {
      left: rect.x,
      top: rect.y * 2,
      right: rect.x + rect.columns,
      bottom: (rect.y + rect.rows) * 2,
    };
    const cx = (clip.left + clip.right - 1) * 0.5;
    const cy = (clip.top + clip.bottom - 1) * 0.5;
    const rx = Math.max(2, (clip.right - clip.left) * 0.44);
    const ry = Math.max(2, (clip.bottom - clip.top) * 0.42);

    const coreColor = state.panicActive
      ? RED
      : state.stealthMode
        ? BLUE
        : state.paused
          ? AMBER
          : GREEN;

    // Subtle orbital guide ring (brighter blue onion ring in Stealth mode)
    surface.ring(
      cx,
      cy,
      rx * 0.72,
      ry * 0.72,
      state.stealthMode ? BLUE : FAINT,
      state.stealthMode ? 0.34 : 0.16,
      clip,
    );

    // Shockwave ring on Panic / Rescan impulse
    if (this.shockwaveEnergy > 0.02) {
      surface.ring(
        cx,
        cy,
        rx * this.shockwaveRadius,
        ry * this.shockwaveRadius,
        this.shockwaveColor,
        Math.min(0.95, this.shockwaveEnergy),
        clip,
      );
    }

    // Peer tethers + glowing peer particles
    for (const p of this.peers) {
      const px = cx + p.x * rx;
      const py = cy + p.y * ry;
      const tetherAlpha = 0.14 + p.flash * 0.25;
      surface.line(cx, cy, px, py, state.stealthMode ? BLUE : TEAL, tetherAlpha, clip);

      const peerColor = mixColor(state.stealthMode ? BLUE : TEAL, WHITE, p.flash * 0.65);
      surface.glow(px, py, 1.8 + p.flash * 1.4, peerColor, 0.55 + p.flash * 0.4, clip);
      surface.dot(Math.round(px), Math.round(py), WHITE, 0.7 + p.flash * 0.3);
    }

    // Ballistic piece packets with 3-tap comet trails along quadratic Bezier arcs
    for (const pkt of this.packets) {
      const peer = this.peers.find((p) => p.id === pkt.peerId);
      if (!peer) continue;
      const ex = cx + peer.x * rx;
      const ey = cy + peer.y * ry;
      // Perpendicular control point for graceful curved trajectory
      const mx = (cx + ex) * 0.5 - (ey - cy) * 0.22 * pkt.arcSign;
      const my = (cy + ey) * 0.5 + (ex - cx) * 0.22 * pkt.arcSign;

      for (let trail = 2; trail >= 0; trail--) {
        const t = Math.max(0, pkt.progress - trail * 0.09);
        const omt = 1 - t;
        const bx = omt * omt * cx + 2 * omt * t * mx + t * t * ex;
        const by = omt * omt * cy + 2 * omt * t * my + t * t * ey;
        const alpha = trail === 0 ? 0.98 : trail === 1 ? 0.58 : 0.26;
        const col = trail === 0 ? mixColor(pkt.color, WHITE, 0.45) : pkt.color;
        surface.dot(Math.round(bx), Math.round(by), col, alpha);
      }
    }

    // Local Uncentral node core at center with breathing radial glow
    const coreBreath = state.paused || state.panicActive ? 0 : 0.2 * Math.sin(state.pulse);
    surface.glow(cx, cy, 2.8 + coreBreath * 2, coreColor, 0.72 + coreBreath * 0.2, clip);
    surface.dot(Math.round(cx), Math.round(cy), WHITE, 0.95);
  }
}
