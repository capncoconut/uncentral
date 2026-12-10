import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createTestApp } from "tui";
import { createAgent } from "tui/agent";
import { describe, expect, test } from "vitest";
import { createUncentralTui, type DaemonTransport } from "./app.ts";
import {
  type DaemonRequest,
  type DaemonResponse,
  type DaemonSnapshot,
  encodeFrame,
  readFrame,
  readTailLogLines,
  sendDaemonRequest,
} from "./ipc.ts";

function sampleSnapshot(): DaemonSnapshot {
  return {
    pid: 4242,
    uptimeSecs: 3665,
    state: "seeding",
    headline: "Uncentral · Sharing 1 models · 12.4 GB this month",
    adaptiveReason: "AC power · balanced mode",
    identityFingerprint: "9f4c2a1b8e03",
    pointsTotal: 640,
    streakDays: 9,
    badgesCount: 3,
    signedProofsCount: 24,
    sharedBytesMonth: 12_400_000_000,
    totalBytesUploaded: 48_000_000_000,
    currentUploadBps: 8_500_000,
    maxUploadBps: 25_000_000,
    totalConnectedPeers: 4,
    seederRunning: true,
    mirrorEndpoint: "http://127.0.0.1:7869",
    sharingEnabled: true,
    strength: "Balanced",
    stealthMode: false,
    socks5Proxy: null,
    panicActive: false,
    scanning: false,
    models: [
      {
        id: "hf:Qwen/Qwen3-0.6B-FP8@e5be0803",
        name: "Qwen/Qwen3-0.6B-FP8",
        repoId: "Qwen/Qwen3-0.6B-FP8",
        revision: "e5be0803",
        ecosystem: "Hugging Face",
        sizeBytes: 1_078_885_538,
        license: "Apache-2.0",
        autoSeedEligible: true,
        verified: true,
        corrupted: false,
        seedingEnabled: true,
        uploadedBytes: 12_400_000_000,
        uploadBps: 8_500_000,
        connectedPeers: 4,
        estimatedSeeders: 2,
        magnetUri: "magnet:?xt=urn:btmh:1220" + "a".repeat(64),
      },
      {
        id: "hf-dataset:evil/trojan@main",
        name: "dataset:evil/trojan",
        repoId: "evil/trojan",
        revision: "main",
        ecosystem: "Hugging Face Dataset",
        sizeBytes: 4096,
        license: "MIT",
        autoSeedEligible: true,
        verified: false,
        corrupted: true,
        quarantineReason: "loader.py: blocked executable dataset script",
        seedingEnabled: false,
        uploadedBytes: 0,
        uploadBps: 0,
        connectedPeers: 0,
        estimatedSeeders: 1,
      },
    ],
    activeDownloads: [],
    endangeredOpenFace: [
      {
        repoId: "open-thoughts/OpenThoughts3-1.2M",
        repoType: "dataset",
        revision: "rev123",
        sizeBytes: 28_200_000_000,
        license: "apache-2.0",
        seederCount: 0,
        health: "endangered",
        verifiedWitnesses: 1,
        infohashV2: "b".repeat(64),
        magnetUri: "magnet:?xt=urn:btmh:1220" + "b".repeat(64),
      },
    ],
  };
}

describe("uncentral-tui", () => {
  test("renders live hosting status, toggles model seeding, and blocks quarantined models", async () => {
    const sent: DaemonRequest[] = [];
    let snap = sampleSnapshot();
    const transport: DaemonTransport = {
      async send(req) {
        sent.push(req);
        if (req.cmd === "set_model_seeding") {
          snap = {
            ...snap,
            models: snap.models.map((m) =>
              m.id === req.model_query ? { ...m, seedingEnabled: req.enabled } : m,
            ),
          };
          return { status: "ack", message: "Updated seeding", snapshot: snap };
        }
        return { status: "ack", message: "OK", snapshot: snap };
      },
    };

    const tui = createUncentralTui({ transport, initialSnapshot: snap });
    const app = createTestApp({
      columns: 110,
      rows: 26,
      mouse: true,
      view: tui.view,
      keys: tui.keys,
    });

    const screenText = app.screen().join("\n");
    expect(screenText).toContain("UNCENTRAL");
    expect(screenText).toContain("[HOSTING]");
    expect(screenText).toContain("Qwen/Qwen3-0.6B-FP8");
    expect(screenText).toContain("[QUARANTINED]");

    // Toggle first model off with Enter
    app.press("enter");
    await Promise.resolve();
    expect(sent).toContainEqual({
      cmd: "set_model_seeding",
      model_query: "hf:Qwen/Qwen3-0.6B-FP8@e5be0803",
      enabled: false,
    });

    // Moving down to the quarantined dataset and pressing Enter refuses to send IPC
    app.press("down");
    app.press("enter");
    await Promise.resolve();
    expect(sent).toHaveLength(1);
    expect(app.screen().join("\n")).toContain("Quarantined");
  });

  test("Rescue tab surfaces OpenFace endangered dataset and triggers rescue download", async () => {
    const sent: DaemonRequest[] = [];
    const snap = sampleSnapshot();
    const transport: DaemonTransport = {
      async send(req) {
        sent.push(req);
        return { status: "ack", message: "Queued rescue", snapshot: snap };
      },
    };

    const tui = createUncentralTui({ transport, initialSnapshot: snap });
    const app = createTestApp({
      columns: 110,
      rows: 26,
      view: tui.view,
      keys: tui.keys,
    });

    app.press("2");
    expect(tui.getTab()).toBe("rescue");
    const screenText = app.screen().join("\n");
    expect(screenText).toContain("open-thoughts/OpenThoughts3-1.2M");
    expect(screenText).toContain("1 Ed25519");

    app.press("enter");
    await Promise.resolve();
    expect(sent).toContainEqual({
      cmd: "start_download",
      repo_id: "open-thoughts/OpenThoughts3-1.2M",
      rev: "rev123",
      is_dataset: true,
      magnet: "magnet:?xt=urn:btmh:1220" + "b".repeat(64),
    });
  });

  test("tui/agent drives Node controls and Panic dialog requires explicit confirmation", async () => {
    const sent: DaemonRequest[] = [];
    let snap = sampleSnapshot();
    const transport: DaemonTransport = {
      async send(req) {
        sent.push(req);
        if (req.cmd === "set_strength") {
          snap = { ...snap, strength: req.strength };
        } else if (req.cmd === "set_stealth") {
          snap = { ...snap, stealthMode: req.enabled };
        } else if (req.cmd === "panic_stop") {
          snap = { ...snap, panicActive: true, sharingEnabled: false };
        }
        return { status: "ack", message: "Applied", snapshot: snap };
      },
    };

    const tui = createUncentralTui({ transport, initialSnapshot: snap });
    const app = createTestApp({
      columns: 110,
      rows: 28,
      view: tui.view,
      keys: tui.keys,
    });

    // Switch to Node tab & drive via tui/agent
    app.press("3");
    expect(tui.getTab()).toBe("node");

    const agent = createAgent(app, {
      allow: (step) => step.component !== "dialog",
    });
    const before = agent.snapshot();
    const labels = before.components.map((c) => c.label);
    expect(labels).toContain("Sharing enabled");
    expect(labels).toContain("Seeding strength");
    expect(labels).toContain("Quick install");

    const res = agent.act({
      steps: [
        { ref: "Seeding strength", action: "select", args: ["Helpful"] },
        { ref: "Quick install", action: "type", args: ["Qwen/Qwen3-0.6B-FP8"] },
        { ref: "Quick install", action: "submit", args: [] },
      ],
    });
    expect(res.ok).toBe(true);
    await Promise.resolve();
    expect(sent.some((r) => r.cmd === "set_strength" && r.strength === "Helpful")).toBe(true);
    expect(
      sent.some((r) => r.cmd === "start_download" && r.repo_id === "Qwen/Qwen3-0.6B-FP8"),
    ).toBe(true);

    // While Quick install Input has focus, typing '!' must NOT accidentally open Panic dialog
    app.press("!");
    expect(tui.isPanicDialogOpen()).toBe(false);

    // Move focus off the Input, then '!' opens the Panic confirmation Dialog
    app.focus("rescan-btn");
    app.press("!");
    expect(tui.isPanicDialogOpen()).toBe(true);
    expect(app.screen().join("\n")).toContain("Activate Panic stop?");
    app.press("escape");
    expect(tui.isPanicDialogOpen()).toBe(false);
    expect(sent.some((r) => r.cmd === "panic_stop")).toBe(false);

    // Re-open Panic dialog and confirm via Tab + Enter
    app.press("!");
    expect(tui.isPanicDialogOpen()).toBe(true);
    app.press("tab");
    app.press("enter");
    await Promise.resolve();
    expect(tui.isPanicDialogOpen()).toBe(false);
    expect(sent).toContainEqual({ cmd: "panic_stop", rotate_identity: false });
  });

  test("IPC client speaks exact 4-byte BE length-prefixed JSON over Unix socket & tails logs", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "uncentral-tui-test-"));
    const sockPath = path.join(tmpDir, "uncentral-daemon.sock");
    const logPath = path.join(tmpDir, "daemon.log");
    fs.writeFileSync(logPath, "line 1\nline 2\nline 3\n", "utf8");

    expect(readTailLogLines(logPath, 2)).toEqual(["line 2", "line 3"]);

    const server = net.createServer((conn) => {
      void readFrame<DaemonRequest>(conn, 2000).then((req) => {
        const reply: DaemonResponse =
          req.cmd === "ping"
            ? { status: "pong", pid: 999, uptime_secs: 42 }
            : { status: "error", message: "unexpected" };
        conn.write(encodeFrame(reply));
      });
    });

    await new Promise<void>((resolve) => server.listen(sockPath, resolve));
    try {
      const resp = await sendDaemonRequest(
        { cmd: "ping" },
        {
          cacheDir: tmpDir,
          runtimeDir: tmpDir,
          socketPath: sockPath,
          endpointPath: path.join(tmpDir, "ep"),
          logPath,
        },
        2000,
      );
      expect(resp).toEqual({ status: "pong", pid: 999, uptime_secs: 42 });
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("2D swarm physics spawns peer constellation, emits ballistic packets, and blasts Panic shockwave", () => {
    const snap = sampleSnapshot();
    const tui = createUncentralTui({
      transport: { async send() { return { status: "ack", message: "ok", snapshot: snap }; } },
      initialSnapshot: snap,
    });
    const app = createTestApp({
      columns: 120,
      rows: 28,
      fps: 30,
      view: tui.view,
      keys: tui.keys,
    });

    // Advance 15 frames (~0.5s) so peers orbit outward and emit ballistic data pieces
    for (let i = 0; i < 15; i++) {
      app.advance(33);
    }
    expect(tui.swarm.peers).toHaveLength(snap.totalConnectedPeers);
    expect(tui.swarm.packets.length).toBeGreaterThan(0);
    expect(app.screen().join("\n")).toContain("SWARM FIELD");

    // Manual 'g' impulse triggers radial shockwave
    app.press("g");
    expect(tui.swarm.shockwaveEnergy).toBeGreaterThan(0.5);

    // Stealth mode switches constellation label to ONION RING
    tui.setSnapshot({ ...snap, stealthMode: true });
    app.advance(33);
    expect(app.screen().join("\n")).toContain("ONION RING");

    // Panic mode fires shockwave and scatters/clears all active peers & packets
    tui.setSnapshot({ ...snap, panicActive: true, sharingEnabled: false, totalConnectedPeers: 0 });
    app.advance(33);
    expect(tui.swarm.peers).toHaveLength(0);
    expect(tui.swarm.packets).toHaveLength(0);
    expect(tui.swarm.shockwaveEnergy).toBeGreaterThan(0.5);
  });
});
