/**
 * Polished interactive TUI built with `tui-sdk.dev` (`tui`) and our sub-cell pixel
 * surface renderer (`canvas.ts`): cut-corner dark cards, Bayer-dithered glowing
 * throughput curves, 1-pixel gradient KPI meters, raised keycap pills, and full
 * keyboard + mouse + `tui/agent` accessibility.
 */

import {
  Button,
  center,
  createSpring,
  defaultTheme,
  Dialog,
  type Frame,
  Input,
  inset,
  type Key,
  matchesShortcut,
  mergeThemes,
  RadioGroup,
  type Rect,
  ScrollArea,
  split,
  Switch,
  Table,
  type TableColumn,
  type TableRow,
  Tabs,
  text,
  type Theme,
  truncate,
} from "tui";
import {
  AMBER,
  BLUE,
  FAINT,
  GREEN,
  GROUND,
  hexColor,
  MUTED,
  PANEL,
  PixelSurface,
  RAISED,
  RED,
  TEAL,
  TEXT,
  WHITE,
} from "./canvas.ts";
import {
  type DaemonEndangeredEntry,
  type DaemonModelSnapshot,
  type DaemonRequest,
  type DaemonResponse,
  type DaemonSnapshot,
  formatBytes,
  formatDuration,
  formatSpeed,
  type SeedingStrength,
} from "./ipc.ts";
import { SwarmSimulation } from "./physics.ts";

export type TabId = "models" | "rescue" | "node" | "logs";

export interface DaemonTransport {
  send(req: DaemonRequest): Promise<DaemonResponse>;
}

export interface UncentralTuiOptions {
  transport: DaemonTransport;
  initialSnapshot?: DaemonSnapshot | null;
  initialLogs?: string[];
  onRedraw?: () => void;
  onQuit?: () => void;
}

const STRENGTH_ORDER: readonly SeedingStrength[] = ["Gentle", "Balanced", "Helpful"];

const C_GROUND = hexColor(GROUND);
const C_PANEL = hexColor(PANEL);
const C_RAISED = hexColor(RAISED);
const C_WHITE = hexColor(WHITE);
const C_TEXT = hexColor(TEXT);
const C_MUTED = hexColor(MUTED);
const C_FAINT = hexColor(FAINT);
const C_GREEN = hexColor(GREEN);
const C_TEAL = hexColor(TEAL);
const C_BLUE = hexColor(BLUE);
const C_AMBER = hexColor(AMBER);
const C_RED = hexColor(RED);

/** Custom dark theme aligned with Uncentral's elevated `#0c0e12` panel surfaces. */
export const UNCENTRAL_THEME: Theme = mergeThemes(defaultTheme, {
  primary: { fg: C_GREEN, bold: true },
  success: { fg: C_GREEN, bold: true },
  warning: { fg: C_AMBER, bold: true },
  destructive: { fg: C_RED, bold: true },
  info: { fg: C_BLUE },
  muted: { fg: C_MUTED },
  heading: { fg: C_WHITE, bold: true },
  border: { fg: "#2a313c", bg: C_PANEL },
  focusBorder: { fg: C_GREEN, bg: C_PANEL },
  highlight: { fg: C_WHITE, bg: "#18242c", bold: true },
  selected: { fg: C_GREEN, bg: "#122019", bold: true },
  selection: { bg: "#17222b" },
  active: { fg: C_WHITE, bg: "#1d2630", bold: true },
  hover: { bg: "#141921" },
  surface: { bg: C_RAISED },
});

const MODEL_COLUMNS: readonly TableColumn[] = [
  { label: "STATE", width: 14 },
  { label: "MODEL" },
  { label: "SIZE", width: 10, align: "right" },
  { label: "PEERS", width: 6, align: "right" },
  { label: "UP", width: 11, align: "right" },
  { label: "LICENSE / VERIFY", width: 24 },
];

const RESCUE_COLUMNS: readonly TableColumn[] = [
  { label: "TYPE", width: 9 },
  { label: "REPO" },
  { label: "SIZE", width: 10, align: "right" },
  { label: "SEEDERS", width: 8, align: "right" },
  { label: "LICENSE", width: 14 },
  { label: "WITNESS", width: 12 },
];

export interface UncentralTuiController {
  view: (frame: Frame) => void;
  keys: (key: Key, frame: Frame) => boolean;
  setSnapshot: (snapshot: DaemonSnapshot | null, errorMsg?: string) => void;
  setLogs: (lines: string[]) => void;
  getTab: () => TabId;
  isPanicDialogOpen: () => boolean;
  swarm: SwarmSimulation;
}

function maxOfArray(values: readonly number[]): number {
  let m = 0;
  for (let i = 0; i < values.length; i++) {
    const v = values[i] ?? 0;
    if (v > m) m = v;
  }
  return m;
}

function seedHistoryFrom(bps: number): number[] {
  if (bps <= 0) return Array.from({ length: 24 }, () => 0);
  // Seed a subtle realistic leading curve so the chart looks smooth on frame 1
  return Array.from({ length: 24 }, (_, idx) => {
    const wave = 0.84 + 0.14 * Math.sin(idx * 0.45) + 0.06 * Math.cos(idx * 0.9);
    return Math.max(0, Math.round(bps * wave));
  });
}

export function createUncentralTui(options: UncentralTuiOptions): UncentralTuiController {
  const surface = new PixelSurface();
  const swarm = new SwarmSimulation();
  let snapshot: DaemonSnapshot | null = options.initialSnapshot ?? null;
  let logLines: string[] = options.initialLogs ? [...options.initialLogs] : [];
  let activeTab: TabId = "models";
  let installDraft = "";
  let installAsDataset = false;
  let panicDialogOpen = false;
  let statusNotice = snapshot ? "" : "Connecting to Uncentral daemon…";
  let uploadHistory: number[] = seedHistoryFrom(snapshot?.currentUploadBps ?? 0);

  // Real damped harmonic oscillator springs for physical momentum
  const smoothUpload = createSpring(snapshot?.currentUploadBps ?? 0, {
    stiffness: 130,
    damping: 18,
  });
  const smoothPeers = createSpring(snapshot?.totalConnectedPeers ?? 0, {
    stiffness: 160,
    damping: 20,
  });
  const curveEnergy = createSpring(
    snapshot && snapshot.sharingEnabled && !snapshot.panicActive ? 1 : 0,
    { stiffness: 115, damping: 16 },
  );
  const tabIndicatorX = createSpring(1, { stiffness: 280, damping: 24 });
  const tabIndicatorW = createSpring(12, { stiffness: 280, damping: 24 });
  const dialogScale = createSpring(0.7, { stiffness: 320, damping: 22 });

  const onRedraw = options.onRedraw;
  const onQuit = options.onQuit;

  const notifyRedraw = (): void => {
    if (onRedraw) {
      onRedraw();
    }
  };

  const setSnapshot = (next: DaemonSnapshot | null, errorMsg?: string) => {
    snapshot = next;
    if (next) {
      uploadHistory = [...uploadHistory.slice(-47), next.currentUploadBps];
      smoothUpload.to(next.currentUploadBps);
      smoothPeers.to(next.totalConnectedPeers);
      curveEnergy.to(next.sharingEnabled && !next.panicActive ? 1 : 0.08);
      if (!errorMsg && statusNotice.startsWith("Daemon offline")) {
        statusNotice = "";
      }
    } else if (errorMsg) {
      curveEnergy.to(0);
      statusNotice = errorMsg;
    }
    notifyRedraw();
  };

  const setLogs = (lines: string[]) => {
    logLines = lines;
    notifyRedraw();
  };

  const dispatch = (req: DaemonRequest, optimisticNotice?: string) => {
    if (optimisticNotice) {
      statusNotice = optimisticNotice;
      notifyRedraw();
    }
    void options.transport
      .send(req)
      .then((resp) => {
        if (resp.status === "ack") {
          statusNotice = resp.message;
          if (resp.snapshot) {
            setSnapshot(resp.snapshot);
          } else {
            notifyRedraw();
          }
        } else if (resp.status === "snapshot") {
          setSnapshot(resp.snapshot);
        } else if (resp.status === "error") {
          statusNotice = `Error: ${resp.message}`;
          notifyRedraw();
        }
      })
      .catch((err) => {
        statusNotice = `Daemon error: ${err instanceof Error ? err.message : String(err)}`;
        notifyRedraw();
      });
  };

  const toggleModelById = (id: string) => {
    const model = snapshot?.models.find((m) => m.id === id);
    if (!model) return;
    if (model.corrupted) {
      statusNotice = `Quarantined: ${model.quarantineReason ?? "hash or safety check failed"}`;
      notifyRedraw();
      return;
    }
    const nextEnabled = !model.seedingEnabled;
    dispatch(
      { cmd: "set_model_seeding", model_query: model.id, enabled: nextEnabled },
      `${nextEnabled ? "Enabling" : "Pausing"} ${model.name}…`,
    );
  };

  const rescueEndangeredById = (repoKey: string) => {
    const entry = (snapshot?.endangeredOpenFace ?? []).find(
      (e) => `${e.repoType}:${e.repoId}` === repoKey,
    );
    if (!entry) return;
    dispatch(
      {
        cmd: "start_download",
        repo_id: entry.repoId,
        rev: entry.revision || "main",
        is_dataset: entry.repoType === "dataset",
        magnet: entry.magnetUri || null,
      },
      `Queueing rescue download for ${entry.repoId}…`,
    );
  };

  const submitQuickInstall = (rawValue: string) => {
    const raw = rawValue.trim();
    if (!raw) return;
    const isMagnet = raw.startsWith("magnet:?");
    let repoId = raw;
    let magnet: string | null = null;
    if (isMagnet) {
      magnet = raw;
      const dnMatch = /[?&]dn=([^&]+)/i.exec(raw);
      repoId = dnMatch ? decodeURIComponent(dnMatch[1]).replace(/\+/g, " ") : "p2p/magnet-asset";
    }
    installDraft = "";
    dispatch(
      {
        cmd: "start_download",
        repo_id: repoId,
        rev: "main",
        is_dataset: installAsDataset,
        magnet,
      },
      `Queued download for ${repoId}…`,
    );
  };

  const cycleStrength = () => {
    if (!snapshot) return;
    const idx = STRENGTH_ORDER.indexOf(snapshot.strength);
    const next = STRENGTH_ORDER[(idx + 1) % STRENGTH_ORDER.length];
    dispatch({ cmd: "set_strength", strength: next }, `Setting strength to ${next}…`);
  };

  const statusMeta = (): { label: string; glyph: string; colorNum: number; colorHex: `#${string}` } => {
    if (!snapshot) {
      return { label: "OFFLINE", glyph: "○", colorNum: AMBER, colorHex: C_AMBER };
    }
    if (snapshot.panicActive) {
      return { label: "PANIC", glyph: "◆", colorNum: RED, colorHex: C_RED };
    }
    if (snapshot.stealthMode) {
      return { label: "STEALTH", glyph: "◐", colorNum: BLUE, colorHex: C_BLUE };
    }
    if (!snapshot.sharingEnabled) {
      return { label: "PAUSED", glyph: "◔", colorNum: AMBER, colorHex: C_AMBER };
    }
    if (snapshot.seederRunning) {
      return { label: "HOSTING", glyph: "●", colorNum: GREEN, colorHex: C_GREEN };
    }
    return { label: "IDLE", glyph: "○", colorNum: MUTED, colorHex: C_MUTED };
  };

  const modelRows = (): TableRow[] => {
    if (!snapshot) return [];
    return snapshot.models.map((m: DaemonModelSnapshot) => {
      const stateTag = m.corrupted
        ? "[QUARANTINED]"
        : m.seedingEnabled && m.magnetUri
          ? "[HOSTING]"
          : m.seedingEnabled
            ? "[INDEXING]"
            : "[PAUSED]";
      const verifyTag = m.corrupted
        ? "MISMATCH"
        : m.verified
          ? "✓ verified"
          : m.magnetUri
            ? "hashed"
            : "pending";
      return {
        value: m.id,
        cells: [
          stateTag,
          m.name,
          formatBytes(m.sizeBytes),
          String(m.connectedPeers),
          formatSpeed(m.uploadBps),
          `${m.license} · ${verifyTag}`,
        ],
      };
    });
  };

  const rescueRows = (): TableRow[] => {
    const entries = snapshot?.endangeredOpenFace ?? [];
    return entries.map((e: DaemonEndangeredEntry) => ({
      value: `${e.repoType}:${e.repoId}`,
      cells: [
        e.repoType === "dataset" ? "dataset" : "model",
        e.repoId,
        formatBytes(e.sizeBytes),
        String(e.seederCount),
        e.license || "unknown",
        `${e.verifiedWitnesses} Ed25519`,
      ],
    }));
  };

  function view(frame: Frame) {
    const { columns, rows } = frame.rect;
    const pulse = frame.time * 2.4;
    const dtSec = frame.delta > 0 ? frame.delta / 1000 : 1 / 30;
    const shownBps = Math.max(0, smoothUpload.update(frame));
    const shownPeers = Math.round(Math.max(0, smoothPeers.update(frame)));
    const energy = Math.max(0, Math.min(1.15, curveEnergy.update(frame)));
    const meta = statusMeta();

    // Advance real 2D peer-constellation & ballistic packet physics every frame
    swarm.step({
      dtSec,
      peerCount: snapshot?.totalConnectedPeers ?? 0,
      uploadBps: snapshot?.currentUploadBps ?? 0,
      maxUploadBps: snapshot?.maxUploadBps ?? 40_000_000,
      stealthMode: snapshot?.stealthMode ?? false,
      paused: !(snapshot?.sharingEnabled ?? false),
      panicActive: snapshot?.panicActive ?? false,
    });

    const showTelemetryDeck =
      rows >= 22 && columns >= 74 && (activeTab === "models" || activeTab === "rescue");
    const showSwarmField = showTelemetryDeck && columns >= 98;

    // Update spring-gliding tab indicator target based on rendered tab labels
    const modelsCount = snapshot?.models.length ?? 0;
    const rescueCount = snapshot?.endangeredOpenFace?.length ?? 0;
    const tabItems = [
      { value: "models", label: `1 Models (${modelsCount})` },
      { value: "rescue", label: `2 Rescue (${rescueCount})` },
      { value: "node", label: "3 Node" },
      { value: "logs", label: "4 Logs" },
    ];
    let tabOffset = 1;
    for (const item of tabItems) {
      if (item.value === activeTab) {
        tabIndicatorX.to(tabOffset);
        tabIndicatorW.to(item.label.length);
        break;
      }
      tabOffset += item.label.length + 2;
    }
    const indX = tabIndicatorX.update(frame);
    const indW = tabIndicatorW.update(frame);

    // 1. Prepare pixel surface for cut-corner cards, 2D swarm physics, glowing curve, and 1px bars
    surface.begin(columns, rows, GROUND);

    const layoutSizes = showTelemetryDeck ? [1, 2, 6, 1, -1, 2] : [1, 2, -1, 2];
    const parts = split(frame.rect, "rows", layoutSizes);
    const topBarRect = parts[0];
    const tabRegionRect = parts[1];
    const [tabBarRect, tabLineRect] = split(tabRegionRect, "rows", [1, 1]);
    const deckRect = showTelemetryDeck ? parts[2] : null;
    const bodyRect = showTelemetryDeck ? parts[4] : parts[2];
    const footerRect = showTelemetryDeck ? parts[5] : parts[3];

    // Spring-gliding luminous underline directly beneath the active tab
    surface.bar(
      Math.max(0, Math.round(indX)),
      tabLineRect.y * 2,
      Math.max(2, Math.round(indW)),
      1,
      meta.colorNum,
      GROUND,
    );

    // Pre-draw pixel geometry onto `surface` BEFORE flushing once to cells
    let kpiCards: Rect[] = [];
    let swarmCard: Rect | null = null;
    let chartCard: Rect | null = null;

    if (deckRect) {
      let leftDeck: Rect;
      let rightDeck: Rect;
      if (showSwarmField) {
        const kpiWidth = Math.min(48, Math.max(36, Math.floor(deckRect.columns * 0.4)));
        const swarmWidth = Math.min(30, Math.max(22, Math.floor(deckRect.columns * 0.25)));
        const [k, , sw, , ch] = split(deckRect, "columns", [kpiWidth, 1, swarmWidth, 1, -1]);
        leftDeck = k;
        swarmCard = sw;
        rightDeck = ch;
      } else {
        const kpiWidth = Math.min(54, Math.max(36, Math.floor(deckRect.columns * 0.44)));
        const [k, , ch] = split(deckRect, "columns", [kpiWidth, 1, -1]);
        leftDeck = k;
        rightDeck = ch;
      }

      const [rowA, rowB] = split(leftDeck, "rows", [3, 3]);
      const [k0, , k1] = split(rowA, "columns", [-1, 1, -1]);
      const [k2, , k3] = split(rowB, "columns", [-1, 1, -1]);
      kpiCards = [k0, k1, k2, k3];
      chartCard = rightDeck;

      for (const card of kpiCards) {
        surface.panel(card, PANEL);
      }

      // Draw 1px luminous spring-driven bars inside KPI cards
      const cap = Math.max(1, snapshot?.maxUploadBps ?? 1);
      const capRatio = snapshot ? Math.min(1, shownBps / cap) : 0;
      surface.bar(k0.x + 2, (k0.y + 2) * 2 + 1, Math.max(2, k0.columns - 4), capRatio, meta.colorNum);

      const hostingCount = snapshot
        ? snapshot.models.filter((m) => m.seedingEnabled && Boolean(m.magnetUri)).length
        : 0;
      const totalModels = Math.max(1, snapshot?.models.length ?? 1);
      surface.bar(
        k1.x + 2,
        (k1.y + 2) * 2 + 1,
        Math.max(2, k1.columns - 4),
        snapshot ? hostingCount / totalModels : 0,
        BLUE,
      );

      const monthBytes = snapshot?.sharedBytesMonth ?? 0;
      const monthGoal = 100_000_000_000;
      surface.bar(
        k2.x + 2,
        (k2.y + 2) * 2 + 1,
        Math.max(2, k2.columns - 4),
        Math.min(1, monthBytes / monthGoal),
        TEAL,
      );

      const streak = snapshot?.streakDays ?? 0;
      surface.bar(
        k3.x + 2,
        (k3.y + 2) * 2 + 1,
        Math.max(2, k3.columns - 4),
        Math.min(1, streak / 30),
        AMBER,
      );

      // Middle card: 2D Force-Directed P2P Swarm Physics Canvas
      if (swarmCard) {
        surface.panel(swarmCard, PANEL);
        const swarmPlot: Rect = {
          x: swarmCard.x + 1,
          y: swarmCard.y + 1,
          columns: Math.max(6, swarmCard.columns - 2),
          rows: Math.max(3, swarmCard.rows - 1),
        };
        swarm.draw(surface, swarmPlot, {
          stealthMode: snapshot?.stealthMode ?? false,
          paused: !(snapshot?.sharingEnabled ?? false),
          panicActive: snapshot?.panicActive ?? false,
          pulse,
        });
      }

      // Right card: glowing throughput area curve scaled by spring `energy`
      surface.panel(chartCard, PANEL);
      const chartPlot: Rect = {
        x: chartCard.x + 2,
        y: chartCard.y + 1,
        columns: Math.max(4, chartCard.columns - 4),
        rows: Math.max(2, chartCard.rows - 2),
      };
      const peakBps = Math.max(1_000_000, Math.max(snapshot?.maxUploadBps ?? 0, maxOfArray(uploadHistory)));
      const scaledSamples = uploadHistory.map((v) => v * energy);
      surface.areaCurve(chartPlot, scaledSamples, peakBps, meta.colorNum, pulse);
    }

    // Main body card background (chamfered dark panel)
    const bodyAccent =
      activeTab === "rescue" ? AMBER : activeTab === "node" && snapshot?.panicActive ? RED : undefined;
    surface.panel(bodyRect, PANEL, bodyAccent);

    // Flush the entire pixel layer to cells first so crisp text & components sit cleanly on top
    surface.flush(frame, frame.rect);

    // 2. Top chrome bar
    drawTopBar(frame, topBarRect, meta, pulse);

    // 3. Tab strip
    Tabs.Root(
      frame,
      {
        id: "main-tabs",
        label: "Sections",
        items: tabItems,
        value: activeTab,
        onValueChange: (next) => {
          if (next === "models" || next === "rescue" || next === "node" || next === "logs") {
            activeTab = next;
          }
        },
      },
      (root) => {
        Tabs.List(root, tabBarRect);
      },
    );

    // 4. Overlay crisp typography on KPI cards + Swarm Field + Glowing Throughput Chart
    if (deckRect && kpiCards.length === 4 && chartCard) {
      drawKpiLabels(frame, kpiCards, meta, shownBps, shownPeers);
      if (swarmCard) {
        const label = snapshot?.stealthMode ? "ONION RING" : "SWARM FIELD";
        const right = `${swarm.packets.length} pkt`;
        const w = Math.max(1, swarmCard.columns - 4);
        text(frame, swarmCard.x + 2, swarmCard.y, label, {
          fg: C_FAINT,
          bg: C_PANEL,
          bold: true,
        });
        if (w > label.length + right.length + 1) {
          text(frame, swarmCard.x + 2 + w - right.length, swarmCard.y, right, {
            fg: snapshot?.stealthMode ? C_BLUE : C_TEAL,
            bg: C_PANEL,
          });
        }
      }
      drawChartLabels(frame, chartCard, meta);
    }

    // 5. Active tab interactive content inside the cut-corner body panel
    const innerBody = {
      x: bodyRect.x + 2,
      y: bodyRect.y + 1,
      columns: Math.max(10, bodyRect.columns - 4),
      rows: Math.max(4, bodyRect.rows - 2),
    };
    if (activeTab === "models") {
      drawModelsTab(frame, innerBody, meta);
    } else if (activeTab === "rescue") {
      drawRescueTab(frame, innerBody);
    } else if (activeTab === "node") {
      drawNodeTab(frame, innerBody);
    } else {
      drawLogsTab(frame, innerBody);
    }

    // 6. Footer notice + raised keycap pills
    drawFooter(frame, footerRect);

    // 7. Panic confirmation Dialog overlay with spring pop-in
    if (panicDialogOpen) {
      const scale = Math.max(0.75, Math.min(1.04, dialogScale.update(frame)));
      const targetW = Math.min(Math.max(46, columns - 8), 64);
      const dialogWidth = Math.max(44, Math.min(columns - 2, Math.round(targetW * scale)));
      const dialogHeight = Math.min(9, Math.max(7, rows - 4));
      const dialogRect = center(frame.rect, dialogWidth, dialogHeight);
      Dialog.Root(
        frame,
        {
          id: "panic-dialog",
          label: "Confirm panic stop",
          title: "⚠ Activate Panic stop?",
          open: panicDialogOpen,
          dismissible: true,
          theme: { border: { fg: C_RED, bg: C_PANEL }, focusBorder: { fg: C_RED, bg: C_PANEL } },
          onOpenChange: (open) => {
            panicDialogOpen = open;
          },
        },
        (root) => {
          Dialog.Content(root, dialogRect, (part) => {
            const inner = part.rect;
            const [copyRect, , btnRow] = split(inset(inner, 1), "rows", [2, -1, 1]);
            text(
              frame,
              copyRect.x,
              copyRect.y,
              truncate("Kills uncentral-seeder, wipes transient caches & daemon.log.", copyRect.columns),
              { fg: C_TEXT, bg: C_PANEL },
            );
            text(
              frame,
              copyRect.x,
              copyRect.y + 1,
              truncate("Your encrypted local proofs stay safe unless rotated.", copyRect.columns),
              { fg: C_MUTED, bg: C_PANEL },
            );
            const [cancelRect, , confirmRect] = split(btnRow, "columns", [12, 2, -1]);
            Button.Root(
              frame,
              {
                id: "panic-cancel",
                label: "Cancel",
                autoFocus: true,
                onPress: () => {
                  panicDialogOpen = false;
                },
              },
              (btn) => Button.Content(btn, cancelRect),
            );
            Button.Root(
              frame,
              {
                id: "panic-confirm",
                label: "Confirm panic stop",
                theme: { primary: { fg: C_RED, bold: true } },
                onPress: () => {
                  panicDialogOpen = false;
                  dispatch({ cmd: "panic_stop", rotate_identity: false }, "Executing Panic stop…");
                },
              },
              (btn) => Button.Content(btn, confirmRect),
            );
          });
        },
      );
    }
  }

  function drawTopBar(
    frame: Frame,
    rect: Rect,
    meta: { label: string; glyph: string; colorHex: `#${string}` },
    pulse: number,
  ) {
    const dotBright = Math.sin(pulse) > -0.35;
    let cx = rect.x + 1;
    text(frame, cx, rect.y, meta.glyph, {
      fg: dotBright ? meta.colorHex : C_MUTED,
      bg: C_GROUND,
      bold: true,
    });
    cx += 2;
    text(frame, cx, rect.y, "UNCENTRAL", { fg: C_WHITE, bg: C_GROUND, bold: true });
    cx += 11;
    const badge = ` [${meta.label}] `;
    text(frame, cx, rect.y, badge, { fg: meta.colorHex, bg: C_RAISED, bold: true });
    cx += badge.length + 2;

    if (snapshot) {
      const right = `id ${snapshot.identityFingerprint} · ${snapshot.strength.toLowerCase()}`;
      const avail = Math.max(0, rect.columns - (cx - rect.x) - right.length - 3);
      if (avail > 10) {
        const metaStr = `pid ${snapshot.pid} · up ${formatDuration(snapshot.uptimeSecs)}${snapshot.scanning ? " · indexing…" : ""}`;
        text(frame, cx, rect.y, truncate(metaStr, avail), { fg: C_MUTED, bg: C_GROUND });
      }
      text(
        frame,
        rect.x + Math.max(0, rect.columns - right.length - 1),
        rect.y,
        truncate(right, rect.columns),
        { fg: C_FAINT, bg: C_GROUND },
      );
    } else {
      text(
        frame,
        cx,
        rect.y,
        truncate("waiting for uncentral-daemon.sock (or run with --demo)", Math.max(0, rect.columns - cx)),
        { fg: C_MUTED, bg: C_GROUND },
      );
    }
  }

  function drawKpiLabels(
    frame: Frame,
    cards: Rect[],
    meta: { colorHex: `#${string}` },
    shownBps: number,
    shownPeers: number,
  ) {
    const hosting = snapshot
      ? snapshot.models.filter((m) => m.seedingEnabled && Boolean(m.magnetUri)).length
      : 0;

    const specs = [
      {
        title: "UPLOAD",
        value: formatSpeed(shownBps),
        sub: snapshot ? `/${formatSpeed(snapshot.maxUploadBps)}` : "offline",
        accent: meta.colorHex,
      },
      {
        title: "SWARM",
        value: `${shownPeers} ${shownPeers === 1 ? "peer" : "peers"}`,
        sub: snapshot ? `${hosting}/${snapshot.models.length} live` : "0 models",
        accent: C_BLUE,
      },
      {
        title: "SHARED",
        value: formatBytes(snapshot?.sharedBytesMonth ?? 0),
        sub: snapshot ? `${formatBytes(snapshot.totalBytesUploaded)} tot` : "0 B tot",
        accent: C_TEAL,
      },
      {
        title: "POINTS",
        value: `${(snapshot?.pointsTotal ?? 0).toLocaleString("en-US")} pts`,
        sub: snapshot ? `${snapshot.streakDays}d · ${snapshot.signedProofsCount}p` : "anon",
        accent: C_AMBER,
      },
    ];

    for (let i = 0; i < 4; i++) {
      const card = cards[i];
      const spec = specs[i];
      if (!card || !spec) continue;
      const w = Math.max(1, card.columns - 4);
      text(frame, card.x + 2, card.y, truncate(spec.title, w), { fg: C_FAINT, bg: C_PANEL });
      const subTrim = truncate(spec.sub, Math.max(1, w - spec.title.length - 1));
      if (w > spec.title.length + 2) {
        text(frame, card.x + 2 + w - subTrim.length, card.y, subTrim, {
          fg: spec.accent,
          bg: C_PANEL,
        });
      }
      text(frame, card.x + 2, card.y + 1, truncate(spec.value, w), {
        fg: C_WHITE,
        bg: C_PANEL,
        bold: true,
      });
    }
  }

  function drawChartLabels(
    frame: Frame,
    card: Rect,
    meta: { label: string; colorHex: `#${string}` },
  ) {
    const w = Math.max(1, card.columns - 4);
    const peak = maxOfArray(uploadHistory);
    const title = "SWARM THROUGHPUT";
    const right = `peak ${formatSpeed(peak)}`;
    text(frame, card.x + 2, card.y, title, { fg: C_FAINT, bg: C_PANEL, bold: true });
    if (w > title.length + right.length + 2) {
      text(frame, card.x + 2 + w - right.length, card.y, right, {
        fg: meta.colorHex,
        bg: C_PANEL,
      });
    }
  }

  function drawModelsTab(
    frame: Frame,
    rect: Rect,
    meta: { colorHex: `#${string}` },
  ) {
    const [headRow, bodyArea] = split(rect, "rows", [1, -1]);
    const liveCount = snapshot
      ? snapshot.models.filter((m) => m.seedingEnabled && Boolean(m.magnetUri)).length
      : 0;
    const headerLeft = snapshot?.scanning
      ? "LOCAL MODELS · INDEXING…"
      : `LOCAL MODELS · ${liveCount} HOSTING`;
    const headerRight = "Enter / Space to toggle seeding";
    text(frame, headRow.x, headRow.y, headerLeft, { fg: C_WHITE, bg: C_PANEL, bold: true });
    if (headRow.columns > headerLeft.length + headerRight.length + 2) {
      text(
        frame,
        headRow.x + headRow.columns - headerRight.length,
        headRow.y,
        headerRight,
        { fg: C_FAINT, bg: C_PANEL },
      );
    }

    const rows = modelRows();
    const downloads = snapshot?.activeDownloads ?? [];
    const dlHeight = downloads.length > 0 ? Math.min(4, downloads.length + 1) : 0;
    const [tableRect, dlRect] =
      dlHeight > 0 ? split(bodyArea, "rows", [-1, dlHeight]) : [bodyArea, null];

    if (rows.length === 0) {
      text(
        frame,
        tableRect.x,
        tableRect.y + 1,
        truncate(
          snapshot?.scanning
            ? "Scanning local Hugging Face, Ollama, LM Studio, and MLX caches…"
            : "No local open-weight models detected yet. Press 2 for Rescue or 3 to install.",
          tableRect.columns,
        ),
        { fg: C_MUTED, bg: C_PANEL },
      );
    } else {
      Table.Root(
        frame,
        {
          id: "models-table",
          label: "Local models",
          autoFocus: true,
          typeahead: false,
          columns: MODEL_COLUMNS,
          rows,
          style: { bg: C_PANEL, fg: C_TEXT },
          onValueChange: (val) => toggleModelById(val),
        },
        (root) => {
          Table.Content(root, tableRect);
        },
      );
    }

    if (dlRect && downloads.length > 0) {
      text(frame, dlRect.x, dlRect.y, "ACTIVE TRANSFERS", {
        fg: meta.colorHex,
        bg: C_PANEL,
        bold: true,
      });
      for (let i = 0; i < Math.min(downloads.length, dlRect.rows - 1); i++) {
        const job = downloads[i];
        const line = `  ● [${job.status}] ${job.repoId}${job.isDataset ? " (dataset)" : ""} via ${job.source} — ${job.message}`;
        text(frame, dlRect.x, dlRect.y + 1 + i, truncate(line, dlRect.columns), {
          fg: job.status === "failed" ? C_RED : C_TEXT,
          bg: C_PANEL,
        });
      }
    }
  }

  function drawRescueTab(frame: Frame, rect: Rect) {
    const [headRow, tableRect] = split(rect, "rows", [1, -1]);
    const left = "▲ OPENFACE ENDANGERED · PINNED ED25519 VERIFIED";
    const right = "Enter to install & rescue";
    text(frame, headRow.x, headRow.y, truncate(left, headRow.columns), {
      fg: C_AMBER,
      bg: C_PANEL,
      bold: true,
    });
    if (headRow.columns > left.length + right.length + 2) {
      text(frame, headRow.x + headRow.columns - right.length, headRow.y, right, {
        fg: C_FAINT,
        bg: C_PANEL,
      });
    }

    const rows = rescueRows();
    if (rows.length === 0) {
      text(
        frame,
        tableRect.x,
        tableRect.y + 1,
        truncate(
          snapshot?.stealthMode
            ? "Stealth mode active — configure a SOCKS5 proxy and press r to fetch OpenFace endangered repos."
            : "No pinned-witness OpenFace endangered repos loaded yet. Press r to refresh.",
          tableRect.columns,
        ),
        { fg: C_MUTED, bg: C_PANEL },
      );
      return;
    }

    Table.Root(
      frame,
      {
        id: "rescue-table",
        label: "Endangered OpenFace models",
        autoFocus: true,
        typeahead: false,
        columns: RESCUE_COLUMNS,
        rows,
        style: { bg: C_PANEL, fg: C_TEXT },
        onValueChange: (val) => rescueEndangeredById(val),
      },
      (root) => {
        Table.Content(root, tableRect);
      },
    );
  }

  function drawNodeTab(frame: Frame, rect: Rect) {
    const [headRow, formArea] = split(rect, "rows", [1, -1]);
    text(frame, headRow.x, headRow.y, "NODE CONTROLS & QUICK INSTALL", {
      fg: C_WHITE,
      bg: C_PANEL,
      bold: true,
    });

    const padded = {
      x: formArea.x,
      y: formArea.y + 1,
      columns: formArea.columns,
      rows: Math.max(1, formArea.rows - 1),
    };
    const [
      shareRow,
      ,
      strengthLabelRow,
      strengthRow,
      ,
      stealthRow,
      ,
      installLabelRow,
      installRow,
      datasetRow,
      ,
      btnRow,
    ] = split(padded, "rows", [1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1]);

    Switch.Root(
      frame,
      {
        id: "sharing-switch",
        label: "Sharing enabled",
        autoFocus: true,
        checked: snapshot?.sharingEnabled ?? false,
        style: { bg: C_PANEL, fg: C_TEXT },
        onCheckedChange: (checked) =>
          dispatch(
            { cmd: "set_sharing", enabled: checked },
            checked ? "Enabling sharing…" : "Pausing sharing…",
          ),
      },
      (root) => Switch.Content(root, shareRow),
    );

    text(frame, strengthLabelRow.x, strengthLabelRow.y, "Seeding strength:", {
      fg: C_MUTED,
      bg: C_PANEL,
    });
    RadioGroup.Root(
      frame,
      {
        id: "strength-radio",
        label: "Seeding strength",
        typeahead: false,
        value: snapshot?.strength ?? "Balanced",
        style: { bg: C_PANEL, fg: C_TEXT },
        items: [
          { value: "Gentle", label: "Gentle — lowest footprint, pauses on battery" },
          { value: "Balanced", label: "Balanced — adapts automatically (Recommended)" },
          { value: "Helpful", label: "Helpful — faster sharing while away & overnight" },
        ],
        onValueChange: (val) => {
          if (val === "Gentle" || val === "Balanced" || val === "Helpful") {
            dispatch({ cmd: "set_strength", strength: val }, `Setting strength to ${val}…`);
          }
        },
      },
      (root) => RadioGroup.Content(root, strengthRow),
    );

    Switch.Root(
      frame,
      {
        id: "stealth-switch",
        label: "Stealth mode (Tor / SOCKS5 only, UDP disabled)",
        checked: snapshot?.stealthMode ?? false,
        style: { bg: C_PANEL, fg: C_TEXT },
        onCheckedChange: (checked) => {
          dispatch(
            { cmd: "set_stealth", enabled: checked },
            checked ? "Enabling Stealth mode…" : "Disabling Stealth mode…",
          );
        },
      },
      (root) => Switch.Content(root, stealthRow),
    );

    text(
      frame,
      installLabelRow.x,
      installLabelRow.y,
      "Quick install (HF org/repo or magnet:? URI, press Enter):",
      { fg: C_MUTED, bg: C_PANEL },
    );
    Input.Root(
      frame,
      {
        id: "install-input",
        label: "Quick install",
        value: installDraft,
        placeholder: "Qwen/Qwen3-0.6B-FP8 or magnet:?xt=urn:btmh:...",
        onValueChange: (v) => {
          installDraft = v;
        },
        onSubmit: (v) => submitQuickInstall(v),
      },
      (root) => Input.Field(root, installRow),
    );

    Switch.Root(
      frame,
      {
        id: "install-dataset-switch",
        label: "Install as pure-data dataset (5-layer safety guard)",
        checked: installAsDataset,
        style: { bg: C_PANEL, fg: C_TEXT },
        onCheckedChange: (checked) => {
          installAsDataset = checked;
        },
      },
      (root) => Switch.Content(root, datasetRow),
    );

    const [rescanRect, , panicRect] = split(btnRow, "columns", [24, 2, 16]);
    Button.Root(
      frame,
      {
        id: "rescan-btn",
        label: "Rescan local caches",
        onPress: () => dispatch({ cmd: "rescan_now" }, "Triggering local model rescan…"),
      },
      (root) => Button.Content(root, rescanRect),
    );
    Button.Root(
      frame,
      {
        id: "panic-btn",
        label: "Panic stop",
        theme: { primary: { fg: C_RED, bold: true } },
        onPress: () => {
          panicDialogOpen = true;
          dialogScale.set(0.72);
          dialogScale.to(1);
        },
      },
      (root) => Button.Content(root, panicRect),
    );
  }

  function drawLogsTab(frame: Frame, rect: Rect) {
    const [headRow, logRect] = split(rect, "rows", [1, -1]);
    text(frame, headRow.x, headRow.y, "DAEMON LOGS · LIVE TAIL", {
      fg: C_WHITE,
      bg: C_PANEL,
      bold: true,
    });
    const lines =
      logLines.length > 0
        ? logLines
        : ["No daemon log lines yet (start detached via `uncentral-ctl daemon start`)."];
    ScrollArea.Root(
      frame,
      {
        id: "logs-scroll",
        label: "Daemon logs",
        autoFocus: true,
        lines,
        stickToEnd: true,
        anchor: "end",
        style: { bg: C_PANEL, fg: C_MUTED },
      },
      (root) => ScrollArea.Viewport(root, logRect),
    );
  }

  function drawFooter(frame: Frame, rect: Rect) {
    const [noticeRect, keycapRect] = split(rect, "rows", [1, 1]);
    const isErr = statusNotice.startsWith("Error") || statusNotice.startsWith("Quarantined");
    const noticeLine =
      statusNotice ||
      (snapshot
        ? `${snapshot.adaptiveReason}${snapshot.mirrorEndpoint ? ` · HF mirror ${snapshot.mirrorEndpoint}` : ""}`
        : "Daemon stopped · start with: uncentral-ctl daemon start");
    text(frame, noticeRect.x + 1, noticeRect.y, truncate(noticeLine, Math.max(0, noticeRect.columns - 2)), {
      fg: isErr ? C_RED : C_MUTED,
      bg: C_GROUND,
    });

    // Raised keycap pills like `tui-sdk.dev`
    const hints: readonly [string, string][] = [
      ["1-4", "tabs"],
      ["Tab", "focus"],
      ["Enter", "act"],
      ["p", "pause"],
      ["s", "strength"],
      ["t", "stealth"],
      ["r", "rescan"],
      ["g", "pulse"],
      ["!", "panic"],
      ["q", "quit"],
    ];
    let x = keycapRect.x + 1;
    const limit = keycapRect.x + keycapRect.columns - 1;
    for (const [keycap, desc] of hints) {
      const pill = ` ${keycap} `;
      const need = pill.length + 1 + desc.length + 2;
      if (x + need > limit) break;
      text(frame, x, keycapRect.y, pill, {
        fg: keycap === "!" ? C_RED : C_WHITE,
        bg: C_RAISED,
        bold: true,
      });
      x += pill.length + 1;
      text(frame, x, keycapRect.y, desc, { fg: C_FAINT, bg: C_GROUND });
      x += desc.length + 2;
    }
  }

  function keys(key: Key, _frame: Frame): boolean {
    if (panicDialogOpen) {
      return false;
    }
    if (matchesShortcut(key, "q")) {
      if (onQuit) onQuit();
      return true;
    }
    if (matchesShortcut(key, "1")) {
      activeTab = "models";
      return true;
    }
    if (matchesShortcut(key, "2")) {
      activeTab = "rescue";
      return true;
    }
    if (matchesShortcut(key, "3")) {
      activeTab = "node";
      return true;
    }
    if (matchesShortcut(key, "4")) {
      activeTab = "logs";
      return true;
    }
    if (matchesShortcut(key, "p") && snapshot) {
      const next = !snapshot.sharingEnabled;
      dispatch(
        { cmd: "set_sharing", enabled: next },
        next ? "Resuming sharing…" : "Pausing sharing…",
      );
      return true;
    }
    if (matchesShortcut(key, "s") && snapshot) {
      cycleStrength();
      return true;
    }
    if (matchesShortcut(key, "t") && snapshot) {
      const next = !snapshot.stealthMode;
      dispatch(
        { cmd: "set_stealth", enabled: next },
        next ? "Enabling Stealth mode…" : "Disabling Stealth mode…",
      );
      return true;
    }
    if (matchesShortcut(key, "r")) {
      swarm.triggerImpulse(0.7, TEAL);
      dispatch({ cmd: "rescan_now" }, "Triggering rescan…");
      return true;
    }
    if (matchesShortcut(key, "g")) {
      swarm.triggerImpulse(0.85, snapshot?.stealthMode ? BLUE : GREEN);
      statusNotice = "Dispatched swarm discovery pulse";
      return true;
    }
    if (key.text === "!") {
      panicDialogOpen = true;
      dialogScale.set(0.72);
      dialogScale.to(1);
      return true;
    }
    return false;
  }

  return {
    view,
    keys,
    setSnapshot,
    setLogs,
    getTab: () => activeTab,
    isPanicDialogOpen: () => panicDialogOpen,
    swarm,
  };
}
