/**
 * Core interactive TUI view & controller built with `tui-sdk.dev` (`tui`).
 *
 * Pure and transport-agnostic so both live `runApp` (over `uncentral-daemon.sock`)
 * and headless `createTestApp` / `createAgent` tests drive the exact same UI.
 */

import {
  Button,
  center,
  Dialog,
  drawBox,
  drawSparkline,
  type Frame,
  Input,
  inset,
  type Key,
  matchesShortcut,
  RadioGroup,
  ScrollArea,
  split,
  Switch,
  Table,
  type TableColumn,
  type TableRow,
  Tabs,
  text,
  truncate,
} from "tui";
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
} from "./ipc.js";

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

const COLOR_GREEN = "#62c073" as const;
const COLOR_BLUE = "#52a8ff" as const;
const COLOR_AMBER = "#ffb224" as const;
const COLOR_RED = "#ff6166" as const;
const COLOR_MUTED = "#8e96a0" as const;
const COLOR_TEXT = "#ededed" as const;
const COLOR_BORDER = "#3b424d" as const;

const MODEL_COLUMNS: readonly TableColumn[] = [
  { label: "STATE", width: 13 },
  { label: "MODEL" },
  { label: "SIZE", width: 10, align: "right" },
  { label: "PEERS", width: 6, align: "right" },
  { label: "UP", width: 11, align: "right" },
  { label: "LICENSE / VERIFY", width: 22 },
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
}

export function createUncentralTui(options: UncentralTuiOptions): UncentralTuiController {
  let snapshot: DaemonSnapshot | null = options.initialSnapshot ?? null;
  let logLines: string[] = options.initialLogs ? [...options.initialLogs] : [];
  let activeTab: TabId = "models";
  let installDraft = "";
  let installAsDataset = false;
  let panicDialogOpen = false;
  let statusNotice = snapshot ? "" : "Connecting to Uncentral daemon…";
  let uploadHistory: number[] = snapshot ? [snapshot.currentUploadBps] : [0];

  const notifyRedraw = () => options.onRedraw?.();

  const setSnapshot = (next: DaemonSnapshot | null, errorMsg?: string) => {
    snapshot = next;
    if (next) {
      uploadHistory = [...uploadHistory.slice(-47), next.currentUploadBps];
      if (!errorMsg && statusNotice.startsWith("Daemon offline")) {
        statusNotice = "";
      }
    } else if (errorMsg) {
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
          ? "verified"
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
    const [headerRect, tabRect, bodyRect, footerRect] = split(frame.rect, "rows", [3, 1, -1, 2]);

    // 1. Header bar + live upload sparkline
    drawHeader(frame, headerRect);

    // 2. Top Tabs
    const modelsCount = snapshot?.models.length ?? 0;
    const rescueCount = snapshot?.endangeredOpenFace?.length ?? 0;
    const tabItems = [
      { value: "models", label: `1 Models (${modelsCount})` },
      { value: "rescue", label: `2 Rescue (${rescueCount})` },
      { value: "node", label: "3 Node" },
      { value: "logs", label: "4 Logs" },
    ];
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
        Tabs.List(root, tabRect);
      },
    );

    // 3. Active tab body
    if (activeTab === "models") {
      drawModelsTab(frame, bodyRect);
    } else if (activeTab === "rescue") {
      drawRescueTab(frame, bodyRect);
    } else if (activeTab === "node") {
      drawNodeTab(frame, bodyRect);
    } else {
      drawLogsTab(frame, bodyRect);
    }

    // 4. Footer status notice + keybinding strip
    const [noticeRect, helpRect] = split(footerRect, "rows", [1, 1]);
    const noticeLine =
      statusNotice ||
      (snapshot
        ? `${snapshot.adaptiveReason}${snapshot.mirrorEndpoint ? ` · HF mirror ${snapshot.mirrorEndpoint}` : ""}`
        : "Daemon stopped · start with: uncentral-ctl daemon start");
    text(frame, noticeRect.x, noticeRect.y, truncate(noticeLine, noticeRect.columns), {
      fg: statusNotice.startsWith("Error") || statusNotice.startsWith("Quarantined")
        ? COLOR_RED
        : COLOR_MUTED,
    });
    const helpLine =
      "1-4 tabs · Tab focus · Enter/Space act · p pause · s strength · t stealth · r rescan · ! panic · q quit";
    text(frame, helpRect.x, helpRect.y, truncate(helpLine, helpRect.columns), {
      fg: COLOR_MUTED,
    });

    // 5. Panic confirmation overlay Dialog (blocks background keys & Escape cancels)
    if (panicDialogOpen) {
      const dialogWidth = Math.min(Math.max(44, frame.rect.columns - 8), 64);
      const dialogHeight = Math.min(9, Math.max(7, frame.rect.rows - 4));
      const dialogRect = center(frame.rect, dialogWidth, dialogHeight);
      Dialog.Root(
        frame,
        {
          id: "panic-dialog",
          label: "Confirm panic stop",
          title: "Activate Panic stop?",
          open: panicDialogOpen,
          dismissible: true,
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
              { fg: COLOR_TEXT },
            );
            text(
              frame,
              copyRect.x,
              copyRect.y + 1,
              truncate("Your encrypted local proofs stay safe unless rotated.", copyRect.columns),
              { fg: COLOR_MUTED },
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
                onPress: () => {
                  panicDialogOpen = false;
                  dispatch(
                    { cmd: "panic_stop", rotate_identity: false },
                    "Executing Panic stop…",
                  );
                },
              },
              (btn) => Button.Content(btn, confirmRect),
            );
          });
        },
      );
    }
  }

  function drawHeader(frame: Frame, rect: Frame["rect"]) {
    const [topRow, sparkRow, sepRow] = split(rect, "rows", [1, 1, 1]);
    if (!snapshot) {
      text(frame, topRow.x, topRow.y, "UNCENTRAL", { fg: COLOR_TEXT, bold: true });
      text(frame, topRow.x + 11, topRow.y, "[OFFLINE]", { fg: COLOR_AMBER, bold: true });
      text(
        frame,
        sparkRow.x,
        sparkRow.y,
        truncate("Waiting for uncentral-daemon IPC socket (or pass --demo)", sparkRow.columns),
        { fg: COLOR_MUTED },
      );
    } else {
      const [badge, badgeColor] = snapshot.panicActive
        ? ["[PANIC]", COLOR_RED]
        : snapshot.stealthMode
          ? ["[STEALTH]", COLOR_BLUE]
          : !snapshot.sharingEnabled
            ? ["[PAUSED]", COLOR_AMBER]
            : snapshot.seederRunning
              ? ["[HOSTING]", COLOR_GREEN]
              : ["[IDLE]", COLOR_MUTED];

      const left = `UNCENTRAL  ${badge}  pid ${snapshot.pid} · ${formatDuration(snapshot.uptimeSecs)} · id ${snapshot.identityFingerprint}`;
      const right = `↑ ${formatSpeed(snapshot.currentUploadBps)} · ${snapshot.totalConnectedPeers}p · ${formatBytes(snapshot.sharedBytesMonth)}/mo · ${snapshot.pointsTotal} pts`;

      text(frame, topRow.x, topRow.y, "UNCENTRAL", { fg: COLOR_TEXT, bold: true });
      text(frame, topRow.x + 11, topRow.y, badge, { fg: badgeColor, bold: true });
      const metaStart = topRow.x + 11 + badge.length + 2;
      const rightWidth = right.length;
      const metaAvail = Math.max(0, topRow.columns - (metaStart - topRow.x) - rightWidth - 2);
      if (metaAvail > 8) {
        const meta = `pid ${snapshot.pid} · ${formatDuration(snapshot.uptimeSecs)} · id ${snapshot.identityFingerprint}`;
        text(frame, metaStart, topRow.y, truncate(meta, metaAvail), { fg: COLOR_MUTED });
      }
      if (topRow.columns > left.length + 4 || topRow.columns > rightWidth + 24) {
        text(
          frame,
          topRow.x + Math.max(0, topRow.columns - rightWidth),
          topRow.y,
          truncate(right, topRow.columns),
          { fg: COLOR_TEXT },
        );
      }

      const sparkWidth = Math.min(24, Math.max(8, Math.floor(sparkRow.columns / 3)));
      const [sparkRect, , infoRect] = split(sparkRow, "columns", [sparkWidth, 2, -1]);
      drawSparkline(frame, sparkRect, uploadHistory, { style: { fg: badgeColor } });
      const liveModels = snapshot.models.filter((m) => m.seedingEnabled && m.magnetUri).length;
      const infoText = `${liveModels} live / ${snapshot.models.length} models · ${snapshot.strength} · cap ${formatSpeed(snapshot.maxUploadBps)}${snapshot.scanning ? " · indexing…" : ""}`;
      text(frame, infoRect.x, infoRect.y, truncate(infoText, infoRect.columns), {
        fg: COLOR_MUTED,
      });
    }
    text(frame, sepRow.x, sepRow.y, "─".repeat(Math.max(0, sepRow.columns)), { fg: COLOR_BORDER });
  }

  function drawModelsTab(frame: Frame, rect: Frame["rect"]) {
    const inner = drawBox(frame.cells, rect, {
      title: snapshot?.scanning ? " Local Models (indexing…) " : " Local Models ",
      style: frame.styles.style({ fg: COLOR_BORDER }),
      titleStyle: frame.styles.style({ fg: COLOR_TEXT, bold: true }),
    });
    const rows = modelRows();
    const downloads = snapshot?.activeDownloads ?? [];
    const dlRowsHeight = downloads.length > 0 ? Math.min(4, downloads.length + 1) : 0;
    const [tableRect, dlRect] =
      dlRowsHeight > 0 ? split(inner, "rows", [-1, dlRowsHeight]) : [inner, null];

    if (rows.length === 0) {
      text(
        frame,
        tableRect.x + 1,
        tableRect.y + 1,
        truncate(
          snapshot?.scanning
            ? "Scanning local Hugging Face, Ollama, LM Studio, and MLX caches…"
            : "No local open-weight models detected yet. Press 2 for Rescue or 3 to install.",
          Math.max(0, tableRect.columns - 2),
        ),
        { fg: COLOR_MUTED },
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
          onValueChange: (val) => toggleModelById(val),
        },
        (root) => {
          Table.Content(root, tableRect);
        },
      );
    }

    if (dlRect && downloads.length > 0) {
      text(frame, dlRect.x, dlRect.y, "Active Transfers:", { fg: COLOR_BLUE, bold: true });
      for (let i = 0; i < Math.min(downloads.length, dlRect.rows - 1); i++) {
        const job = downloads[i];
        const line = `  [${job.status}] ${job.repoId}${job.isDataset ? " (dataset)" : ""} via ${job.source} — ${job.message}`;
        text(frame, dlRect.x, dlRect.y + 1 + i, truncate(line, dlRect.columns), {
          fg: job.status === "failed" ? COLOR_RED : COLOR_TEXT,
        });
      }
    }
  }

  function drawRescueTab(frame: Frame, rect: Frame["rect"]) {
    const inner = drawBox(frame.cells, rect, {
      title: " OpenFace Endangered · Pinned Ed25519 Verified (Enter to install & rescue) ",
      style: frame.styles.style({ fg: COLOR_BORDER }),
      titleStyle: frame.styles.style({ fg: COLOR_AMBER, bold: true }),
    });
    const rows = rescueRows();
    if (rows.length === 0) {
      text(
        frame,
        inner.x + 1,
        inner.y + 1,
        truncate(
          snapshot?.stealthMode
            ? "Stealth mode active — configure a SOCKS5 proxy and press r to fetch OpenFace endangered repos."
            : "No pinned-witness OpenFace endangered repos loaded yet. Press r to refresh.",
          Math.max(0, inner.columns - 2),
        ),
        { fg: COLOR_MUTED },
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
        onValueChange: (val) => rescueEndangeredById(val),
      },
      (root) => {
        Table.Content(root, inner);
      },
    );
  }

  function drawNodeTab(frame: Frame, rect: Frame["rect"]) {
    const inner = drawBox(frame.cells, rect, {
      title: " Node Controls & Quick Install ",
      style: frame.styles.style({ fg: COLOR_BORDER }),
      titleStyle: frame.styles.style({ fg: COLOR_TEXT, bold: true }),
    });
    const padded = inset(inner, 1);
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
        onCheckedChange: (checked) =>
          dispatch(
            { cmd: "set_sharing", enabled: checked },
            checked ? "Enabling sharing…" : "Pausing sharing…",
          ),
      },
      (root) => Switch.Content(root, shareRow),
    );

    text(frame, strengthLabelRow.x, strengthLabelRow.y, "Seeding strength:", {
      fg: COLOR_MUTED,
    });
    RadioGroup.Root(
      frame,
      {
        id: "strength-radio",
        label: "Seeding strength",
        typeahead: false,
        value: snapshot?.strength ?? "Balanced",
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
        onCheckedChange: (checked) =>
          dispatch(
            { cmd: "set_stealth", enabled: checked, socks5_proxy: null },
            checked ? "Enabling Stealth mode…" : "Disabling Stealth mode…",
          ),
      },
      (root) => Switch.Content(root, stealthRow),
    );

    text(
      frame,
      installLabelRow.x,
      installLabelRow.y,
      "Quick install (HF org/repo or magnet:? URI, press Enter):",
      { fg: COLOR_MUTED },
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
        onPress: () => {
          panicDialogOpen = true;
        },
      },
      (root) => Button.Content(root, panicRect),
    );
  }

  function drawLogsTab(frame: Frame, rect: Frame["rect"]) {
    const inner = drawBox(frame.cells, rect, {
      title: " Daemon Logs (sticky to end) ",
      style: frame.styles.style({ fg: COLOR_BORDER }),
      titleStyle: frame.styles.style({ fg: COLOR_TEXT, bold: true }),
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
      },
      (root) => ScrollArea.Viewport(root, inner),
    );
  }

  function keys(key: Key, _frame: Frame): boolean {
    if (panicDialogOpen) {
      return false;
    }
    if (matchesShortcut(key, "q")) {
      options.onQuit?.();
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
        { cmd: "set_stealth", enabled: next, socks5_proxy: null },
        next ? "Enabling Stealth mode…" : "Disabling Stealth mode…",
      );
      return true;
    }
    if (matchesShortcut(key, "r")) {
      dispatch({ cmd: "rescan_now" }, "Triggering rescan…");
      return true;
    }
    if (key.text === "!") {
      panicDialogOpen = true;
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
  };
}
