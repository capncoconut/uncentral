/**
 * Local UID-authenticated IPC client for `uncentral-daemon` (headless server or desktop tray).
 *
 * Wire protocol mirrors `crates/uncentral-ipc/src/lib.rs`:
 * 4-byte big-endian unsigned frame length (capped at 4 MiB) followed by UTF-8 JSON payload.
 */

import { spawnSync } from "node:child_process";
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { createConnection, type Socket } from "node:net";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const MAX_IPC_FRAME_BYTES = 4 * 1024 * 1024;
const MAX_LOG_TAIL_BYTES = 256 * 1024;

export type SeedingStrength = "Gentle" | "Balanced" | "Helpful";
export type DaemonState = "seeding" | "idle" | "paused" | "stealth" | "alert";

export interface DaemonDownloadJob {
  id: string;
  repoId: string;
  isDataset: boolean;
  status: string;
  source: string;
  message: string;
}

export interface DaemonModelSnapshot {
  id: string;
  name: string;
  repoId?: string | null;
  revision?: string | null;
  ecosystem: string;
  sizeBytes: number;
  license: string;
  autoSeedEligible: boolean;
  verified: boolean;
  corrupted: boolean;
  quarantineReason?: string | null;
  seedingEnabled: boolean;
  uploadedBytes: number;
  uploadBps: number;
  connectedPeers: number;
  estimatedSeeders: number;
  infohashV2?: string | null;
  magnetUri?: string | null;
  webSeedUrl?: string | null;
}

export interface DaemonEndangeredEntry {
  repoId: string;
  repoType: string;
  revision: string;
  sizeBytes: number;
  license: string;
  seederCount: number;
  health: string;
  verifiedWitnesses: number;
  infohashV2: string;
  magnetUri: string;
  webSeedUrl?: string | null;
  summary?: string | null;
}

export interface DaemonSnapshot {
  pid: number;
  uptimeSecs: number;
  state: DaemonState;
  headline: string;
  adaptiveReason: string;
  identityFingerprint: string;
  pointsTotal: number;
  streakDays: number;
  badgesCount: number;
  signedProofsCount: number;
  sharedBytesMonth: number;
  totalBytesUploaded: number;
  currentUploadBps: number;
  maxUploadBps: number;
  totalConnectedPeers: number;
  seederRunning: boolean;
  mirrorEndpoint?: string | null;
  sharingEnabled: boolean;
  strength: SeedingStrength;
  stealthMode: boolean;
  socks5Proxy?: string | null;
  panicActive: boolean;
  scanning: boolean;
  models: DaemonModelSnapshot[];
  activeDownloads: DaemonDownloadJob[];
  endangeredOpenFace?: DaemonEndangeredEntry[];
}

export type DaemonRequest =
  | { cmd: "ping" }
  | { cmd: "get_snapshot" }
  | { cmd: "set_sharing"; enabled: boolean }
  | { cmd: "set_strength"; strength: SeedingStrength }
  | { cmd: "set_stealth"; enabled: boolean; socks5_proxy?: string | null }
  | { cmd: "set_model_seeding"; model_query: string; enabled: boolean }
  | {
      cmd: "start_download";
      repo_id: string;
      rev: string;
      is_dataset: boolean;
      magnet: string | null;
    }
  | { cmd: "rescan_now" }
  | { cmd: "panic_stop"; rotate_identity: boolean }
  | { cmd: "shutdown" };

export type DaemonResponse =
  | { status: "pong"; pid: number; uptime_secs: number }
  | { status: "snapshot"; snapshot: DaemonSnapshot }
  | { status: "ack"; message: string; snapshot?: DaemonSnapshot | null }
  | { status: "error"; message: string };

export interface ResolvedPaths {
  cacheDir: string;
  runtimeDir: string;
  socketPath: string;
  endpointPath: string;
  logPath: string;
}

/**
 * Resolves daemon runtime & cache directories matching `crates/uncentral-platform::AppPaths::resolve()`.
 */
export function resolveDaemonPaths(env: NodeJS.ProcessEnv = process.env): ResolvedPaths {
  const home = homedir();
  const baseOverride = env.UNCENTRAL_HOME?.trim();
  let defaultCache: string;
  let defaultRuntime: string;

  if (baseOverride) {
    defaultCache = join(baseOverride, "cache");
    defaultRuntime = join(baseOverride, "run");
  } else if (process.platform === "darwin") {
    defaultCache = join(home, "Library", "Caches", "org.uncentral.Uncentral");
    defaultRuntime = join(defaultCache, "run");
  } else if (process.platform === "win32") {
    const localAppData = env.LOCALAPPDATA?.trim() || join(home, "AppData", "Local");
    defaultCache = join(localAppData, "uncentral", "Uncentral", "cache");
    defaultRuntime = join(defaultCache, "run");
  } else {
    const xdgCache = env.XDG_CACHE_HOME?.trim() || join(home, ".cache");
    defaultCache = join(xdgCache, "uncentral");
    const xdgRuntime = env.XDG_RUNTIME_DIR?.trim();
    defaultRuntime = xdgRuntime ? join(xdgRuntime, "uncentral") : join(defaultCache, "run");
  }

  const cacheDir = env.UNCENTRAL_CACHE_DIR?.trim() || defaultCache;
  const runtimeDir = env.UNCENTRAL_RUNTIME_DIR?.trim() || defaultRuntime;

  return {
    cacheDir,
    runtimeDir,
    socketPath: join(runtimeDir, "uncentral-daemon.sock"),
    endpointPath: join(runtimeDir, "uncentral-daemon.endpoint"),
    logPath: join(cacheDir, "daemon.log"),
  };
}

/** Encodes a JSON value into a 4-byte big-endian length-prefixed IPC frame. */
export function encodeFrame(value: unknown): Buffer {
  const payload = Buffer.from(JSON.stringify(value), "utf8");
  if (payload.length > MAX_IPC_FRAME_BYTES) {
    throw new Error(`IPC frame too large (${payload.length} bytes)`);
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(payload.length, 0);
  return Buffer.concat([header, payload]);
}

/** Reads a single 4-byte big-endian length-prefixed JSON frame from a socket. */
export function readFrame<T>(socket: Socket, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let chunks: Buffer[] = [];
    let total = 0;
    let expectedLen: number | null = null;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        cleanup();
        socket.destroy();
        reject(new Error(`timed out after ${timeoutMs}ms waiting for daemon reply`));
      }
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
    };

    const fail = (err: Error) => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(err);
      }
    };

    const onError = (err: Error) => fail(err);
    const onClose = () => fail(new Error("daemon closed IPC socket before replying"));

    const onData = (chunk: Buffer) => {
      if (settled) return;
      chunks.push(chunk);
      total += chunk.length;

      if (expectedLen === null && total >= 4) {
        const merged = Buffer.concat(chunks, total);
        chunks = [merged];
        expectedLen = merged.readUInt32BE(0);
        if (expectedLen === 0 || expectedLen > MAX_IPC_FRAME_BYTES) {
          fail(new Error(`invalid daemon IPC frame length: ${expectedLen}`));
          return;
        }
      }

      if (expectedLen !== null && total >= 4 + expectedLen) {
        const merged = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total);
        const body = merged.subarray(4, 4 + expectedLen).toString("utf8");
        settled = true;
        cleanup();
        try {
          resolve(JSON.parse(body) as T);
        } catch (err) {
          reject(new Error(`malformed daemon JSON response: ${String(err)}`));
        }
      }
    };

    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("close", onClose);
  });
}

/** Sends one [`DaemonRequest`] to the running local Uncentral daemon. */
export async function sendDaemonRequest(
  req: DaemonRequest,
  paths: ResolvedPaths = resolveDaemonPaths(),
  timeoutMs = 3000,
): Promise<DaemonResponse> {
  if (process.platform === "win32") {
    return sendWindowsLoopbackRequest(paths.endpointPath, req, timeoutMs);
  }
  return sendViaCtlRpc(req, paths, timeoutMs);
}

function locateCtlBinary(): string {
  const envBin = process.env.UNCENTRAL_CTL_BIN?.trim();
  if (envBin) return envBin;
  const binName = process.platform === "win32" ? "uncentral-ctl.exe" : "uncentral-ctl";
  try {
    const sibling = join(dirname(process.execPath), binName);
    if (existsSync(sibling)) return sibling;
  } catch {
    // Fall back to PATH
  }
  return binName;
}

/**
 * Delegates to `uncentral-ctl daemon rpc` over stdin/stdout so both native `scriptc` binaries
 * and Node runs reuse Rust's UID-authenticated Unix socket transport (`verify_peer_same_uid`).
 */
function sendViaCtlRpc(
  req: DaemonRequest,
  _paths: ResolvedPaths,
  timeoutMs: number,
): Promise<DaemonResponse> {
  const ctl = locateCtlBinary();
  const res = spawnSync(
    ctl,
    ["daemon", "rpc", "--timeout-ms", String(timeoutMs), "--request", JSON.stringify(req)],
    {
      encoding: "utf8",
      timeout: timeoutMs + 500,
    },
  );
  if (res.error) {
    return Promise.reject(new Error(`could not launch ${ctl}: ${res.error.message}`));
  }
  if (res.status !== 0) {
    const errText = (res.stderr ?? "").trim();
    return Promise.reject(
      new Error(errText || `daemon RPC exited with code ${String(res.status)}`),
    );
  }
  const out = (res.stdout ?? "").trim();
  try {
    return Promise.resolve(JSON.parse(out) as DaemonResponse);
  } catch {
    return Promise.reject(new Error("malformed JSON reply from daemon RPC"));
  }
}

/** Sends a framed JSON request directly over loopback TCP (`127.0.0.1:port`). */
export function sendTcpFramedRequest(
  host: string,
  port: number,
  req: DaemonRequest,
  timeoutMs = 3000,
): Promise<DaemonResponse> {
  return new Promise<DaemonResponse>((resolve, reject) => {
    const socket = createConnection({ host, port });
    socket.once("error", () => {
      reject(new Error(`failed connecting to ${host}:${port}`));
    });
    socket.once("connect", () => {
      try {
        socket.write(encodeFrame(req));
      } catch {
        socket.destroy();
        reject(new Error("failed to encode TCP daemon IPC request"));
        return;
      }
      readFrame<DaemonResponse>(socket, timeoutMs)
        .then((resp) => {
          socket.end();
          resolve(resp);
        })
        .catch(() => {
          socket.destroy();
          reject(new Error("failed to read TCP daemon IPC response"));
        });
    });
  });
}

function sendWindowsLoopbackRequest(
  endpointPath: string,
  req: DaemonRequest,
  timeoutMs: number,
): Promise<DaemonResponse> {
  const raw = readFileSync(endpointPath, "utf8");
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    return Promise.reject(new Error("malformed daemon endpoint descriptor"));
  }
  const [addr, token] = lines;
  const colonIdx = addr.lastIndexOf(":");
  const host = addr.slice(0, colonIdx);
  const port = Number.parseInt(addr.slice(colonIdx + 1), 10);
  if (!host || !Number.isFinite(port)) {
    return Promise.reject(new Error(`invalid daemon loopback address: ${addr}`));
  }

  return new Promise<DaemonResponse>((resolve, reject) => {
    const socket = createConnection({ host, port });
    socket.once("error", reject);
    socket.once("connect", () => {
      try {
        socket.write(encodeFrame({ token }));
        socket.write(encodeFrame(req));
      } catch {
        socket.destroy();
        reject(new Error("failed to encode loopback daemon IPC request"));
        return;
      }
      readFrame<DaemonResponse>(socket, timeoutMs)
        .then((resp) => {
          socket.end();
          resolve(resp);
        })
        .catch(() => {
          socket.destroy();
          reject(new Error("failed to read loopback daemon IPC response"));
        });
    });
  });
}

/** Reads at most the trailing 256 KiB of `daemon.log` and returns up to `maxLines` lines. */
export function readTailLogLines(logPath: string, maxLines = 200): string[] {
  try {
    const stat = statSync(logPath);
    if (!stat.isFile() || stat.size === 0) return [];
    const readSize = Math.min(stat.size, MAX_LOG_TAIL_BYTES);
    const offset = Math.max(0, stat.size - readSize);
    const fd = openSync(logPath, "r");
    try {
      const buf = Buffer.allocUnsafe(readSize);
      const bytesRead = readSync(fd, buf, 0, readSize, offset);
      const text = buf.subarray(0, bytesRead).toString("utf8");
      const lines = text.split(/\r?\n/);
      if (offset > 0 && lines.length > 1) {
        lines.shift();
      }
      if (lines.length > 0 && lines[lines.length - 1] === "") {
        lines.pop();
      }
      return lines.slice(-maxLines);
    } finally {
      closeSync(fd);
    }
  } catch {
    return [];
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1000 && idx < units.length - 1) {
    value /= 1000;
    idx++;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(1)} ${units[idx]}`;
}

export function formatSpeed(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

export function formatDuration(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const days = Math.floor(s / 86_400);
  const hours = Math.floor((s % 86_400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m ${rem}s`;
  if (mins > 0) return `${mins}m ${rem}s`;
  return `${rem}s`;
}
