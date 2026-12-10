export interface NativeDownloadJob {
  id: string;
  repoId: string;
  isDataset: boolean;
  status: "downloading" | "completed" | "failed" | string;
  source: string;
  message: string;
}

export interface NativeModelSnapshot {
  id: string;
  name: string;
  repoId?: string;
  revision?: string;
  ecosystem:
    | "Hugging Face"
    | "Hugging Face Dataset"
    | "MLX"
    | "Ollama"
    | "LM Studio"
    | "Local Weights";
  sizeBytes: number;
  license: string;
  autoSeedEligible: boolean;
  verified: boolean;
  corrupted: boolean;
  quarantineReason?: string;
  seedingEnabled: boolean;
  uploadedBytes?: number;
  uploadBps?: number;
  connectedPeers?: number;
  estimatedSeeders?: number;
  infohashV2?: string;
  magnetUri?: string;
  webSeedUrl?: string;
}

export interface NativeEndangeredEntry {
  repoId: string;
  repoType: "model" | "dataset" | string;
  revision: string;
  sizeBytes: number;
  license: string;
  seederCount: number;
  health: string;
  verifiedWitnesses: number;
  infohashV2: string;
  magnetUri: string;
  webSeedUrl?: string;
  summary?: string;
}

export interface NativeDesktopSnapshot {
  headline: string;
  adaptiveReason: string;
  identityFingerprint: string;
  pointsTotal: number;
  streakDays: number;
  sharedBytesMonth: number;
  currentUploadBps?: number;
  totalConnectedPeers?: number;
  sharingEnabled: boolean;
  strength: "gentle" | "balanced" | "helpful";
  stealthMode: boolean;
  panicActive: boolean;
  scanning: boolean;
  models: NativeModelSnapshot[];
  activeDownloads?: NativeDownloadJob[];
  endangeredOpenFace?: NativeEndangeredEntry[];
}

export type NativeDesktopAction =
  | { type: "ready" }
  | { type: "set_sharing"; enabled: boolean }
  | { type: "set_strength"; strength: "gentle" | "balanced" | "helpful" }
  | { type: "set_stealth"; enabled: boolean }
  | { type: "set_model_seeding"; id: string; enabled: boolean }
  | {
      type: "download";
      repo_id: string;
      rev?: string;
      is_dataset?: boolean;
      magnet?: string;
    }
  | { type: "rescan" }
  | { type: "panic" };

declare global {
  interface Window {
    ipc?: {
      postMessage(message: string): void;
    };
    __uncentralApplySnapshot?: (snapshot: NativeDesktopSnapshot) => void;
    __uncentralLatestSnapshot?: NativeDesktopSnapshot;
  }
}

export function isNativeDesktop(): boolean {
  return typeof window !== "undefined" && typeof window.ipc?.postMessage === "function";
}

export function postNativeAction(action: NativeDesktopAction): void {
  try {
    window.ipc?.postMessage(JSON.stringify(action));
  } catch {
    // Ignore IPC errors outside desktop webview.
  }
}

export function subscribeNativeSnapshots(
  listener: (snapshot: NativeDesktopSnapshot) => void
): () => void {
  if (typeof window === "undefined") return () => {};
  window.__uncentralApplySnapshot = (snapshot: NativeDesktopSnapshot) => {
    window.__uncentralLatestSnapshot = snapshot;
    listener(snapshot);
  };
  if (window.__uncentralLatestSnapshot) {
    listener(window.__uncentralLatestSnapshot);
  }
  return () => {
    if (window.__uncentralApplySnapshot) {
      delete window.__uncentralApplySnapshot;
    }
  };
}
