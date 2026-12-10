export interface CatalogModel {
  id: string;
  name: string;
  repoId?: string;
  revision?: string;
  subset?: string;
  isDataset?: boolean;
  license: string;
  autoSeedEligible: boolean;
  verified: boolean;
  sizeBytes: number;
  magnetUri: string;
  webSeedUrl?: string;
  infohashV2?: string;
  pubkey: string;
  createdAt: number;
  source?: "local" | "nostr" | "openface";
  endangered?: boolean;
  seederCount?: number;
  verifiedWitnesses?: number;
  summary?: string;
}

export const DEFAULT_RELAYS = [
  "wss://relay.damus.io",
  "wss://nos.lol",
  "wss://relay.nostr.band",
];

const PERMISSIVE_LICENSES = new Set([
  "mit",
  "apache-2.0",
  "bsd-2-clause",
  "bsd-3-clause",
  "bsd-3-clause-clear",
  "isc",
  "cc0-1.0",
  "cc-by-4.0",
  "cc-by-3.0",
  "cc-by-sa-4.0",
  "unlicense",
  "0bsd",
  "zlib",
  "mpl-2.0",
  "wtfpl",
  "bsl-1.0",
  "cdla-permissive-2.0",
  "cdla-permissive-1.0",
  "odc-by-1.0",
  "pddl-1.0",
]);

export function isPermissiveLicense(raw: string): boolean {
  return PERMISSIVE_LICENSES.has(raw.trim().toLowerCase());
}

interface RawNostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

function getTag(tags: unknown, key: string): string | undefined {
  if (!Array.isArray(tags)) return undefined;
  for (const row of tags) {
    if (Array.isArray(row) && row[0] === key && typeof row[1] === "string") {
      return row[1];
    }
  }
  return undefined;
}

function parseSafeWssRelayUrl(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (
      parsed.protocol !== "wss:" ||
      !parsed.hostname ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return undefined;
    }
    return trimmed;
  } catch {
    return undefined;
  }
}

function canonicalMagnetKey(magnetUri: string): string {
  const match = magnetUri.match(/xt=urn:(?:btih|btmh):([a-fA-F0-9]+)/i);
  return match ? match[1].toLowerCase() : magnetUri;
}

function parseSafeSizeBytes(raw: string | undefined): number {
  if (!raw) return 0;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return 0;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
}

function parseSafeWebSeedUrl(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (
      parsed.protocol !== "https:" ||
      !parsed.hostname ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return undefined;
    }
    return parsed.toString();
  } catch {
    return undefined;
  }
}

export function parseNip94Event(ev: RawNostrEvent): CatalogModel | null {
  if (!ev || typeof ev !== "object" || ev.kind !== 1063 || !Array.isArray(ev.tags)) return null;
  const magnetUri = getTag(ev.tags, "magnet");
  if (!magnetUri || !magnetUri.startsWith("magnet:?xt=urn:bt")) return null;

  const sizeBytes = parseSafeSizeBytes(getTag(ev.tags, "size"));
  const license = getTag(ev.tags, "license") ?? "Unspecified";
  const webSeedUrl = parseSafeWebSeedUrl(getTag(ev.tags, "url"));

  const verifiedTag = getTag(ev.tags, "verified");
  const isDataset =
    getTag(ev.tags, "asset") === "dataset" ||
    ev.tags.some(
      (t) =>
        Array.isArray(t) &&
        t[0] === "t" &&
        (t[1] === "openweights-dataset" || t[1] === "uncentral-dataset"),
    );

  return {
    id: ev.id,
    name: getTag(ev.tags, "name") ?? getTag(ev.tags, "repo") ?? "Open-Weight Model",
    repoId: getTag(ev.tags, "repo"),
    revision: getTag(ev.tags, "rev"),
    subset: getTag(ev.tags, "subset"),
    isDataset,
    license,
    autoSeedEligible: isPermissiveLicense(license),
    verified: verifiedTag === "hf-sha256" || verifiedTag === "openface-witness",
    sizeBytes,
    magnetUri,
    webSeedUrl,
    infohashV2: getTag(ev.tags, "x"),
    pubkey: ev.pubkey,
    createdAt: ev.created_at,
  };
}

export function subscribeCatalog(
  relays: string[],
  onModel: (m: CatalogModel) => void,
  onStatus: (relay: string, status: "connecting" | "connected" | "closed") => void
): () => void {
  if (typeof WebSocket === "undefined") {
    for (const relay of relays) onStatus(relay, "closed");
    return () => {};
  }

  const sockets: WebSocket[] = [];
  const seen = new Set<string>();
  let disposed = false;

  for (const relay of relays) {
    const safeRelay = parseSafeWssRelayUrl(relay);
    if (!safeRelay) {
      onStatus(relay, "closed");
      continue;
    }
    onStatus(safeRelay, "connecting");
    try {
      const ws = new WebSocket(safeRelay);
      sockets.push(ws);

      ws.onopen = () => {
        if (disposed) return;
        onStatus(safeRelay, "connected");
        ws.send(
          JSON.stringify([
            "REQ",
            "uncentral-web",
            {
              kinds: [1063],
              "#t": [
                "openweights-model",
                "openweights-dataset",
                "uncentral-model",
                "uncentral-dataset",
              ],
              limit: 100,
            },
          ])
        );
      };

      ws.onmessage = (msg) => {
        if (disposed) return;
        try {
          const frame = JSON.parse(String(msg.data));
          if (
            Array.isArray(frame) &&
            frame[0] === "EVENT" &&
            frame[1] === "uncentral-web" &&
            frame[2] &&
            typeof frame[2] === "object"
          ) {
            const parsed = parseNip94Event(frame[2] as RawNostrEvent);
            const dedupKey = parsed ? canonicalMagnetKey(parsed.magnetUri) : null;
            if (parsed && dedupKey && !seen.has(dedupKey)) {
              seen.add(dedupKey);
              onModel(parsed);
            }
          }
        } catch {
          // Malformed relay frames are ignored.
        }
      };

      ws.onclose = () => {
        if (!disposed) onStatus(safeRelay, "closed");
      };
      ws.onerror = () => {
        if (!disposed) onStatus(safeRelay, "closed");
      };
    } catch {
      if (!disposed) onStatus(safeRelay, "closed");
    }
  }

  return () => {
    disposed = true;
    for (const ws of sockets) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onclose = null;
      ws.onerror = null;
      try {
        ws.close();
      } catch {
        // Ignore teardown errors on closed sockets.
      }
    }
  };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes >= 1e12) return `${(bytes / 1e12).toFixed(2)} TB`;
  if (bytes >= 1e9) return `${(bytes / 1e9).toFixed(1)} GB`;
  if (bytes >= 1e6) return `${(bytes / 1e6).toFixed(1)} MB`;
  return `${Math.floor(bytes)} B`;
}
