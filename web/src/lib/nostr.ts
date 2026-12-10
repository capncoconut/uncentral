export interface CatalogModel {
  id: string;
  name: string;
  repoId?: string;
  revision?: string;
  license: string;
  autoSeedEligible: boolean;
  verified: boolean;
  sizeBytes: number;
  magnetUri: string;
  webSeedUrl?: string;
  infohashV2?: string;
  pubkey: string;
  createdAt: number;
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
  "isc",
  "cc0-1.0",
  "cc-by-4.0",
  "unlicense",
  "mpl-2.0",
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

function getTag(tags: string[][], key: string): string | undefined {
  const row = tags.find((t) => t[0] === key);
  return row?.[1];
}

export function parseNip94Event(ev: RawNostrEvent): CatalogModel | null {
  if (ev.kind !== 1063) return null;
  const magnetUri = getTag(ev.tags, "magnet");
  if (!magnetUri || !magnetUri.startsWith("magnet:?xt=urn:bt")) return null;

  const sizeRaw = getTag(ev.tags, "size");
  const sizeBytes = sizeRaw ? Number.parseInt(sizeRaw, 10) || 0 : 0;
  const license = getTag(ev.tags, "license") ?? "Unspecified";
  const rawUrl = getTag(ev.tags, "url")?.trim();
  const webSeedUrl = rawUrl && rawUrl.startsWith("https://") ? rawUrl : undefined;

  return {
    id: ev.id,
    name: getTag(ev.tags, "name") ?? getTag(ev.tags, "repo") ?? "Open-Weight Model",
    repoId: getTag(ev.tags, "repo"),
    revision: getTag(ev.tags, "rev"),
    license,
    autoSeedEligible: isPermissiveLicense(license),
    verified: getTag(ev.tags, "verified") === "hf-sha256",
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

  for (const relay of relays) {
    onStatus(relay, "connecting");
    try {
      const ws = new WebSocket(relay);
      sockets.push(ws);

      ws.onopen = () => {
        onStatus(relay, "connected");
        ws.send(
          JSON.stringify([
            "REQ",
            "uncentral-web",
            { kinds: [1063], "#t": ["uncentral-model"], limit: 100 },
          ])
        );
      };

      ws.onmessage = (msg) => {
        try {
          const frame = JSON.parse(String(msg.data));
          if (Array.isArray(frame) && frame[0] === "EVENT" && frame[2]) {
            const parsed = parseNip94Event(frame[2] as RawNostrEvent);
            if (parsed && !seen.has(parsed.magnetUri)) {
              seen.add(parsed.magnetUri);
              onModel(parsed);
            }
          }
        } catch {
          // Malformed relay frames are ignored.
        }
      };

      ws.onclose = () => onStatus(relay, "closed");
      ws.onerror = () => onStatus(relay, "closed");
    } catch {
      onStatus(relay, "closed");
    }
  }

  return () => {
    for (const ws of sockets) {
      try {
        ws.close();
      } catch {
        // Ignore teardown errors on closed sockets.
      }
    }
  };
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1e12) return `${(bytes / 1e12).toFixed(2)} TB`;
  if (bytes >= 1e9) return `${(bytes / 1e9).toFixed(1)} GB`;
  if (bytes >= 1e6) return `${(bytes / 1e6).toFixed(1)} MB`;
  return `${bytes} B`;
}
