//! Wave 2 TypeScript Tear model test for `web/src/lib/nostr.ts` (`subscribeCatalog` + `parseNip94Event`).
//!
//! Drives `subscribeCatalog` against a deterministic simulated multi-relay `WebSocket` environment
//! (no real network) to verify:
//! - Non-`wss://` relay URLs are rejected without opening cleartext sockets.
//! - Same-infohash magnets advertised by multiple relays with different query params (`&tr=...`)
//!   are deduplicated cleanly.
//! - Relay `EVENT` frames for foreign subscription IDs or malformed `tags` never crash or leak.
//! - Calling `unsubscribe()` immediately silences all future `onModel` and `onStatus` callbacks,
//!   even if sockets emit delayed `onclose`/`onmessage` events during teardown.

import { assert, choice, host, test } from "@anomaly/tear/mbt";
import { parseNip94Event, subscribeCatalog, type CatalogModel } from "./nostr";

const HEX_A = "a".repeat(64);
const HEX_B = "b".repeat(64);
const SIG_OK = "c".repeat(128);
const IH_V1 = "0123456789abcdef0123456789abcdef01234567";

type RelayAction =
  | { tag: "Subscribe"; relays: string[] }
  | { tag: "RelayOpen"; idx: number }
  | {
      tag: "RelayEvent";
      idx: number;
      subId: string;
      magnet: string;
      badTags?: boolean;
    }
  | { tag: "RelayClose"; idx: number }
  | { tag: "Unsubscribe" }
  | { tag: "DirectParseMalformed" };

interface FakeSocket {
  url: string;
  closed: boolean;
  sent: string[];
  onopen: (() => void) | null;
  onmessage: ((ev: { data: string }) => void) | null;
  onclose: (() => void) | null;
  onerror: (() => void) | null;
  send(data: string): void;
  close(): void;
}

interface CatalogApp {
  sockets: FakeSocket[];
  models: CatalogModel[];
  statuses: Array<{ relay: string; status: string }>;
  unsub: (() => void) | null;
  unsubscribed: boolean;
  callbacksAfterUnsub: number;
  prevWebSocket: unknown;
}

function makeFakeWebSocketClass(app: CatalogApp) {
  return class MockWebSocket implements FakeSocket {
    url: string;
    closed = false;
    sent: string[] = [];
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    onerror: (() => void) | null = null;

    constructor(url: string) {
      this.url = url;
      app.sockets.push(this);
    }

    send(data: string): void {
      this.sent.push(data);
    }

    close(): void {
      if (this.closed) return;
      this.closed = true;
      // Real browsers fire `onclose` after `close()`!
      this.onclose?.();
    }
  };
}

interface CatalogReply {
  openedUrls: string[];
  modelCount: number;
  uniqueInfohashes: number;
  callbacksAfterUnsub: number;
  threwOnMalformed: boolean;
}

function extractInfohashKey(magnet: string): string {
  const m = magnet.match(/xt=urn:(?:btih|btmh):([a-fA-F0-9]+)/i);
  return m ? m[1].toLowerCase() : magnet;
}

const catalogHost = host<CatalogApp, RelayAction, CatalogReply>({
  open() {
    const app: CatalogApp = {
      sockets: [],
      models: [],
      statuses: [],
      unsub: null,
      unsubscribed: false,
      callbacksAfterUnsub: 0,
      prevWebSocket: (globalThis as Record<string, unknown>).WebSocket,
    };
    (globalThis as Record<string, unknown>).WebSocket = makeFakeWebSocketClass(app);
    return app;
  },
  close(app) {
    app.unsub?.();
    (globalThis as Record<string, unknown>).WebSocket = app.prevWebSocket;
  },
  act(app, action) {
    let threwOnMalformed = false;

    switch (action.tag) {
      case "Subscribe": {
        app.unsub?.();
        app.sockets = [];
        app.models = [];
        app.statuses = [];
        app.unsubscribed = false;
        app.callbacksAfterUnsub = 0;
        app.unsub = subscribeCatalog(
          action.relays,
          (m) => {
            if (app.unsubscribed) {
              app.callbacksAfterUnsub += 1;
              return;
            }
            app.models.push(m);
          },
          (relay, status) => {
            if (app.unsubscribed) {
              app.callbacksAfterUnsub += 1;
              return;
            }
            app.statuses.push({ relay, status });
          },
        );
        break;
      }
      case "RelayOpen": {
        const ws = app.sockets[action.idx];
        ws?.onopen?.();
        break;
      }
      case "RelayEvent": {
        const ws = app.sockets[action.idx];
        if (ws) {
          const ev = action.badTags
            ? { id: HEX_A, pubkey: HEX_B, created_at: 1765400000, kind: 1063, tags: null, content: "", sig: SIG_OK }
            : {
                id: HEX_A,
                pubkey: HEX_B,
                created_at: 1765400000,
                kind: 1063,
                tags: [
                  ["magnet", action.magnet],
                  ["name", "Qwen/Qwen2.5-7B"],
                  ["license", "Apache-2.0"],
                  ["size", "1024"],
                ],
                content: "",
                sig: SIG_OK,
              };
          ws.onmessage?.({ data: JSON.stringify(["EVENT", action.subId, ev]) });
        }
        break;
      }
      case "RelayClose": {
        const ws = app.sockets[action.idx];
        ws?.onclose?.();
        break;
      }
      case "Unsubscribe": {
        if (app.unsub) {
          app.unsubscribed = true;
          app.unsub();
          app.unsub = null;
        }
        break;
      }
      case "DirectParseMalformed": {
        try {
          // Malformed event from untrusted JSON where `tags` is not an array or contains non-arrays
          const res1 = parseNip94Event({
            id: HEX_A,
            pubkey: HEX_B,
            created_at: 1765400000,
            kind: 1063,
            tags: null as unknown as string[][],
            content: "",
            sig: SIG_OK,
          });
          const res2 = parseNip94Event({
            id: HEX_A,
            pubkey: HEX_B,
            created_at: 1765400000,
            kind: 1063,
            tags: [null as unknown as string[]],
            content: "",
            sig: SIG_OK,
          });
          if (res1 !== null || res2 !== null) threwOnMalformed = true;
        } catch {
          threwOnMalformed = true;
        }
        break;
      }
    }

    const keys = new Set(app.models.map((m) => extractInfohashKey(m.magnetUri)));
    return {
      openedUrls: app.sockets.map((s) => s.url),
      modelCount: app.models.length,
      uniqueInfohashes: keys.size,
      callbacksAfterUnsub: app.callbacksAfterUnsub,
      threwOnMalformed,
    };
  },
});

export default test<RelayAction, { subscribed: boolean }>({
  id: "nostr-catalog",
  description:
    "subscribeCatalog & parseNip94Event: wss-only relays, infohash dedup, sub-id filtering, malformed tags, and post-unsubscribe silence",
  maxSteps: 12,
  hosts: { catalog: catalogHost },
  state: () => ({ subscribed: false }),
  choices(w) {
    if (!w.state.subscribed) {
      return [
        choice<RelayAction>(
          {
            tag: "Subscribe",
            relays: ["wss://relay.one", "wss://relay.two"],
          },
          3,
        ),
        choice<RelayAction>(
          {
            tag: "Subscribe",
            relays: ["wss://relay.one", "ws://cleartext.evil"],
          },
          1,
        ),
        choice<RelayAction>({ tag: "DirectParseMalformed" }),
      ];
    }
    return [
      choice<RelayAction>({ tag: "RelayOpen", idx: 0 }),
      choice<RelayAction>({ tag: "RelayOpen", idx: 1 }),
      choice<RelayAction>(
        {
          tag: "RelayEvent",
          idx: 0,
          subId: "uncentral-web",
          magnet: `magnet:?xt=urn:btih:${IH_V1}&dn=ModelA&tr=wss%3A%2F%2Ftracker1`,
        },
        2,
      ),
      // Same infohash from second relay with different query params — MUST deduplicate!
      choice<RelayAction>(
        {
          tag: "RelayEvent",
          idx: 1,
          subId: "uncentral-web",
          magnet: `magnet:?xt=urn:btih:${IH_V1}&dn=ModelA&tr=wss%3A%2F%2Ftracker2`,
        },
        2,
      ),
      // Foreign subscription ID — MUST be ignored!
      choice<RelayAction>(
        {
          tag: "RelayEvent",
          idx: 0,
          subId: "other-sub",
          magnet: `magnet:?xt=urn:btih:${"1".repeat(40)}`,
        },
        2,
      ),
      choice<RelayAction>({
        tag: "RelayEvent",
        idx: 0,
        subId: "uncentral-web",
        magnet: `magnet:?xt=urn:btih:${IH_V1}`,
        badTags: true,
      }),
      choice<RelayAction>({ tag: "RelayClose", idx: 1 }),
      choice<RelayAction>({ tag: "Unsubscribe" }, 2),
      choice<RelayAction>({ tag: "DirectParseMalformed" }),
    ];
  },
  act(w, action) {
    w.hosts.catalog.send(action);
  },
  reply(w, sent, rawRep) {
    const act = sent.action as RelayAction;
    const rep = rawRep as CatalogReply;
    if (act.tag === "Subscribe") {
      w.state.subscribed = true;
      // Cleartext ws:// relays MUST NEVER be dialed!
      assert(
        rep.openedUrls.every((u) => u.startsWith("wss://")),
        "wss-only-relays",
        `opened non-wss relay: ${JSON.stringify(rep.openedUrls)}`,
      );
    }
    if (act.tag === "Unsubscribe") {
      w.state.subscribed = false;
    }
    if (act.tag === "DirectParseMalformed") {
      assert(
        !rep.threwOnMalformed,
        "malformed-tags-no-throw",
        "parseNip94Event threw or accepted malformed tags",
      );
    }
    if (act.tag === "RelayEvent" && act.subId !== "uncentral-web") {
      // Foreign subscription ID must never inject a model
      assert(
        rep.modelCount <= 1,
        "foreign-sub-id-ignored",
        `foreign subId '${act.subId}' leaked model (count=${rep.modelCount})`,
      );
    }
    // Deduplication invariant: emitted model count must equal distinct infohash count
    assert(
      rep.modelCount === rep.uniqueInfohashes,
      "infohash-dedup-exact",
      `duplicate infohash emitted: models=${rep.modelCount}, unique=${rep.uniqueInfohashes}`,
    );
    // Teardown invariant: ZERO callbacks may fire after unsubscribe()
    assert(
      rep.callbacksAfterUnsub === 0,
      "zero-callbacks-after-unsubscribe",
      `callbacks fired after unsubscribe: ${rep.callbacksAfterUnsub}`,
    );
  },
});
