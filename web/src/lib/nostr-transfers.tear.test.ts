import { describe, expect } from "vitest";
import { gen, property } from "@anomaly/tear/pbt";
import { propTest } from "@anomaly/tear/pbt/vitest";
import { formatBytes, isPermissiveLicense, parseNip94Event } from "./nostr";
import {
  DEMO_TRANSFERS,
  formatSpeed,
  tickDemoTransfers,
  transferPercent,
  type TransferItem,
} from "./transfers";

const HEX_64 = "a".repeat(64);
const HEX_128 = "b".repeat(128);

describe("Tear PBT: web Nostr NIP-94 & transfer state invariants", () => {
  propTest(
    "parseNip94Event never produces negative or non-finite sizeBytes",
    property(
      gen.oneOf(
        gen.int({ min: -1_000_000, max: 1_000_000 }).map(String),
        gen.constantFrom("", "NaN", "-1", "-999999999", "Infinity", "999999999999999999999999999", "123abc"),
      ),
      (sizeTag) => {
        const parsed = parseNip94Event({
          id: HEX_64,
          pubkey: HEX_64,
          created_at: 1_765_400_000,
          kind: 1063,
          tags: [
            ["magnet", "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"],
            ["size", sizeTag],
            ["license", "Apache-2.0"],
          ],
          content: "",
          sig: HEX_128,
        });
        expect(parsed).not.toBeNull();
        expect(Number.isSafeInteger(parsed!.sizeBytes)).toBe(true);
        expect(parsed!.sizeBytes).toBeGreaterThanOrEqual(0);
      },
    ),
  );

  propTest(
    "parseNip94Event rejects credential-bearing or malformed webSeedUrl",
    property(
      gen.constantFrom(
        "https://user:pass@huggingface.co/org/repo/resolve/main/",
        "https://token@evil.example/model",
        "https://not a valid url with spaces",
        "https://",
        "http://huggingface.co/org/repo/resolve/main/",
        "javascript:alert(1)",
      ),
      (rawUrl) => {
        const parsed = parseNip94Event({
          id: HEX_64,
          pubkey: HEX_64,
          created_at: 1_765_400_000,
          kind: 1063,
          tags: [
            ["magnet", "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567"],
            ["url", rawUrl],
          ],
          content: "",
          sig: HEX_128,
        });
        expect(parsed).not.toBeNull();
        expect(parsed!.webSeedUrl).toBeUndefined();
      },
    ),
  );

  propTest(
    "isPermissiveLicense matches Rust uncentral-license permissive dataset & model SPDX set",
    property(
      gen.constantFrom(
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "CC0-1.0",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "ODC-By-1.0",
        "PDDL-1.0",
        "CDLA-Permissive-2.0",
        "CDLA-Permissive-1.0",
        "Unlicense",
        "MPL-2.0",
        "0BSD",
      ),
      (spdx) => {
        expect(isPermissiveLicense(spdx)).toBe(true);
        expect(isPermissiveLicense(`  ${spdx.toLowerCase()}  `)).toBe(true);
      },
    ),
  );

  propTest(
    "formatBytes and formatSpeed never return negative or NaN strings",
    property(
      gen.oneOf(
        gen.int({ min: -10_000, max: 10_000 }),
        gen.constantFrom(Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -0.5, 0),
      ),
      (n) => {
        const b = formatBytes(n);
        const s = formatSpeed(n);
        expect(b.includes("NaN")).toBe(false);
        expect(b.includes("Infinity")).toBe(false);
        expect(b.startsWith("-")).toBe(false);
        expect(s.includes("NaN")).toBe(false);
        expect(s.includes("Infinity")).toBe(false);
        expect(s.startsWith("-")).toBe(false);
      },
    ),
  );

  propTest(
    "tickDemoTransfers preserves speed, progress, and monotonicity invariants across random schedules",
    property(
      gen.array(
        gen.record({
          strength: gen.constantFrom("gentle", "balanced", "helpful", null),
          stealth: gen.constantFrom(true, false),
          toggleIdx: gen.int({ min: -1, max: DEMO_TRANSFERS.length - 1 }),
        }),
        { minLength: 1, maxLength: 20 },
      ),
      (steps) => {
        let items: TransferItem[] = DEMO_TRANSFERS.map((it) => ({ ...it }));
        for (let tick = 1; tick <= steps.length; tick++) {
          const step = steps[tick - 1];
          if (step.toggleIdx >= 0) {
            items = items.map((it, i) =>
              i === step.toggleIdx
                ? {
                    ...it,
                    enabled: !it.enabled,
                    state: it.enabled ? "paused" : it.completedBytes >= it.sizeBytes ? "seeding" : "downloading",
                  }
                : it,
            );
          }
          const prevUploaded = items.map((it) => it.uploadedBytes);
          items = tickDemoTransfers(items, tick, step.strength, step.stealth);

          for (let i = 0; i < items.length; i++) {
            const it = items[i];
            expect(it.completedBytes).toBeGreaterThanOrEqual(0);
            expect(it.completedBytes).toBeLessThanOrEqual(it.sizeBytes);
            expect(it.uploadedBytes).toBeGreaterThanOrEqual(prevUploaded[i]);
            const pct = transferPercent(it);
            expect(pct).toBeGreaterThanOrEqual(0);
            expect(pct).toBeLessThanOrEqual(100);
            if (!it.enabled || it.state === "paused") {
              expect(it.downBytesPerSec).toBe(0);
              expect(it.upBytesPerSec).toBe(0);
            }
            if (it.state === "seeding") {
              expect(it.downBytesPerSec).toBe(0);
              expect(it.completedBytes).toBe(it.sizeBytes);
            }
          }
        }
      },
    ),
  );
});
