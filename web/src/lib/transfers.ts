import type { CatalogModel } from "./nostr";

export type TransferState = "downloading" | "seeding" | "verifying" | "paused";

export interface TransferItem {
  id: string;
  name: string;
  repoId: string;
  cacheFormat:
    | "Hugging Face"
    | "Hugging Face Dataset"
    | "MLX"
    | "Ollama"
    | "LM Studio"
    | "Local Weights";
  license: string;
  autoSeedEligible: boolean;
  verified: boolean;
  state: TransferState;
  sizeBytes: number;
  completedBytes: number;
  uploadedBytes: number;
  downBytesPerSec: number;
  upBytesPerSec: number;
  peers: number;
  webSeedActive: boolean;
  rarityMultiplier: number;
  enabled: boolean;
  note: string;
  justFinished?: boolean;
  quarantined?: boolean;
  quarantineReason?: string;
  isDataset?: boolean;
}

export const DEMO_MODELS: CatalogModel[] = [
  {
    id: "demo-qwen-coder-7b",
    name: "Qwen/Qwen2.5-Coder-7B-Instruct",
    repoId: "Qwen/Qwen2.5-Coder-7B-Instruct",
    revision: "main",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: true,
    sizeBytes: 15_230_000_000,
    magnetUri:
      "magnet:?xt=urn:btmh:12204f9a8c2e7b110d4e5a92b0c6a4d118f7c3b2a190e8d7c6b5a4938271605f4e3d&dn=Qwen2.5-Coder-7B-Instruct",
    webSeedUrl: "https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct/resolve/main/",
    infohashV2: "4f9a8c2e7b110d4e5a92b0c6a4d118f7c3b2a190e8d7c6b5a4938271605f4e3d",
    pubkey: "a1".repeat(32),
    createdAt: 1_765_400_500,
  },
  {
    id: "demo-deepseek-r1-14b",
    name: "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
    repoId: "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
    revision: "main",
    license: "MIT",
    autoSeedEligible: true,
    verified: true,
    sizeBytes: 29_540_000_000,
    magnetUri:
      "magnet:?xt=urn:btmh:122091b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0&dn=DeepSeek-R1-Distill-Qwen-14B",
    webSeedUrl: "https://huggingface.co/deepseek-ai/DeepSeek-R1-Distill-Qwen-14B/resolve/main/",
    infohashV2: "91b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    pubkey: "b2".repeat(32),
    createdAt: 1_765_400_400,
  },
  {
    id: "demo-mlx-llama-3b",
    name: "mlx-community/Llama-3.2-3B-Instruct-4bit",
    repoId: "mlx-community/Llama-3.2-3B-Instruct-4bit",
    revision: "main",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: true,
    sizeBytes: 1_940_000_000,
    magnetUri:
      "magnet:?xt=urn:btmh:12207c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3&dn=Llama-3.2-3B-Instruct-4bit",
    webSeedUrl: "https://huggingface.co/mlx-community/Llama-3.2-3B-Instruct-4bit/resolve/main/",
    infohashV2: "7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5",
    pubkey: "c3".repeat(32),
    createdAt: 1_765_400_300,
  },
  {
    id: "demo-mistral-small-24b",
    name: "mistralai/Mistral-Small-24B-Instruct-2501",
    repoId: "mistralai/Mistral-Small-24B-Instruct-2501",
    revision: "main",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: true,
    sizeBytes: 47_200_000_000,
    magnetUri:
      "magnet:?xt=urn:btmh:12203e4f5a6b7c8d9e0f112233445566778899aabbccddeeff0011223344556677&dn=Mistral-Small-24B-Instruct-2501",
    webSeedUrl: "https://huggingface.co/mistralai/Mistral-Small-24B-Instruct-2501/resolve/main/",
    infohashV2: "3e4f5a6b7c8d9e0f112233445566778899aabbccddeeff001122334455667788",
    pubkey: "d4".repeat(32),
    createdAt: 1_765_400_200,
  },
  {
    id: "demo-llama-31-8b",
    name: "meta-llama/Llama-3.1-8B-Instruct",
    repoId: "meta-llama/Llama-3.1-8B-Instruct",
    revision: "main",
    license: "llama3.1",
    autoSeedEligible: false,
    verified: true,
    sizeBytes: 16_060_000_000,
    magnetUri:
      "magnet:?xt=urn:btmh:12205a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f&dn=Llama-3.1-8B-Instruct",
    webSeedUrl: "https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct/resolve/main/",
    infohashV2: "5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b",
    pubkey: "e5".repeat(32),
    createdAt: 1_765_400_100,
  },
];

export const DEMO_TRANSFERS: TransferItem[] = [
  {
    id: "tx-qwen-coder-7b",
    name: "Qwen/Qwen2.5-Coder-7B-Instruct",
    repoId: "Qwen/Qwen2.5-Coder-7B-Instruct",
    cacheFormat: "Hugging Face",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: true,
    state: "downloading",
    sizeBytes: 15_230_000_000,
    completedBytes: 10_420_000_000,
    uploadedBytes: 1_180_000_000,
    downBytesPerSec: 28_600_000,
    upBytesPerSec: 2_100_000,
    peers: 14,
    webSeedActive: true,
    rarityMultiplier: 1.3,
    enabled: true,
    note: "Writing directly to ~/.cache/huggingface/hub · BEP-19 HF web seed active",
  },
  {
    id: "tx-deepseek-r1-14b",
    name: "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
    repoId: "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
    cacheFormat: "Hugging Face",
    license: "MIT",
    autoSeedEligible: true,
    verified: true,
    state: "seeding",
    sizeBytes: 29_540_000_000,
    completedBytes: 29_540_000_000,
    uploadedBytes: 18_640_000_000,
    downBytesPerSec: 0,
    upBytesPerSec: 9_400_000,
    peers: 6,
    webSeedActive: false,
    rarityMultiplier: 3.2,
    enabled: true,
    note: "Super-seeding rare weights · 3.2× rarity boost",
  },
  {
    id: "tx-mistral-small-24b",
    name: "mistralai/Mistral-Small-24B-Instruct-2501",
    repoId: "mistralai/Mistral-Small-24B-Instruct-2501",
    cacheFormat: "Ollama",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: false,
    state: "verifying",
    sizeBytes: 47_200_000_000,
    completedBytes: 42_950_000_000,
    uploadedBytes: 6_490_000_000,
    downBytesPerSec: 0,
    upBytesPerSec: 0,
    peers: 0,
    webSeedActive: false,
    rarityMultiplier: 2.1,
    enabled: true,
    note: "Verifying BLAKE3 + BEP-52 SHA-256 piece roots against Hugging Face manifest",
  },
  {
    id: "tx-mlx-llama-3b",
    name: "mlx-community/Llama-3.2-3B-Instruct-4bit",
    repoId: "mlx-community/Llama-3.2-3B-Instruct-4bit",
    cacheFormat: "MLX",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: true,
    state: "seeding",
    sizeBytes: 1_940_000_000,
    completedBytes: 1_940_000_000,
    uploadedBytes: 12_120_000_000,
    downBytesPerSec: 0,
    upBytesPerSec: 4_800_000,
    peers: 11,
    webSeedActive: false,
    rarityMultiplier: 1.4,
    enabled: true,
    note: "LAN LSD + global DHT swarm · 11 active peers",
  },
  {
    id: "tx-llama-31-8b",
    name: "meta-llama/Llama-3.1-8B-Instruct",
    repoId: "meta-llama/Llama-3.1-8B-Instruct",
    cacheFormat: "LM Studio",
    license: "llama3.1",
    autoSeedEligible: false,
    verified: true,
    state: "paused",
    sizeBytes: 16_060_000_000,
    completedBytes: 16_060_000_000,
    uploadedBytes: 0,
    downBytesPerSec: 0,
    upBytesPerSec: 0,
    peers: 0,
    webSeedActive: false,
    rarityMultiplier: 1.0,
    enabled: false,
    note: "Verified locally · non-permissive SPDX license (manual opt-in required)",
  },
];

export function formatSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return "0 B/s";
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let val = bytesPerSec;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val.toFixed(val >= 10 || i === 0 ? 1 : 2)} ${units[i]}`;
}

export function transferPercent(item: TransferItem): number {
  if (item.sizeBytes <= 0) return 0;
  return Math.min(100, Math.round((item.completedBytes / item.sizeBytes) * 1000) / 10);
}

export function tickDemoTransfers(
  items: TransferItem[],
  tick: number,
  strength: string | null,
  stealth: boolean
): TransferItem[] {
  const mult = strength === "helpful" ? 1.45 : strength === "gentle" ? 0.55 : 1.0;
  const stealthFactor = stealth ? 0.42 : 1.0;

  return items.map((item, idx) => {
    if (!item.enabled || item.state === "paused") {
      return { ...item, downBytesPerSec: 0, upBytesPerSec: 0, justFinished: false };
    }

    const wave = 1 + Math.sin((tick + idx * 1.7) * 0.9) * 0.14;

    if (item.state === "downloading") {
      const down = Math.round(28_400_000 * wave * stealthFactor);
      const up = Math.round(2_050_000 * mult * wave * stealthFactor);
      const nextCompleted = item.completedBytes + down * 1.4;
      if (nextCompleted >= item.sizeBytes) {
        return {
          ...item,
          state: "seeding",
          completedBytes: item.sizeBytes,
          verified: true,
          downBytesPerSec: 0,
          upBytesPerSec: Math.round(6_200_000 * mult * stealthFactor),
          peers: stealth ? 4 : 9,
          webSeedActive: false,
          justFinished: true,
          note: "Download finished · seeding directly from ~/.cache/huggingface/hub",
        };
      }
      return {
        ...item,
        completedBytes: Math.round(nextCompleted),
        uploadedBytes: item.uploadedBytes + Math.round(up * 1.2),
        downBytesPerSec: down,
        upBytesPerSec: up,
        peers: stealth ? Math.max(3, 5 + (tick % 3)) : 12 + ((tick + idx) % 5),
        justFinished: false,
      };
    }

    if (item.state === "verifying") {
      const nextCompleted = item.completedBytes + 1_650_000_000;
      if (nextCompleted >= item.sizeBytes) {
        return {
          ...item,
          state: "seeding",
          completedBytes: item.sizeBytes,
          verified: true,
          downBytesPerSec: 0,
          upBytesPerSec: Math.round(7_400_000 * mult * stealthFactor),
          peers: stealth ? 3 : 8,
          justFinished: true,
          note: "SHA-256 verified · now seeding to swarm",
        };
      }
      return {
        ...item,
        completedBytes: Math.round(nextCompleted),
        downBytesPerSec: 0,
        upBytesPerSec: 0,
        justFinished: false,
      };
    }

    const baseUp = idx === 1 ? 9_400_000 : idx === 2 ? 7_200_000 : 4_800_000;
    const up = Math.round(baseUp * mult * wave * stealthFactor);
    return {
      ...item,
      uploadedBytes: item.uploadedBytes + Math.round(up * 1.2),
      upBytesPerSec: up,
      peers: stealth
        ? Math.max(2, (idx === 1 ? 3 : 4) + (tick % 2))
        : (idx === 1 ? 6 : 10) + ((tick + idx) % 3),
      justFinished: item.justFinished && tick % 3 !== 0 ? true : false,
    };
  });
}
