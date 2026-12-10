import { render, screen } from "@testing-library/svelte";
import userEvent from "@testing-library/user-event";
import { createAgent } from "@ui-sdk/svelte/agent";
import { expect, test } from "vitest";
import App from "./App.svelte";
import type { CatalogModel } from "./lib/nostr";
import { DEMO_TRANSFERS } from "./lib/transfers";

const SAMPLE_MODELS: CatalogModel[] = [
  {
    id: "ev-qwen",
    name: "Qwen/Qwen2.5-7B-Instruct",
    repoId: "Qwen/Qwen2.5-7B-Instruct",
    revision: "main",
    license: "Apache-2.0",
    autoSeedEligible: true,
    verified: true,
    sizeBytes: 15_200_000_000,
    magnetUri: "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    webSeedUrl: "https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/resolve/main/",
    infohashV2: "b".repeat(64),
    pubkey: "c".repeat(64),
    createdAt: 1_750_000_100,
  },
  {
    id: "ev-llama",
    name: "meta-llama/Llama-3.1-8B",
    repoId: "meta-llama/Llama-3.1-8B",
    revision: "main",
    license: "llama3.1",
    autoSeedEligible: false,
    verified: false,
    sizeBytes: 16_000_000_000,
    magnetUri: "magnet:?xt=urn:btih:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    pubkey: "d".repeat(64),
    createdAt: 1_750_000_000,
  },
];

let approveConfirm = false;
const agent = createAgent({
  allow: (step) => !step.confirm || approveConfirm,
});

test("keyboard filtering, tabs, and dialog inspection work end to end", async () => {
  const user = userEvent.setup();
  render(App, { initialModels: SAMPLE_MODELS, connectRelays: false });

  expect(screen.getByText("Qwen/Qwen2.5-7B-Instruct")).toBeTruthy();
  expect(screen.getByText("meta-llama/Llama-3.1-8B")).toBeTruthy();

  const verifiedSwitch = screen.getByRole("switch", { name: "Verified SHA-256 only" });
  verifiedSwitch.focus();
  await user.keyboard(" ");
  expect(screen.getByText("Qwen/Qwen2.5-7B-Instruct")).toBeTruthy();
  expect(screen.queryByText("meta-llama/Llama-3.1-8B")).toBeNull();

  const inspectTrigger = screen.getByRole("button", {
    name: "Inspect Qwen/Qwen2.5-7B-Instruct",
  });
  await user.click(inspectTrigger);
  expect(screen.getByText("Hybrid v2 InfoHash")).toBeTruthy();

  const closeBtn = screen.getByRole("button", { name: "Close details" });
  await user.click(closeBtn);
  expect(document.activeElement).toBe(inspectTrigger);

  const copyBtn = screen.getByRole("button", { name: "Copy magnet" });
  await user.click(copyBtn);
  expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();

  expect(screen.queryByRole("tab", { name: "Icon system" })).toBeNull();

  const themeBtn = screen.getByRole("button", { name: "Switch to light theme" });
  await user.click(themeBtn);
  expect(document.documentElement.getAttribute("data-color-scheme")).toBe("light");
  expect(screen.getByRole("button", { name: "Switch to dark theme" })).toBeTruthy();
});

test("agent bridge finds every control, drives settings, and gates Panic stop confirmation", async () => {
  approveConfirm = false;
  render(App, { initialModels: SAMPLE_MODELS, connectRelays: false });

  const components = agent
    .snapshot()
    .filter(
      (entry) =>
        !entry.offPage && entry.component !== "more" && entry.component !== "closed"
    );

  for (const entry of components) {
    expect(
      entry.label,
      `${entry.component} ${entry.ref} has no accessible name`
    ).toBeTruthy();
  }

  const labels = components.map((entry) => entry.label);
  for (const expected of [
    "Switch to light theme",
    "Uncentral sections",
    "Search models",
    "License policy",
    "Verified SHA-256 only",
  ]) {
    expect(labels, `${expected} missing from agent snapshot`).toContain(expected);
  }

  const searchRes = await agent.act({
    steps: [
      { ref: "Search models", action: "setValue", args: ["Qwen"] },
      { ref: "License policy", action: "setValue", args: ["Auto-seed"] },
      { ref: "Uncentral sections", action: "select", args: ["Node controls"] },
    ],
  });
  expect(searchRes.ok, searchRes.error?.message).toBe(true);

  const nodeRes = await agent.act({
    steps: [
      { ref: "Seeding strength", action: "setValue", args: ["Helpful"] },
      { ref: "Stealth mode", action: "setChecked", args: [true] },
    ],
  });
  expect(nodeRes.ok, nodeRes.error?.message).toBe(true);
  expect(screen.getByText("Stealth mode (Tor / VPN only, UDP disabled)")).toBeTruthy();

  const panicStep = {
    steps: [{ ref: "Panic stop", action: "press", args: ["Confirm panic stop"] }],
  };
  const blocked = await agent.act(panicStep);
  expect(blocked.ok).toBe(false);

  approveConfirm = true;
  const approved = await agent.act(panicStep);
  expect(approved.ok, approved.error?.message).toBe(true);
  expect(screen.getByText("Stopped (Panic mode)")).toBeTruthy();
});

test("transfers tab shows active swarm progress and per-model seeding controls", async () => {
  const user = userEvent.setup();
  render(App, {
    initialModels: SAMPLE_MODELS,
    initialTransfers: DEMO_TRANSFERS,
    initialTab: "transfers",
    connectRelays: false,
  });

  expect(await screen.findByText("Shared this month")).toBeTruthy();
  expect(screen.getByText("Qwen/Qwen2.5-Coder-7B-Instruct")).toBeTruthy();

  const toggle = screen.getByRole("switch", {
    name: "Seed deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
  });
  await user.click(toggle);
  expect(toggle.getAttribute("aria-checked")).toBe("false");

  const components = agent
    .snapshot()
    .filter(
      (entry) =>
        !entry.offPage && entry.component !== "more" && entry.component !== "closed"
    );
  for (const entry of components) {
    expect(
      entry.label,
      `${entry.component} ${entry.ref} has no accessible name`
    ).toBeTruthy();
  }
});

test("minimal 3-step onboarding updates seeding strength and closes cleanly", async () => {
  const user = userEvent.setup();
  render(App, {
    initialModels: SAMPLE_MODELS,
    initialTransfers: DEMO_TRANSFERS,
    initialTab: "transfers",
    showOnboarding: true,
    connectRelays: false,
  });

  expect(await screen.findByText("Zero-config local detection")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Continue" }));

  expect(screen.getByText("Choose seeding strength")).toBeTruthy();
  await user.click(screen.getByRole("radio", { name: "Helpful" }));
  await user.click(screen.getByRole("button", { name: "Continue" }));

  expect(screen.getByText("Connect your AI agent")).toBeTruthy();
  const copyPromptBtn = screen.getByRole("button", { name: "Copy prompt" });
  await user.click(copyPromptBtn);
  expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy();

  await user.click(screen.getByRole("button", { name: "Start sharing" }));

  expect(screen.queryByText("Connect your AI agent")).toBeNull();
  expect(screen.getByText(/helpful mode/i)).toBeTruthy();
});

test("native desktop mode renders live telemetry, dataset quarantine reasons, and sends download IPC", async () => {
  const user = userEvent.setup();
  const sent: string[] = [];
  window.ipc = {
    postMessage: (msg: string) => {
      sent.push(msg);
    },
  };
  window.__uncentralLatestSnapshot = {
    headline: "Uncentral · Sharing 1 models · 1.2 GB this month",
    adaptiveReason: "AC power · balanced",
    identityFingerprint: "a1b2c3d4e5f6",
    pointsTotal: 250,
    streakDays: 4,
    sharedBytesMonth: 1_200_000_000,
    currentUploadBps: 4_500_000,
    totalConnectedPeers: 3,
    sharingEnabled: true,
    strength: "balanced",
    stealthMode: false,
    panicActive: false,
    scanning: false,
    models: [
      {
        id: "hf-dataset:evil/trojan@main",
        name: "dataset:evil/trojan",
        repoId: "evil/trojan",
        ecosystem: "Hugging Face Dataset",
        sizeBytes: 4096,
        license: "MIT",
        autoSeedEligible: true,
        verified: false,
        corrupted: true,
        quarantineReason: "loader.py: blocked unsafe dataset file: disallowed extension",
        seedingEnabled: false,
      },
    ],
    activeDownloads: [],
  };

  render(App, {
    initialTab: "transfers",
    nativeMode: true,
    connectRelays: false,
  });

  expect(await screen.findByText("Quarantined")).toBeTruthy();
  expect(
    screen.getByText(/loader\.py: blocked unsafe dataset file/i)
  ).toBeTruthy();

  const input = screen.getByLabelText("Install model or dataset (HF repo or magnet URI)");
  await user.type(input, "open/clean-corpus");
  const dsToggle = screen.getByRole("switch", { name: "Install as pure-data dataset" });
  await user.click(dsToggle);
  const dlBtn = screen.getByRole("button", { name: "Download" });
  await user.click(dlBtn);

  const parsed = sent.map((s) => JSON.parse(s));
  expect(
    parsed.some(
      (msg) =>
        msg.type === "download" &&
        msg.repo_id === "open/clean-corpus" &&
        msg.is_dataset === true
    )
  ).toBe(true);

  delete window.ipc;
  delete window.__uncentralLatestSnapshot;
});

test("catalog surfaces OpenFace pinned-witness endangered datasets with one-click rescue install", async () => {
  const user = userEvent.setup();
  const sent: string[] = [];
  window.ipc = {
    postMessage: (msg: string) => {
      sent.push(msg);
    },
  };
  window.__uncentralLatestSnapshot = {
    headline: "Uncentral · Sharing 0 models · 0 B this month",
    adaptiveReason: "AC power · balanced",
    identityFingerprint: "a1b2c3d4e5f6",
    pointsTotal: 0,
    streakDays: 0,
    sharedBytesMonth: 0,
    sharingEnabled: true,
    strength: "balanced",
    stealthMode: false,
    panicActive: false,
    scanning: false,
    models: [],
    activeDownloads: [],
    endangeredOpenFace: [
      {
        repoId: "open-thoughts/OpenThoughts3-1.2M",
        repoType: "dataset",
        revision: "abcdef123456",
        sizeBytes: 28_200_000_000,
        license: "apache-2.0",
        seederCount: 0,
        health: "endangered",
        verifiedWitnesses: 1,
        infohashV2: "a".repeat(64),
        magnetUri: `magnet:?xt=urn:btmh:1220${"a".repeat(64)}`,
        webSeedUrl: "https://openface.co/ws/dataset/open-thoughts/OpenThoughts3-1.2M/abcdef123456/",
        summary: "Open reasoning dataset verified by pinned OpenFace witness.",
      },
    ],
  };

  render(App, {
    initialTab: "catalog",
    nativeMode: true,
    connectRelays: false,
  });

  expect(await screen.findByText("open-thoughts/OpenThoughts3-1.2M")).toBeTruthy();
  expect(screen.getByText("OpenFace Witness")).toBeTruthy();
  expect(screen.getByText(/Endangered · 0 seeders/i)).toBeTruthy();
  expect(screen.getByText("Dataset")).toBeTruthy();

  await user.click(screen.getByRole("button", { name: "Install & rescue" }));

  const parsed = sent.map((s) => JSON.parse(s));
  expect(
    parsed.some(
      (msg) =>
        msg.type === "download" &&
        msg.repo_id === "open-thoughts/OpenThoughts3-1.2M" &&
        msg.is_dataset === true &&
        msg.rev === "abcdef123456"
    )
  ).toBe(true);

  delete window.ipc;
  delete window.__uncentralLatestSnapshot;
});
