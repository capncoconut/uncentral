<script lang="ts">
  import {
    AlertDialog,
    AlertDialogBackdrop,
    AlertDialogClose,
    AlertDialogContent,
    AlertDialogDescription,
    AlertDialogTitle,
    AlertDialogTrigger,
  } from "@ui-sdk/svelte/alert-dialog";
  import { Button } from "@ui-sdk/svelte/button";
  import {
    Dialog,
    DialogBackdrop,
    DialogClose,
    DialogContent,
    DialogDescription,
    DialogTitle,
    DialogTrigger,
  } from "@ui-sdk/svelte/dialog";
  import { Field, FieldDescription, FieldLabel } from "@ui-sdk/svelte/field";
  import { Input, InputClear, InputGroup } from "@ui-sdk/svelte/input";
  import {
    Popover,
    PopoverClose,
    PopoverContent,
    PopoverDescription,
    PopoverTitle,
    PopoverTrigger,
  } from "@ui-sdk/svelte/popover";
  import { Progress, ProgressIndicator, ProgressTrack } from "@ui-sdk/svelte/progress";
  import {
    SegmentedControl,
    SegmentedControlIndicator,
    SegmentedControlItem,
  } from "@ui-sdk/svelte/segmented-control";
  import { Separator } from "@ui-sdk/svelte/separator";
  import { Switch, SwitchThumb } from "@ui-sdk/svelte/switch";
  import {
    Tabs,
    TabsIndicator,
    TabsList,
    TabsPanel,
    TabsTab,
    TabsTabIcon,
  } from "@ui-sdk/svelte/tabs";
  import { onMount } from "svelte";
  import CopyIconMorph from "./lib/components/CopyIconMorph.svelte";
  import Icon from "./lib/components/Icon.svelte";
  import NodeStateMorph, { type NodeIconState } from "./lib/components/NodeStateMorph.svelte";
  import OnboardingDialog from "./lib/components/OnboardingDialog.svelte";
  import ThemeIconMorph from "./lib/components/ThemeIconMorph.svelte";
  import TransferIconMorph from "./lib/components/TransferIconMorph.svelte";
  import {
    postNativeAction,
    subscribeNativeSnapshots,
    type NativeDesktopSnapshot,
  } from "./lib/native";
  import {
    DEFAULT_RELAYS,
    formatBytes,
    isPermissiveLicense,
    subscribeCatalog,
    type CatalogModel,
  } from "./lib/nostr";
  import {
    formatSpeed,
    tickDemoTransfers,
    transferPercent,
    type TransferItem,
  } from "./lib/transfers";

  interface Props {
    initialModels?: CatalogModel[];
    initialTransfers?: TransferItem[];
    initialTab?: "catalog" | "transfers" | "node";
    simulateTransfers?: boolean;
    connectRelays?: boolean;
    showOnboarding?: boolean;
    nativeMode?: boolean;
  }

  let {
    initialModels = [],
    initialTransfers = [],
    initialTab = "catalog",
    simulateTransfers = false,
    connectRelays = true,
    showOnboarding = false,
    nativeMode = false,
  }: Props = $props();

  let activeTab = $state<string | null>("catalog");
  let colorScheme = $state<"light" | "dark">("dark");
  let onboardingOpen = $state(false);
  let query = $state("");
  let licenseFilter = $state<string | null>("all");
  let verifiedOnly = $state(false);
  let transferFilter = $state<string | null>("all");
  let quickInstallTarget = $state("");
  let quickInstallIsDataset = $state(false);
  let discoveredModels = $state<CatalogModel[]>([]);
  let transferOverrides = $state<TransferItem[] | null>(null);
  let nativeSnapshot = $state<NativeDesktopSnapshot | null>(null);

  const nativeCatalogModels = $derived<CatalogModel[]>(
    (nativeSnapshot?.models ?? [])
      .filter((m) => Boolean(m.magnetUri))
      .map((m) => ({
        id: m.id,
        name: m.name,
        repoId: m.repoId,
        revision: m.revision,
        isDataset: m.ecosystem === "Hugging Face Dataset",
        sizeBytes: m.sizeBytes,
        license: m.license,
        autoSeedEligible: m.autoSeedEligible,
        verified: m.verified,
        infohashV2: m.infohashV2,
        magnetUri: m.magnetUri ?? "",
        webSeedUrl: m.webSeedUrl,
        pubkey: nativeSnapshot?.identityFingerprint ?? "local",
        createdAt: Math.floor(Date.now() / 1000),
        source: "local" as const,
      }))
  );

  const openFaceCatalogModels = $derived<CatalogModel[]>(
    (nativeSnapshot?.endangeredOpenFace ?? [])
      .filter((e) => e.verifiedWitnesses > 0 && Boolean(e.magnetUri))
      .map((e, idx) => ({
        id: `openface:${e.repoType}:${e.repoId}@${e.revision}`,
        name: e.repoId,
        repoId: e.repoId,
        revision: e.revision,
        isDataset: e.repoType === "dataset",
        sizeBytes: e.sizeBytes,
        license: e.license || "unknown",
        autoSeedEligible: isPermissiveLicense(e.license || ""),
        verified: e.verifiedWitnesses > 0,
        infohashV2: e.infohashV2,
        magnetUri: e.magnetUri,
        webSeedUrl: e.webSeedUrl,
        pubkey: "openface-witness",
        createdAt: Math.floor(Date.now() / 1000) - idx,
        source: "openface" as const,
        endangered: true,
        seederCount: e.seederCount,
        verifiedWitnesses: e.verifiedWitnesses,
        summary: e.summary,
      }))
  );

  const models = $derived.by(() => {
    const seen = new Set<string>();
    const merged: CatalogModel[] = [];
    for (const m of [
      ...nativeCatalogModels,
      ...openFaceCatalogModels,
      ...discoveredModels,
      ...initialModels,
    ]) {
      if (!seen.has(m.magnetUri)) {
        seen.add(m.magnetUri);
        merged.push(m);
      }
    }
    return merged.sort((a, b) => b.createdAt - a.createdAt);
  });

  const nativeTransfers = $derived<TransferItem[]>([
    ...(nativeSnapshot?.activeDownloads ?? []).map((dl): TransferItem => {
      const done = dl.status === "completed";
      const failed = dl.status === "failed";
      return {
        id: dl.id,
        name: dl.isDataset ? `dataset:${dl.repoId}` : dl.repoId,
        repoId: dl.repoId,
        license: dl.isDataset ? "Pure-data guard" : "Verifying",
        cacheFormat: dl.isDataset ? "Hugging Face Dataset" : "Hugging Face",
        sizeBytes: 100,
        completedBytes: done ? 100 : failed ? 0 : 42,
        uploadedBytes: 0,
        downBytesPerSec: 0,
        upBytesPerSec: 0,
        peers: 0,
        rarityMultiplier: 1.0,
        verified: done,
        autoSeedEligible: true,
        webSeedActive: dl.source !== "p2p-magnet" && dl.source !== "p2p-swarm",
        enabled: !failed,
        state: done ? "seeding" : failed ? "paused" : "downloading",
        justFinished: done,
        quarantined: failed,
        quarantineReason: failed ? dl.message : undefined,
        isDataset: dl.isDataset,
        note: `${dl.source} · ${dl.message}`,
      };
    }),
    ...(nativeSnapshot?.models ?? []).map((m): TransferItem => {
      const isDataset = m.ecosystem === "Hugging Face Dataset";
      const estSeeders = Math.max(1, m.estimatedSeeders ?? 1);
      const rarity = Math.min(8.0, 1.0 + 7.0 / Math.pow(estSeeders, 0.75));
      return {
        id: m.id,
        name: m.name,
        repoId: m.repoId ?? m.name,
        license: m.license,
        cacheFormat: m.ecosystem,
        sizeBytes: m.sizeBytes,
        completedBytes: m.sizeBytes,
        uploadedBytes: m.uploadedBytes ?? 0,
        downBytesPerSec: 0,
        upBytesPerSec: m.uploadBps ?? 0,
        peers: m.connectedPeers ?? 0,
        rarityMultiplier: Number(rarity.toFixed(1)),
        verified: m.verified,
        autoSeedEligible: m.autoSeedEligible,
        webSeedActive: Boolean(m.webSeedUrl),
        enabled: m.seedingEnabled && !m.corrupted,
        state: m.corrupted ? "paused" : m.seedingEnabled ? "seeding" : "paused",
        quarantined: m.corrupted,
        quarantineReason: m.quarantineReason,
        isDataset,
        note: m.corrupted
          ? `Quarantined — ${m.quarantineReason ?? "integrity or safety check failed"}`
          : m.autoSeedEligible
            ? `${m.license} · ${m.verified ? "Verified SHA-256 · PirateFace-compat" : "Local cache indexed"}`
            : `${m.license} · Manual-only license (toggle to opt in)`,
      };
    }),
  ]);

  const transfers = $derived(
    nativeMode ? nativeTransfers : (transferOverrides ?? initialTransfers)
  );

  let relays = $state<string[]>([...DEFAULT_RELAYS]);
  let customRelayInput = $state("");
  let relayState = $state<Record<string, "connecting" | "connected" | "closed">>({});
  let relayMenuRequested = $state(false);
  let windowInactive = $state(false);

  let sharingEnabled = $state(true);
  let seedingStrength = $state<string | null>("balanced");
  let stealthMode = $state(false);
  let panicTriggered = $state(false);
  let copiedId = $state<string | null>(null);

  const connectedRelayCount = $derived(
    Object.values(relayState).filter((s) => s === "connected").length
  );

  const anyRelayActive = $derived(
    Object.values(relayState).some((s) => s === "connected" || s === "connecting")
  );

  const filtered = $derived(
    models.filter((m) => {
      if (verifiedOnly && !m.verified) return false;
      if (licenseFilter === "permissive" && !m.autoSeedEligible) return false;
      if (licenseFilter === "endangered" && !m.endangered) return false;
      if (licenseFilter === "manual" && m.autoSeedEligible) return false;
      const q = query.trim().toLowerCase();
      if (!q) return true;
      return (
        m.name.toLowerCase().includes(q) ||
        (m.repoId ?? "").toLowerCase().includes(q) ||
        m.license.toLowerCase().includes(q) ||
        (m.summary ?? "").toLowerCase().includes(q)
      );
    })
  );

  const endangeredCount = $derived(models.filter((m) => m.endangered).length);

  const nodeRunning = $derived(sharingEnabled && !panicTriggered);

  const effectiveTransfers = $derived(
    transfers.map((item) => {
      if (!nodeRunning) {
        return {
          ...item,
          effectiveState: "paused" as const,
          downBytesPerSec: 0,
          upBytesPerSec: 0,
          peers: 0,
          justFinished: false,
        };
      }
      if (!item.enabled || item.state === "paused") {
        return {
          ...item,
          effectiveState: "paused" as const,
          downBytesPerSec: 0,
          upBytesPerSec: 0,
          peers: 0,
          justFinished: false,
        };
      }
      return {
        ...item,
        effectiveState: item.state,
      };
    })
  );

  const filteredTransfers = $derived(
    effectiveTransfers.filter((item) => {
      if (transferFilter === "active") return item.effectiveState !== "paused";
      if (transferFilter === "seeding") return item.effectiveState === "seeding";
      if (transferFilter === "datasets")
        return item.isDataset || item.cacheFormat === "Hugging Face Dataset";
      if (transferFilter === "paused") return item.effectiveState === "paused";
      return true;
    })
  );

  const activeTransferCount = $derived(
    effectiveTransfers.filter((item) => item.effectiveState !== "paused").length
  );

  const totalDownBps = $derived(
    effectiveTransfers.reduce((sum, item) => sum + item.downBytesPerSec, 0)
  );

  const totalUpBps = $derived(
    nativeMode && nativeSnapshot?.currentUploadBps !== undefined
      ? nativeSnapshot.currentUploadBps
      : effectiveTransfers.reduce((sum, item) => sum + item.upBytesPerSec, 0)
  );

  const totalSharedBytes = $derived(
    nativeMode
      ? (nativeSnapshot?.sharedBytesMonth ?? 0)
      : effectiveTransfers.reduce((sum, item) => sum + item.uploadedBytes, 0)
  );

  const totalPeers = $derived(
    nativeMode && nativeSnapshot?.totalConnectedPeers !== undefined
      ? nativeSnapshot.totalConnectedPeers
      : effectiveTransfers.reduce((sum, item) => sum + item.peers, 0)
  );

  const rarityPoints = $derived(
    nativeMode
      ? (nativeSnapshot?.pointsTotal ?? 0)
      : Math.round(
          effectiveTransfers.reduce(
            (sum, item) => sum + (item.uploadedBytes / 1_000_000_000) * 18 * item.rarityMultiplier,
            0
          )
        )
  );

  const streakLabel = $derived(
    !nodeRunning
      ? "Paused"
      : nativeMode
        ? `${nativeSnapshot?.streakDays ?? 0} ${nativeSnapshot?.streakDays === 1 ? "day" : "days"}`
        : "12 days"
  );

  const trayIconName = $derived<NodeIconState>(
    panicTriggered
      ? "uncentral-panic"
      : stealthMode
        ? "uncentral-stealth"
        : !sharingEnabled
          ? "uncentral-paused"
          : activeTransferCount === 0 && transfers.length > 0
            ? "uncentral-idle"
            : "uncentral-seed"
  );

  const isActivelySeeding = $derived(
    sharingEnabled &&
      !panicTriggered &&
      !stealthMode &&
      (transfers.length === 0 || activeTransferCount > 0)
  );

  const trayStatusSummary = $derived(
    panicTriggered
      ? "Stopped (Panic mode)"
      : stealthMode
        ? "Stealth mode (Tor / VPN only, UDP disabled)"
        : !sharingEnabled
          ? "Paused by you"
          : activeTransferCount === 0 && transfers.length > 0
            ? "Idle (all local models paused)"
            : `Sharing (${seedingStrength ?? "balanced"} mode)`
  );

  function toggleColorScheme() {
    colorScheme = colorScheme === "dark" ? "light" : "dark";
  }

  function completeOnboarding() {
    onboardingOpen = false;
    if (nativeMode) {
      if (
        seedingStrength === "gentle" ||
        seedingStrength === "balanced" ||
        seedingStrength === "helpful"
      ) {
        postNativeAction({ type: "set_strength", strength: seedingStrength });
      }
      postNativeAction({ type: "set_stealth", enabled: stealthMode });
    }
    try {
      window.localStorage?.setItem("uncentral.onboarded", "1");
    } catch {
      // Storage may be blocked in restricted origins.
    }
  }

  function setSharing(next: boolean) {
    sharingEnabled = next;
    if (next) panicTriggered = false;
    if (nativeMode) {
      postNativeAction({ type: "set_sharing", enabled: next });
    }
  }

  function setStrength(next: string | null) {
    seedingStrength = next;
    if (nativeMode && (next === "gentle" || next === "balanced" || next === "helpful")) {
      postNativeAction({ type: "set_strength", strength: next });
    }
  }

  function setStealth(next: boolean) {
    stealthMode = next;
    if (nativeMode) {
      postNativeAction({ type: "set_stealth", enabled: next });
    }
  }

  function startCatalogInstall(model: CatalogModel) {
    const isDataset = Boolean(model.isDataset) || model.name.startsWith("dataset:");
    const repoId = (model.repoId ?? model.name).replace(/^dataset:/, "");
    postNativeAction({
      type: "download",
      repo_id: repoId,
      rev: model.revision ?? "main",
      is_dataset: isDataset,
      magnet: model.magnetUri || undefined,
    });
    activeTab = "transfers";
  }

  function submitQuickInstall(event: SubmitEvent) {
    event.preventDefault();
    const raw = quickInstallTarget.trim();
    if (!raw) return;
    const isMagnet = raw.startsWith("magnet:?");
    let repoId = raw;
    if (isMagnet) {
      const dn = new URLSearchParams(raw.slice("magnet:?".length)).get("dn");
      repoId = dn && dn.includes("/") ? dn : `p2p/${dn ? dn.replace(/[^a-zA-Z0-9._-]/g, "-") : "magnet-asset"}`;
    }
    postNativeAction({
      type: "download",
      repo_id: repoId,
      rev: "main",
      is_dataset: quickInstallIsDataset,
      magnet: isMagnet ? raw : undefined,
    });
    quickInstallTarget = "";
  }

  function toggleTransfer(id: string, enabled: boolean) {
    if (nativeMode) {
      postNativeAction({ type: "set_model_seeding", id, enabled });
      return;
    }
    transferOverrides = transfers.map((item) => {
      if (item.id !== id) return item;
      const nextState = !enabled
        ? "paused"
        : item.completedBytes < item.sizeBytes
          ? "downloading"
          : "seeding";
      return {
        ...item,
        enabled,
        state: nextState,
        justFinished: false,
        downBytesPerSec: enabled && nextState === "downloading" ? 24_200_000 : 0,
        upBytesPerSec: enabled ? (nextState === "seeding" ? 5_400_000 : 1_800_000) : 0,
        peers: enabled ? Math.max(4, item.peers || 6) : 0,
      };
    });
  }

  $effect(() => {
    document.documentElement.setAttribute("data-color-scheme", colorScheme);
  });

  $effect(() => {
    if (windowInactive) {
      document.documentElement.setAttribute("data-window-inactive", "1");
    } else {
      document.documentElement.removeAttribute("data-window-inactive");
    }
  });

  // Lazily open Nostr relay WebSockets only when Catalog/Relays is active AND Stealth mode is off.
  // Entering Stealth mode tears down all clearnet WebSockets immediately to prevent IP leaks.
  $effect(() => {
    const shouldConnect =
      connectRelays && !stealthMode && (activeTab === "catalog" || relayMenuRequested);
    const currentRelays = relays;
    if (!shouldConnect) {
      relayState = {};
      return;
    }
    const stop = subscribeCatalog(
      currentRelays,
      recordDiscoveredModel,
      (relay, st) => {
        relayState = { ...relayState, [relay]: st };
      }
    );
    return () => {
      stop();
    };
  });

  function recordDiscoveredModel(m: CatalogModel) {
    if (!discoveredModels.some((existing) => existing.magnetUri === m.magnetUri)) {
      discoveredModels = [m, ...discoveredModels];
    }
  }

  onMount(() => {
    activeTab = initialTab;
    onboardingOpen = showOnboarding;

    const syncWindowActivity = () => {
      windowInactive = document.hidden || !document.hasFocus();
    };
    const handleBlur = () => {
      windowInactive = true;
    };
    const handleFocus = () => {
      windowInactive = document.hidden;
    };
    document.addEventListener("visibilitychange", syncWindowActivity);
    window.addEventListener("blur", handleBlur);
    window.addEventListener("focus", handleFocus);

    let stopNative: (() => void) | undefined;
    if (nativeMode) {
      stopNative = subscribeNativeSnapshots((snap) => {
        nativeSnapshot = snap;
        sharingEnabled = snap.sharingEnabled;
        seedingStrength = snap.strength;
        stealthMode = snap.stealthMode;
        panicTriggered = snap.panicActive;
      });
      postNativeAction({ type: "ready" });
    }

    let timer: ReturnType<typeof setInterval> | undefined;
    if (simulateTransfers) {
      let tick = 0;
      timer = setInterval(() => {
        if (!sharingEnabled || panicTriggered || windowInactive) return;
        tick += 1;
        transferOverrides = tickDemoTransfers(transfers, tick, seedingStrength, stealthMode);
      }, 1200);
    }

    return () => {
      document.removeEventListener("visibilitychange", syncWindowActivity);
      window.removeEventListener("blur", handleBlur);
      window.removeEventListener("focus", handleFocus);
      stopNative?.();
      if (timer) clearInterval(timer);
    };
  });

  function addRelay(event: SubmitEvent) {
    event.preventDefault();
    const cleaned = customRelayInput.trim();
    if (!cleaned.startsWith("wss://") && !cleaned.startsWith("ws://")) return;
    relayMenuRequested = true;
    if (!relays.includes(cleaned)) {
      relays = [...relays, cleaned];
    }
    customRelayInput = "";
  }

  async function copyMagnet(m: CatalogModel) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(m.magnetUri);
      }
    } catch {
      // Clipboard API may reject on insecure preview origins; still show feedback.
    }
    copiedId = m.id;
    setTimeout(() => {
      if (copiedId === m.id) copiedId = null;
    }, 1600);
  }

  function handlePanicClose(open: boolean, details: { returnValue?: string }) {
    if (!open && details.returnValue === "confirm") {
      panicTriggered = true;
      sharingEnabled = false;
      if (nativeMode) {
        postNativeAction({ type: "panic" });
      }
    }
  }
</script>

<div class="emergency-rail" data-active={panicTriggered ? "" : undefined} aria-hidden="true"></div>

<OnboardingDialog
  bind:open={onboardingOpen}
  bind:seedingStrength
  bind:stealthMode
  onComplete={completeOnboarding}
/>

<main class="shell" data-node-state={trayIconName}>
  <header class="topbar">
    <div class="brand">
      <span class="brand-mark" data-state={trayIconName}>
        <NodeStateMorph state={trayIconName} size={24} seedingActive={isActivelySeeding} />
      </span>
      <div>
        <h1>Uncentral</h1>
        <p class="subtitle">
          Serverless IPFS catalog for open-weight AI models · Nostr NIP-94 discovery &amp; hybrid
          BitTorrent v2 with Hugging Face web seeds.
        </p>
      </div>
    </div>

    <div class="header-actions">
      <Button onclick={() => (onboardingOpen = true)}>Setup</Button>

      <Popover>
        <PopoverTrigger onclick={() => (relayMenuRequested = true)}>
          <Icon name="relay" size={16} motion="relay" active={anyRelayActive} />
          <span>Relays ({connectedRelayCount}/{relays.length})</span>
        </PopoverTrigger>
        <PopoverContent align="end" sideOffset={8}>
          <PopoverTitle>Decentralized Nostr Relays</PopoverTitle>
          <PopoverDescription>
            {#if stealthMode}
              Direct browser WebSocket relays are paused while Stealth mode is enabled to prevent
              clearnet IP leaks.
            {:else}
              Signed NIP-94 (kind 1063) model listings stream directly from these relays with no
              central server.
            {/if}
          </PopoverDescription>
          <ul class="relay-list">
            {#each relays as relay (relay)}
              <li class="relay-row">
                <span class="mono">{relay.replace("wss://", "")}</span>
                <span class="relay-state" data-state={relayState[relay] ?? "closed"}>
                  {stealthMode ? "stealth" : (relayState[relay] ?? "idle")}
                </span>
              </li>
            {/each}
          </ul>
          <Separator />
          <form class="relay-form" onsubmit={addRelay}>
            <Field>
              <FieldLabel>Add relay URL</FieldLabel>
              <Input
                bind:value={customRelayInput}
                placeholder="wss://relay.example.org"
                type="url"
              />
            </Field>
            <div class="row-end">
              <PopoverClose>Done</PopoverClose>
              <Button type="submit" data-variant="solid">Add relay</Button>
            </div>
          </form>
        </PopoverContent>
      </Popover>

      <Button
        class="theme-toggle"
        onclick={toggleColorScheme}
        aria-label={colorScheme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        title={colorScheme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      >
        <ThemeIconMorph scheme={colorScheme} size={16} />
      </Button>
    </div>
  </header>

  <Tabs bind:value={activeTab}>
    <TabsList aria-label="Uncentral sections">
      <TabsTab value="catalog">
        <TabsTabIcon>
          <Icon name="swarm-nodes" size={16} />
        </TabsTabIcon>
        Catalog
      </TabsTab>
      <TabsTab value="transfers">
        <TabsTabIcon>
          <Icon name="download" size={16} motion="download" />
        </TabsTabIcon>
        Transfers{activeTransferCount > 0 ? ` (${activeTransferCount})` : ""}
      </TabsTab>
      <TabsTab value="node">
        <TabsTabIcon>
          <NodeStateMorph state={trayIconName} size={16} seedingActive={isActivelySeeding} />
        </TabsTabIcon>
        Node controls
      </TabsTab>
      <TabsIndicator />
    </TabsList>

    <TabsPanel value="catalog">
      <section class="filters">
        <Field class="search-field">
          <FieldLabel>Search models</FieldLabel>
          <InputGroup>
            <Icon name="search" size={16} tone="muted" class="input-leading-icon" />
            <Input
              type="search"
              bind:value={query}
              placeholder="Search models, repos, or SPDX licenses…"
            />
            <InputClear aria-label="Clear search">
              <Icon name="close" size={16} tone="muted" />
            </InputClear>
          </InputGroup>
        </Field>

        <Field>
          <FieldLabel>License policy</FieldLabel>
          <SegmentedControl bind:value={licenseFilter}>
            <SegmentedControlIndicator />
            <SegmentedControlItem value="all">All</SegmentedControlItem>
            <SegmentedControlItem value="permissive">Auto-seed</SegmentedControlItem>
            {#if endangeredCount > 0}
              <SegmentedControlItem value="endangered">
                Endangered ({endangeredCount})
              </SegmentedControlItem>
            {/if}
            <SegmentedControlItem value="manual">Manual-only</SegmentedControlItem>
          </SegmentedControl>
        </Field>

        <label class="switch-label" data-slot="label">
          <span>Verified SHA-256 only</span>
          <Switch bind:checked={verifiedOnly}>
            <SwitchThumb />
          </Switch>
        </label>
      </section>

      <Separator />

      {#if filtered.length === 0}
        <div class="empty-state">
          <Icon name="relay" size={24} motion="relay" active={anyRelayActive} />
          <p>
            {#if models.length === 0}
              Listening to Nostr NIP-94 (kind 1063) relays for verified open-weight models…
            {:else}
              No models match the active search and license filters.
            {/if}
          </p>
          <p class="hint">
            Run <code>uncentral</code> in your menu bar or <code>uncentral-ctl scan --verify</code>
            to automatically detect and seed local Hugging Face, Ollama, LM Studio, and MLX models.
          </p>
        </div>
      {:else}
        <div class="catalog-grid">
          {#each filtered as model (model.id)}
            <article class="model-card" data-endangered={model.endangered ? "" : undefined}>
              <div class="card-header">
                <h2>{model.name}</h2>
                {#if model.verified}
                  <span class="pill verified">
                    <Icon name="verified-shield" size={16} tone="green" />
                    <span>{model.source === "openface" ? "OpenFace Witness" : "Verified"}</span>
                  </span>
                {/if}
              </div>

              <div class="card-meta">
                <span>{formatBytes(model.sizeBytes)}</span>
                <span aria-hidden="true">·</span>
                <span class="pill" data-auto={model.autoSeedEligible ? "" : undefined}>
                  {model.license}
                </span>
                {#if model.isDataset}
                  <span class="pill dataset-pill">Dataset</span>
                {/if}
                {#if model.subset}
                  <span class="pill">{model.subset}</span>
                {/if}
                {#if model.endangered}
                  <span class="pill rare">
                    Endangered · {model.seederCount ?? 0}
                    {(model.seederCount ?? 0) === 1 ? " seeder" : " seeders"}
                  </span>
                {/if}
              </div>

              {#if model.summary}
                <p class="hint card-summary">{model.summary}</p>
              {/if}

              <div class="card-actions">
                {#if nativeMode}
                  <Button data-variant="solid" onclick={() => startCatalogInstall(model)}>
                    <Icon name="download" size={16} tone="current" motion="download" />
                    <span>{model.endangered ? "Install & rescue" : "Install locally"}</span>
                  </Button>
                {:else}
                  <Button data-variant="solid">
                    {#snippet render({ props })}
                      <a
                        {...props}
                        href={`uncentral://download?magnet=${encodeURIComponent(model.magnetUri)}`}
                      >
                        <Icon name="download" size={16} tone="current" motion="download" />
                        <span>Open in Uncentral</span>
                      </a>
                    {/snippet}
                  </Button>
                {/if}

                <Button onclick={() => copyMagnet(model)}>
                  <CopyIconMorph copied={copiedId === model.id} size={16} />
                  <span>{copiedId === model.id ? "Copied" : "Copy magnet"}</span>
                </Button>

                <Dialog>
                  <DialogTrigger aria-label={`Inspect ${model.name}`}>
                    <Icon name="magnet" size={16} motion="magnet" />
                    <span>Inspect</span>
                  </DialogTrigger>
                  <DialogBackdrop />
                  <DialogContent>
                    <DialogTitle>{model.name}</DialogTitle>
                    <DialogDescription>
                      Cryptographic verification metadata and zero-copy Hugging Face cache install
                      command.
                    </DialogDescription>
                    <dl class="detail-list">
                      <dt>Hybrid v2 InfoHash</dt>
                      <dd class="mono">{model.infohashV2 ?? "v1 compat swarm"}</dd>
                      <dt>Swarm Profile</dt>
                      <dd class="mono">
                        {model.source === "openface"
                          ? `OpenFace Witness (${model.verifiedWitnesses ?? 1} pinned Ed25519) · BEP-52 hybrid v2+v1`
                          : model.repoId
                            ? "PirateFace-compat · BEP-52 hybrid v2+v1"
                            : "UncentralFast · BEP-52 hybrid v2+v1"}
                      </dd>
                      <dt>BEP-19 Web Seed</dt>
                      <dd class="mono">{model.webSeedUrl ?? "Swarm peers only"}</dd>
                      <dt>Native Cache CLI</dt>
                      <dd class="mono">
                        uncentral-ctl download {model.repoId ?? model.name}
                        {model.isDataset ? " --dataset" : ""}
                        {model.revision ? ` --rev ${model.revision}` : ""}
                      </dd>
                    </dl>
                    <div class="row-end">
                      <DialogClose data-variant="solid">Close details</DialogClose>
                    </div>
                  </DialogContent>
                </Dialog>
              </div>
            </article>
          {/each}
        </div>
      {/if}
    </TabsPanel>

    <TabsPanel value="transfers">
      <section class="transfers-panel" data-panic={panicTriggered ? "" : undefined}>
        {#if panicTriggered || !sharingEnabled || stealthMode}
          <div class="status-banner banner-enter" data-state={trayIconName}>
            <NodeStateMorph state={trayIconName} size={24} seedingActive={isActivelySeeding} />
            <div class="banner-body">
              <strong>{trayStatusSummary}</strong>
              <p class="hint">
                {#if panicTriggered}
                  All peer sockets terminated and transient caches wiped. Re-enable sharing to
                  resume.
                {:else if !sharingEnabled}
                  Transfers are paused globally. Resume sharing anytime.
                {:else}
                  Routing peer traffic over Tor / VPN SOCKS5 proxy; UDP, DHT, and LAN discovery are
                  disabled.
                {/if}
              </p>
            </div>
            {#if panicTriggered || !sharingEnabled}
              <Button onclick={() => setSharing(true)}>
                Resume
              </Button>
            {/if}
          </div>
        {/if}

        <div class="stats-grid">
          <div class="stat-card">
            <span class="stat-label">Shared this month</span>
            <strong class="stat-value">{formatBytes(totalSharedBytes)}</strong>
            <span class="stat-sub" data-tone={totalUpBps > 0 ? "green" : "muted"}>
              ↑ {formatSpeed(totalUpBps)} · {totalPeers} peers
            </span>
          </div>

          <div class="stat-card">
            <span class="stat-label">Downloading</span>
            <strong class="stat-value">{formatSpeed(totalDownBps)}</strong>
            <span class="stat-sub" data-tone={totalDownBps > 0 ? "blue" : "muted"}>
              {totalDownBps > 0
                ? stealthMode
                  ? "Tor SOCKS5 · UDP disabled"
                  : "Swarm + HF web seed"
                : "No active downloads"}
            </span>
          </div>

          <div class="stat-card">
            <span class="stat-label">Rarity score</span>
            <strong class="stat-value">{rarityPoints.toLocaleString()} pts</strong>
            <span class="stat-sub" data-tone="muted">Signed Ed25519 local proofs</span>
          </div>

          <div class="stat-card">
            <span class="stat-label">Streak</span>
            <strong class="stat-value">{streakLabel}</strong>
            <span class="stat-sub" data-tone={nodeRunning ? "green" : "amber"}>
              {activeTransferCount} of {effectiveTransfers.length} models active
            </span>
          </div>
        </div>

        <div class="transfers-toolbar">
          <div class="toolbar-copy">
            <NodeStateMorph state={trayIconName} size={16} seedingActive={isActivelySeeding} />
            <span class="hint">
              {#if nativeMode && nativeSnapshot}
                {nativeSnapshot.scanning
                  ? "Scanning local caches…"
                  : `${nativeSnapshot.adaptiveReason} · id ${nativeSnapshot.identityFingerprint}`}
              {:else if stealthMode}
                Stealth SOCKS5 active
              {:else if !nodeRunning}
                {trayStatusSummary}
              {:else}
                AC power · {seedingStrength ?? "balanced"} mode · zero-copy cache
              {/if}
            </span>
          </div>

          <div class="toolbar-actions">
            {#if nativeMode}
              <Button onclick={() => postNativeAction({ type: "rescan" })}>Rescan</Button>
            {/if}
            <SegmentedControl aria-label="Filter transfers" bind:value={transferFilter}>
              <SegmentedControlIndicator />
              <SegmentedControlItem value="all">All</SegmentedControlItem>
              <SegmentedControlItem value="active">Active</SegmentedControlItem>
              <SegmentedControlItem value="seeding">Seeding</SegmentedControlItem>
              <SegmentedControlItem value="datasets">Datasets</SegmentedControlItem>
              <SegmentedControlItem value="paused">Paused</SegmentedControlItem>
            </SegmentedControl>
          </div>
        </div>

        {#if nativeMode}
          <form class="quick-install-bar" onsubmit={submitQuickInstall}>
            <Field>
              <FieldLabel>Install model or dataset (HF repo or magnet URI)</FieldLabel>
              <Input
                bind:value={quickInstallTarget}
                placeholder="org/repo or magnet:?xt=urn:btih:…"
              />
            </Field>
            <label class="switch-label" data-slot="label">
              <span>Dataset</span>
              <Switch aria-label="Install as pure-data dataset" bind:checked={quickInstallIsDataset}>
                <SwitchThumb />
              </Switch>
            </label>
            <Button type="submit" data-variant="solid">
              <Icon name="download" size={16} tone="current" motion="download" />
              <span>Download</span>
            </Button>
          </form>
        {/if}

        {#if filteredTransfers.length === 0}
          <div class="empty-state">
            <Icon name="uncentral-idle" size={24} />
            <p>No transfers match the selected filter.</p>
            <p class="hint">
              Start a download from the Catalog or run <code>uncentral-ctl scan --verify</code> to
              index local models.
            </p>
          </div>
        {:else}
          <div class="transfer-list">
            {#each filteredTransfers as item, idx (item.id)}
              {@const pct = transferPercent(item)}
              <article
                class="transfer-card"
                data-state={item.effectiveState}
                data-finished={item.justFinished ? "" : undefined}
                style={`--stagger:${Math.min(idx, 5) * 35}ms`}
              >
                <div class="finish-sheen" aria-hidden="true"></div>
                <div class="transfer-head">
                  <div class="transfer-title">
                    <TransferIconMorph
                      state={item.effectiveState}
                      size={16}
                      stealth={stealthMode}
                    />
                    <div>
                      <h2>{item.name}</h2>
                      <p class="hint">
                        {stealthMode && item.effectiveState !== "paused"
                          ? "Tor / VPN SOCKS5 TCP relay · UDP, DHT, and LAN disabled"
                          : item.note}
                      </p>
                    </div>
                  </div>

                  <div class="transfer-right">
                    <div class="transfer-badges">
                      <span
                        class="pill"
                        class:dataset-pill={item.isDataset || item.cacheFormat === "Hugging Face Dataset"}
                      >
                        {item.cacheFormat}
                      </span>
                      {#if item.quarantined}
                        <span class="pill quarantined-badge">Quarantined</span>
                      {/if}
                      {#if item.justFinished && !item.quarantined}
                        <span class="pill finished-badge">Finished · Seeding</span>
                      {/if}
                      {#if item.rarityMultiplier >= 2 && item.effectiveState === "seeding"}
                        <span class="pill rare">Rare {item.rarityMultiplier.toFixed(1)}×</span>
                      {/if}
                      {#if item.verified && !item.quarantined}
                        <span class="pill verified">
                          <Icon name="verified-shield" size={16} tone="green" />
                          <span>Verified</span>
                        </span>
                      {/if}
                    </div>

                    <Switch
                      aria-label={`Seed ${item.name}`}
                      checked={item.enabled && nodeRunning && !item.quarantined}
                      disabled={!nodeRunning || Boolean(item.quarantined)}
                      onCheckedChange={(checked) => toggleTransfer(item.id, checked)}
                    >
                      <SwitchThumb />
                    </Switch>
                  </div>
                </div>

                <div class="transfer-progress" data-state={item.effectiveState}>
                  <Progress
                    aria-label={`${item.name} progress`}
                    value={pct}
                    min={0}
                    max={100}
                  >
                    <ProgressTrack>
                      <ProgressIndicator />
                    </ProgressTrack>
                  </Progress>
                </div>

                <div class="transfer-foot">
                  <span class="state-chip" data-state={item.effectiveState}>
                    {#if item.effectiveState === "downloading"}
                      Downloading {pct.toFixed(1)}% · {formatBytes(item.completedBytes)} / {formatBytes(item.sizeBytes)}
                    {:else if item.effectiveState === "verifying"}
                      Verifying SHA-256 {pct.toFixed(1)}%
                    {:else if item.effectiveState === "seeding"}
                      Seeding · {formatBytes(item.uploadedBytes)} shared
                    {:else}
                      {item.autoSeedEligible ? "Paused" : "Manual-only · Paused"}
                    {/if}
                  </span>

                  <div class="transfer-speeds">
                    {#if item.downBytesPerSec > 0}
                      <span class="speed down">↓ {formatSpeed(item.downBytesPerSec)}</span>
                    {/if}
                    {#if item.upBytesPerSec > 0}
                      <span class="speed up">↑ {formatSpeed(item.upBytesPerSec)}</span>
                    {/if}
                    <span class="peers">
                      {item.peers > 0
                        ? `${item.peers} ${item.peers === 1 ? "peer" : "peers"}${item.webSeedActive && !stealthMode ? " + HF" : ""}`
                        : "0 peers"}
                    </span>
                  </div>
                </div>
              </article>
            {/each}
          </div>
        {/if}
      </section>
    </TabsPanel>

    <TabsPanel value="node">
      <section class="node-panel">
        <div class="status-banner" data-state={trayIconName}>
          <NodeStateMorph state={trayIconName} size={24} seedingActive={isActivelySeeding} />
          <div class="banner-body">
            <strong>{trayStatusSummary}</strong>
            <p class="hint">
              Mirrors the native Uncentral system tray controls with zero accounts and local-first
              Ed25519 identity.
            </p>
          </div>
        </div>

        <Field data-variant="card">
          <div class="field-copy">
            <FieldLabel>Sharing enabled</FieldLabel>
            <FieldDescription>
              Auto-seeds verified permissive SPDX models and pauses automatically on battery or
              metered links.
            </FieldDescription>
          </div>
          <Switch
            bind:checked={sharingEnabled}
            onCheckedChange={(next) => setSharing(next)}
          >
            <SwitchThumb />
          </Switch>
        </Field>

        <Field data-variant="card">
          <div class="field-copy">
            <FieldLabel>Seeding strength</FieldLabel>
            <FieldDescription>
              Single adaptive control governing upload ceilings, idle boost, and overnight sharing.
            </FieldDescription>
          </div>
          <SegmentedControl
            bind:value={seedingStrength}
            onValueChange={(next) => setStrength(next)}
          >
            <SegmentedControlIndicator />
            <SegmentedControlItem value="gentle">Gentle</SegmentedControlItem>
            <SegmentedControlItem value="balanced">Balanced</SegmentedControlItem>
            <SegmentedControlItem value="helpful">Helpful</SegmentedControlItem>
          </SegmentedControl>
        </Field>

        <Field data-variant="card">
          <div class="field-copy">
            <FieldLabel>Stealth mode</FieldLabel>
            <FieldDescription>
              Hard-disables UDP, DHT, LSD, and UPnP; forces TCP traffic through Tor or VPN SOCKS5.
            </FieldDescription>
          </div>
          <Switch
            bind:checked={stealthMode}
            onCheckedChange={(next) => setStealth(next)}
          >
            <SwitchThumb />
          </Switch>
        </Field>

        <Separator />

        <div class="panic-row" data-active={panicTriggered ? "" : undefined}>
          <div>
            <strong>Emergency stop</strong>
            <p class="hint">
              Immediately kills the sandboxed seeder process and wipes transient logs and caches.
            </p>
          </div>
          <AlertDialog onOpenChange={handlePanicClose}>
            <AlertDialogTrigger class="panic-trigger" data-variant="destructive">
              <span class="panic-wipe" aria-hidden="true"></span>
              <span class="panic-trigger-label">
                <Icon name="uncentral-panic" size={16} tone="current" motion="panic" />
                <span>Panic stop</span>
              </span>
            </AlertDialogTrigger>
            <AlertDialogBackdrop />
            <AlertDialogContent>
              <AlertDialogTitle>Activate Panic stop?</AlertDialogTitle>
              <AlertDialogDescription>
                This immediately terminates the sandboxed seeder worker and wipes transient peer
                caches and logs. Your encrypted local contribution proofs remain untouched unless
                identity rotation is enabled.
              </AlertDialogDescription>
              <div class="row-end">
                <AlertDialogClose>Cancel panic</AlertDialogClose>
                <AlertDialogClose
                  data-variant="destructive"
                  value="confirm"
                  data-agent-confirm="Stops seeding immediately and wipes transient local logs and caches."
                >
                  Confirm panic stop
                </AlertDialogClose>
              </div>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </section>
    </TabsPanel>
  </Tabs>
</main>

<style>
  .emergency-rail {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
    background: var(--accent-red);
    z-index: 40;
    clip-path: inset(0 100% 0 0);
    opacity: 0;
    transition:
      clip-path 160ms var(--ease-out),
      opacity 160ms ease;
    pointer-events: none;
  }

  .emergency-rail[data-active] {
    clip-path: inset(0 0 0 0);
    opacity: 1;
    transition:
      clip-path 260ms var(--ease-in-out),
      opacity 180ms ease;
  }

  .shell {
    max-width: 1040px;
    margin: 0 auto;
    padding: 2rem 1.5rem 4rem;
    display: flex;
    flex-direction: column;
    gap: 1.5rem;
  }

  .topbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 1rem;
  }

  .brand {
    display: flex;
    align-items: flex-start;
    gap: 0.85rem;
  }

  .brand-mark {
    width: 40px;
    height: 40px;
    border-radius: 9px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: var(--grey-2);
    border: 1px solid var(--grey-5);
    transition: border-color 220ms ease, background-color 220ms ease;
  }

  .brand-mark[data-state="uncentral-panic"] {
    border-color: color-mix(in srgb, var(--accent-red) 55%, var(--grey-5));
    background: color-mix(in srgb, var(--accent-red) 9%, var(--grey-2));
  }

  .brand-mark[data-state="uncentral-paused"] {
    border-color: color-mix(in srgb, var(--accent-amber) 48%, var(--grey-5));
  }

  .brand-mark[data-state="uncentral-stealth"] {
    border-color: color-mix(in srgb, var(--accent-blue) 48%, var(--grey-5));
  }

  h1 {
    margin: 0 0 0.25rem;
    font-size: 1.45rem;
    font-weight: 600;
    letter-spacing: -0.02em;
  }

  h2 {
    margin: 0;
    font-size: 0.94rem;
    font-weight: 600;
  }

  .subtitle,
  .hint {
    margin: 0;
    color: var(--grey-9);
    font-size: 0.82rem;
    line-height: 1.55;
  }

  .subtitle {
    max-width: 58ch;
  }

  .header-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.65rem;
  }

  .header-actions :global(.theme-toggle) {
    width: calc(var(--ui-spacing, 0.25rem) * 8);
    height: calc(var(--ui-spacing, 0.25rem) * 8);
    padding: 0;
  }

  .filters {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 1rem;
    padding: 1rem 0;
  }

  .filters :global(.search-field) {
    flex: 1 1 280px;
  }

  .input-leading-icon {
    margin-inline-start: 0.5rem;
  }

  .switch-label {
    display: inline-flex;
    align-items: center;
    gap: 0.65rem;
    height: calc(var(--ui-spacing, 0.25rem) * 8);
    font-size: 0.84rem;
  }

  .empty-state {
    margin-top: 1.5rem;
    padding: 3rem 1.5rem;
    background: var(--grey-2);
    border: 1px dashed var(--grey-5);
    border-radius: 10px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.65rem;
    text-align: center;
  }

  .catalog-grid {
    margin-top: 1.25rem;
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(310px, 1fr));
    gap: 1rem;
  }

  .model-card {
    background: var(--grey-2);
    border: 1px solid var(--grey-5);
    border-radius: 10px;
    padding: 1.1rem;
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  .card-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
  }

  .model-card[data-endangered] {
    border-color: color-mix(in srgb, var(--accent-amber) 45%, var(--grey-5));
  }

  .card-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
    font-size: 0.82rem;
    color: var(--grey-9);
  }

  .card-summary {
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  .card-actions {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.5rem;
    margin-top: auto;
  }

  .card-actions > :global(:first-child) {
    grid-column: 1 / -1;
  }

  .card-actions :global([data-slot="button"]),
  .card-actions :global([data-slot="dialog-trigger"]) {
    width: 100%;
    justify-content: center;
    text-decoration: none;
  }

  .transfers-panel {
    margin-top: 1rem;
    display: flex;
    flex-direction: column;
    gap: 1rem;
  }

  .stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 0.75rem;
  }

  .stat-card {
    background: var(--grey-2);
    border: 1px solid var(--grey-5);
    border-radius: 10px;
    padding: 0.9rem 1rem;
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    transition: border-color 200ms ease;
  }

  .stat-label {
    font-size: 0.74rem;
    color: var(--grey-9);
  }

  .stat-value {
    font-size: 1.22rem;
    font-weight: 600;
    letter-spacing: -0.02em;
  }

  .stat-sub {
    font-size: 0.74rem;
    color: var(--grey-9);
    transition: color 180ms ease;
  }

  .stat-sub[data-tone="green"] {
    color: var(--accent-green);
  }

  .stat-sub[data-tone="blue"] {
    color: var(--accent-blue);
  }

  .stat-sub[data-tone="amber"] {
    color: var(--accent-amber);
  }

  .transfers-toolbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.75rem;
  }

  .toolbar-copy {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
  }

  .toolbar-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.55rem;
  }

  .transfer-list {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
  }

  .transfer-card {
    position: relative;
    overflow: hidden;
    background: var(--grey-2);
    border: 1px solid var(--grey-5);
    border-radius: 10px;
    padding: 1rem 1.1rem;
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    transition:
      transform 200ms var(--ease-out),
      opacity 200ms ease,
      border-color 220ms ease,
      background-color 220ms ease;
  }

  .transfers-panel[data-panic] .transfer-card {
    transition-delay: var(--stagger, 0ms);
  }

  .transfer-card[data-state="paused"] {
    opacity: 0.78;
    transform: scale(0.994);
  }

  .transfer-card[data-finished] {
    border-color: color-mix(in srgb, var(--accent-green) 58%, var(--grey-5));
  }

  .finish-sheen {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
    background: var(--accent-green);
    clip-path: inset(0 100% 0 0);
    opacity: 0;
    transition:
      clip-path 260ms var(--ease-out),
      opacity 220ms ease;
    pointer-events: none;
  }

  .transfer-card[data-finished] .finish-sheen {
    clip-path: inset(0 0 0 0);
    opacity: 1;
  }

  .transfer-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 0.75rem;
  }

  .transfer-title {
    display: flex;
    align-items: flex-start;
    gap: 0.65rem;
    min-width: 0;
  }

  .transfer-title > :global(.tx-morph) {
    margin-top: 0.18rem;
  }

  .transfer-right {
    display: flex;
    align-items: center;
    gap: 0.75rem;
  }

  .transfer-badges {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.4rem;
  }

  .transfer-progress[data-state="downloading"] :global([data-slot="progress-indicator"]) {
    background: var(--accent-blue);
  }

  .transfer-progress[data-state="seeding"] :global([data-slot="progress-indicator"]),
  .transfer-progress[data-state="verifying"] :global([data-slot="progress-indicator"]) {
    background: var(--accent-green);
  }

  .transfer-progress[data-state="paused"] :global([data-slot="progress-indicator"]) {
    background: var(--accent-amber);
  }

  .transfer-foot {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.76rem;
  }

  .state-chip {
    color: var(--grey-9);
    transition: color 180ms ease;
  }

  .state-chip[data-state="downloading"] {
    color: var(--accent-blue);
  }

  .state-chip[data-state="seeding"],
  .state-chip[data-state="verifying"] {
    color: var(--accent-green);
  }

  .state-chip[data-state="paused"] {
    color: var(--accent-amber);
  }

  .transfer-speeds {
    display: inline-flex;
    align-items: center;
    gap: 0.75rem;
    color: var(--grey-9);
  }

  .speed.down {
    color: var(--accent-blue);
    font-weight: 500;
  }

  .speed.up {
    color: var(--accent-green);
    font-weight: 500;
  }

  .pill {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.15rem 0.55rem;
    border-radius: 999px;
    font-size: 0.72rem;
    border: 1px solid var(--grey-5);
    background: var(--grey-3);
    color: var(--grey-10);
  }

  .pill.verified,
  .pill.finished-badge {
    border-color: color-mix(in srgb, var(--accent-green) 42%, transparent);
    background: color-mix(in srgb, var(--accent-green) 11%, transparent);
    color: var(--accent-green);
  }

  .pill.finished-badge {
    opacity: 1;
    transform: scale(1);
    transition: opacity 200ms var(--ease-out), transform 200ms var(--ease-out);

    @starting-style {
      opacity: 0;
      transform: scale(0.92);
    }
  }

  .pill.rare {
    border-color: color-mix(in srgb, var(--accent-rose) 42%, transparent);
    background: color-mix(in srgb, var(--accent-rose) 11%, transparent);
    color: var(--accent-rose);
  }

  .pill.dataset-pill {
    border-color: color-mix(in srgb, var(--accent-blue) 42%, transparent);
    background: color-mix(in srgb, var(--accent-blue) 11%, transparent);
    color: var(--accent-blue);
  }

  .pill.quarantined-badge {
    border-color: color-mix(in srgb, var(--accent-rose) 55%, transparent);
    background: color-mix(in srgb, var(--accent-rose) 14%, transparent);
    color: var(--accent-rose);
  }

  .quick-install-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 0.75rem;
    padding: 0.75rem 0.9rem;
    border: 1px solid var(--grey-5);
    border-radius: 10px;
    background: var(--grey-2);
  }

  .quick-install-bar > :global([data-slot="field"]) {
    flex: 1 1 260px;
  }

  .card-meta .pill:not([data-auto]):not(.verified) {
    border-color: color-mix(in srgb, var(--accent-amber) 40%, transparent);
    color: var(--accent-amber);
  }

  .relay-list {
    list-style: none;
    margin: 0.75rem 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
  }

  .relay-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    font-size: 0.8rem;
  }

  .relay-state[data-state="connected"] {
    color: var(--accent-green);
    font-weight: 600;
  }

  .relay-form {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    margin-top: 0.75rem;
  }

  .row-end {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
    margin-top: 0.75rem;
  }

  .detail-list {
    margin: 1rem 0 0;
    display: grid;
    gap: 0.45rem;
  }

  .detail-list dt {
    font-size: 0.76rem;
    color: var(--grey-9);
  }

  .detail-list dd {
    margin: 0 0 0.4rem;
    word-break: break-all;
    font-size: 0.78rem;
    padding: 0.45rem 0.65rem;
    border-radius: 6px;
    background: var(--grey-3);
    border: 1px solid var(--grey-5);
  }

  .node-panel {
    margin-top: 1rem;
    display: flex;
    flex-direction: column;
    gap: 0.85rem;
  }

  .node-panel :global([data-slot="field"][data-variant="card"]) {
    display: flex;
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding: 1rem 1.15rem;
    border-radius: 10px;
    background: var(--grey-2);
    border: 1px solid var(--grey-5);
    transition: border-color 200ms ease, background-color 200ms ease;
  }

  .node-panel :global([data-slot="field"][data-variant="card"] .field-copy) {
    flex: 1 1 240px;
    min-width: 0;
  }

  .status-banner {
    display: flex;
    align-items: center;
    gap: 0.85rem;
    padding: 1rem 1.15rem;
    border-radius: 10px;
    background: var(--grey-2);
    border: 1px solid var(--grey-5);
    transition: border-color 220ms ease, background-color 220ms ease;
  }

  .banner-body {
    flex: 1;
    min-width: 0;
  }

  .banner-enter {
    opacity: 1;
    transform: translateY(0) scale(1);
    transition:
      opacity 200ms var(--ease-out),
      transform 220ms var(--ease-out),
      border-color 220ms ease,
      background-color 220ms ease;

    @starting-style {
      opacity: 0;
      transform: translateY(-6px) scale(0.985);
    }
  }

  .status-banner[data-state="uncentral-panic"] {
    border-color: color-mix(in srgb, var(--accent-red) 55%, var(--grey-5));
    background: color-mix(in srgb, var(--accent-red) 7%, var(--grey-2));
  }

  .status-banner[data-state="uncentral-stealth"] {
    border-color: color-mix(in srgb, var(--accent-blue) 45%, var(--grey-5));
  }

  .status-banner[data-state="uncentral-paused"] {
    border-color: color-mix(in srgb, var(--accent-amber) 45%, var(--grey-5));
  }

  .field-copy {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
  }

  .panic-row {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    padding: 1rem 1.15rem;
    border-radius: 10px;
    background: var(--grey-2);
    border: 1px solid color-mix(in srgb, var(--accent-red) 35%, var(--grey-5));
    transition: border-color 220ms ease, background-color 220ms ease;
  }

  .panic-row[data-active] {
    border-color: color-mix(in srgb, var(--accent-red) 60%, var(--grey-5));
    background: color-mix(in srgb, var(--accent-red) 7%, var(--grey-2));
  }

  .panic-row :global(.panic-trigger) {
    position: relative;
    overflow: hidden;
  }

  .panic-wipe {
    position: absolute;
    inset: 0;
    background: color-mix(in srgb, var(--accent-red) 18%, transparent);
    clip-path: inset(0 100% 0 0);
    transition: clip-path 160ms var(--ease-out);
    pointer-events: none;
  }

  .panic-trigger-label {
    position: relative;
    z-index: 1;
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
  }

  @media (hover: hover) and (pointer: fine) {
    .panic-row :global(.panic-trigger:hover .panic-wipe) {
      clip-path: inset(0 0 0 0);
      transition: clip-path 240ms var(--ease-out);
    }
  }

  .mono {
    font-family: var(--ui-font-mono);
    font-size: 0.76rem;
  }

  @media (max-width: 640px) {
    .shell {
      padding: 1.25rem 1rem 3rem;
      gap: 1.15rem;
    }

    .shell :global([data-slot="tabs-tab"]) {
      white-space: nowrap;
      font-size: 0.78rem;
      padding-inline: 0.6rem;
    }

    .catalog-grid {
      grid-template-columns: 1fr;
    }

    .stats-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .transfer-right {
      width: 100%;
      justify-content: space-between;
    }

    .node-panel :global([data-slot="field"][data-variant="card"]) {
      flex-direction: column;
      align-items: stretch;
    }

    .node-panel :global([data-slot="field"][data-variant="card"] [data-slot="switch"]) {
      align-self: flex-start;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .emergency-rail,
    .transfer-card,
    .finish-sheen,
    .banner-enter,
    .pill.finished-badge,
    .panic-wipe {
      transform: none;
      clip-path: none;
      transition: opacity 150ms ease, border-color 150ms ease, background-color 150ms ease;
    }

    .transfers-panel[data-panic] .transfer-card {
      transition-delay: 0ms;
    }
  }
</style>
