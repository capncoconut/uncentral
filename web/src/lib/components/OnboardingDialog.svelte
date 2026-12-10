<script lang="ts">
  import { Button } from "@ui-sdk/svelte/button";
  import {
    Dialog,
    DialogBackdrop,
    DialogContent,
    DialogDescription,
    DialogTitle,
  } from "@ui-sdk/svelte/dialog";
  import {
    SegmentedControl,
    SegmentedControlIndicator,
    SegmentedControlItem,
  } from "@ui-sdk/svelte/segmented-control";
  import { Switch, SwitchThumb } from "@ui-sdk/svelte/switch";
  import CopyIconMorph from "./CopyIconMorph.svelte";
  import Icon from "./Icon.svelte";

  const AGENT_PROMPT = `You have access to Uncentral (\`uncentral-ctl\`) for decentralized P2P open-weight AI model management (Hugging Face, Ollama, MLX, LM Studio caches, SHA-256 verification, BEP-19 web seeds, Nostr NIP-94 catalog).

Setup (Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude, Cursor):
Run \`uncentral-ctl agent install\` to wire SKILL.md + \`uncentral-ctl mcp\` automatically, or run \`uncentral-ctl cards\`.

Rules:
- Prefer \`uncentral_achieve\` (MCP) or \`uncentral-ctl <cmd> --json\` (CLI); pass \`revision\` + \`receipt: "changed"\` on follow-up turns.
- Use \`ensure_model\` / \`uncentral-ctl ensure <repo_id> --verify --json\` (local cache hit first, else installs directly into ~/.cache/huggingface/hub).
- Use \`plan_only: true\` before multi-GB downloads; never run \`panic\` without my confirmation.`;

  interface Props {
    open: boolean;
    seedingStrength: string | null;
    stealthMode: boolean;
    onComplete: () => void;
    onOpenChange?: (open: boolean) => void;
  }

  let {
    open = $bindable(),
    seedingStrength = $bindable(),
    stealthMode = $bindable(),
    onComplete,
    onOpenChange,
  }: Props = $props();

  let step = $state<0 | 1 | 2>(0);
  let promptCopied = $state(false);

  const strengthSummary = $derived(
    seedingStrength === "helpful"
      ? "Higher upload ceiling on AC power; yields immediately when you stream or game."
      : seedingStrength === "gentle"
        ? "Low background upload cap; pauses automatically on battery and metered networks."
        : "Balanced adaptive cap; pauses on battery or metered links and boosts overnight."
  );

  function handleOpenChange(next: boolean) {
    open = next;
    if (!next) {
      step = 0;
      promptCopied = false;
    }
    onOpenChange?.(next);
  }

  async function copyAgentPrompt() {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(AGENT_PROMPT);
      }
    } catch {
      // Clipboard API may reject on insecure preview origins; still show copy confirmation.
    }
    promptCopied = true;
    setTimeout(() => {
      promptCopied = false;
    }, 1800);
  }

  function finish() {
    open = false;
    step = 0;
    promptCopied = false;
    onComplete();
  }
</script>

<Dialog {open} onOpenChange={handleOpenChange}>
  <DialogBackdrop />
  <DialogContent class="onboarding-dialog">
    <div class="ob-top">
      <div class="ob-brand">
        <span class="ob-mark">
          <Icon
            name={step === 1 && stealthMode ? "uncentral-stealth" : "uncentral-seed"}
            size={24}
            motion={step === 1 && stealthMode ? "none" : "seeding"}
            active={!(step === 1 && stealthMode)}
          />
        </span>
        <div class="ob-dots" aria-label={`Step ${step + 1} of 3`}>
          {#each [0, 1, 2] as idx (idx)}
            <span
              class="dot"
              data-active={step === idx ? "" : undefined}
              data-done={step > idx ? "" : undefined}
            ></span>
          {/each}
        </div>
      </div>

      <Button class="ob-skip" onclick={finish}>Skip</Button>
    </div>

    {#key step}
      <div class="ob-stage">
        {#if step === 0}
          <DialogTitle>Zero-config local detection</DialogTitle>
          <DialogDescription>
            Uncentral scans standard model caches automatically. No account required—a local
            Ed25519 keypair is stored in your OS keychain.
          </DialogDescription>

          <ul class="ob-scan-list">
            <li class="ob-scan-row">
              <Icon name="verified-shield" size={16} tone="green" />
              <div class="ob-scan-text">
                <strong>~/.cache/huggingface/hub</strong>
                <span>3 permissive models · SHA-256 verified</span>
              </div>
              <span class="ob-tag ok">Auto-seed</span>
            </li>
            <li class="ob-scan-row">
              <Icon name="verified-shield" size={16} tone="green" />
              <div class="ob-scan-text">
                <strong>~/.ollama/models · MLX</strong>
                <span>2 open-weight models detected</span>
              </div>
              <span class="ob-tag ok">Auto-seed</span>
            </li>
            <li class="ob-scan-row">
              <Icon name="uncentral-paused" size={16} tone="amber" />
              <div class="ob-scan-text">
                <strong>~/.lmstudio/models</strong>
                <span>1 non-permissive license (llama3.1)</span>
              </div>
              <span class="ob-tag warn">Manual</span>
            </li>
          </ul>
        {:else if step === 1}
          <DialogTitle>Choose seeding strength</DialogTitle>
          <DialogDescription>
            One adaptive control keeps sharing invisible while you work. Change it anytime from the
            menu bar.
          </DialogDescription>

          <div class="ob-control-stack">
            <SegmentedControl aria-label="Onboarding seeding strength" bind:value={seedingStrength}>
              <SegmentedControlIndicator />
              <SegmentedControlItem value="gentle">Gentle</SegmentedControlItem>
              <SegmentedControlItem value="balanced">Balanced</SegmentedControlItem>
              <SegmentedControlItem value="helpful">Helpful</SegmentedControlItem>
            </SegmentedControl>
            <p class="ob-note">{strengthSummary}</p>
          </div>

          <label class="ob-stealth-row" data-slot="label">
            <div class="ob-scan-text">
              <strong>Stealth mode (Tor / VPN SOCKS5)</strong>
              <span>Hard-disables UDP, DHT, and LAN discovery</span>
            </div>
            <Switch bind:checked={stealthMode}>
              <SwitchThumb />
            </Switch>
          </label>
        {:else}
          <DialogTitle>Connect your AI agent</DialogTitle>
          <DialogDescription>
            Optional — let your coding or local AI agent fetch, verify, and manage open-weight
            models directly on your machine ({seedingStrength ?? "balanced"} · {stealthMode
              ? "Stealth SOCKS5"
              : "Everyday P2P"}).
          </DialogDescription>

          <div class="ob-summary">
            <div class="ob-summary-row">
              <Icon name="download" size={16} tone="blue" />
              <span>
                <strong>Fetch models on demand</strong> — checks local HF, Ollama &amp; MLX caches
                first, then installs missing weights straight into your real cache.
              </span>
            </div>
            <div class="ob-summary-row">
              <Icon name="verified-shield" size={16} tone="green" />
              <span>
                <strong>Verify &amp; discover weights</strong> — checks official SHA-256 digests
                and searches decentralized Nostr relays for open-weight models.
              </span>
            </div>
            <div class="ob-summary-row">
              <Icon name="uncentral-stealth" size={16} tone="blue" />
              <span>
                <strong>Control seeding safely</strong> — tunes strength or Stealth mode via MCP or
                CLI; emergency Panic stop always requires your confirmation.
              </span>
            </div>
          </div>

          <div class="ob-agent-box">
            <div class="ob-agent-head">
              <div class="ob-agent-meta">
                <strong>Paste into your agent</strong>
                <span class="ob-harnesses">Pi · OMP · Hermes · OpenCode · OpenClaw · Grok Build · MCP</span>
              </div>
              <Button onclick={copyAgentPrompt}>
                <CopyIconMorph copied={promptCopied} size={16} />
                <span>{promptCopied ? "Copied" : "Copy prompt"}</span>
              </Button>
            </div>

            <pre class="ob-prompt">{AGENT_PROMPT}</pre>

            <p class="ob-agent-foot">
              Or run <code class="nowrap">uncentral-ctl agent install</code> to auto-wire every
              detected harness.
            </p>
          </div>
        {/if}
      </div>
    {/key}

    <div class="ob-footer">
      {#if step > 0}
        <Button onclick={() => (step = (step - 1) as 0 | 1 | 2)}>Back</Button>
      {:else}
        <span class="ob-step-label">1 / 3</span>
      {/if}

      {#if step < 2}
        <Button data-variant="solid" onclick={() => (step = (step + 1) as 0 | 1 | 2)}>
          Continue
        </Button>
      {:else}
        <Button data-variant="solid" onclick={finish}>
          <Icon name="uncentral-seed" size={16} tone="current" />
          <span>Start sharing</span>
        </Button>
      {/if}
    </div>
  </DialogContent>
</Dialog>

<style>
  :global(.onboarding-dialog) {
    width: min(540px, calc(100vw - 2rem));
    display: flex;
    flex-direction: column;
    gap: 1rem;
  }

  .ob-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
  }

  .ob-brand {
    display: flex;
    align-items: center;
    gap: 0.75rem;
  }

  .ob-mark {
    width: 36px;
    height: 36px;
    border-radius: 8px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: var(--grey-3);
    border: 1px solid var(--grey-5);
  }

  .ob-dots {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
  }

  .dot {
    width: 6px;
    height: 6px;
    border-radius: 999px;
    background: var(--grey-5);
    transition: width 200ms var(--ease-out), background-color 180ms ease;
  }

  .dot[data-active] {
    width: 18px;
    background: var(--accent-blue);
  }

  .dot[data-done] {
    background: var(--accent-green);
  }

  .ob-stage {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    animation: ob-enter 220ms var(--ease-out) both;
  }

  .ob-scan-list {
    list-style: none;
    margin: 0.25rem 0 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  .ob-scan-row {
    display: flex;
    align-items: center;
    gap: 0.65rem;
    padding: 0.6rem 0.75rem;
    border-radius: 8px;
    background: var(--grey-3);
    border: 1px solid var(--grey-5);
    animation: ob-row-in 240ms var(--ease-out) both;
  }

  .ob-scan-row:nth-child(1) {
    animation-delay: 30ms;
  }

  .ob-scan-row:nth-child(2) {
    animation-delay: 75ms;
  }

  .ob-scan-row:nth-child(3) {
    animation-delay: 120ms;
  }

  .ob-scan-text {
    display: flex;
    flex-direction: column;
    gap: 0.1rem;
    min-width: 0;
    flex: 1;
    font-size: 0.78rem;
  }

  .ob-scan-text strong {
    font-weight: 600;
    color: var(--grey-11);
  }

  .ob-scan-text span {
    color: var(--grey-9);
    font-size: 0.73rem;
  }

  .ob-tag {
    font-size: 0.7rem;
    padding: 0.12rem 0.45rem;
    border-radius: 999px;
    border: 1px solid var(--grey-5);
    flex-shrink: 0;
  }

  .ob-tag.ok {
    color: var(--accent-green);
    border-color: color-mix(in srgb, var(--accent-green) 42%, transparent);
    background: color-mix(in srgb, var(--accent-green) 10%, transparent);
  }

  .ob-tag.warn {
    color: var(--accent-amber);
    border-color: color-mix(in srgb, var(--accent-amber) 42%, transparent);
  }

  .ob-control-stack {
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
    margin-top: 0.25rem;
  }

  .ob-note {
    margin: 0;
    font-size: 0.76rem;
    color: var(--grey-9);
    line-height: 1.5;
  }

  .ob-stealth-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    padding: 0.65rem 0.75rem;
    border-radius: 8px;
    background: var(--grey-3);
    border: 1px solid var(--grey-5);
  }

  .ob-summary {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    padding: 0.7rem 0.8rem;
    border-radius: 8px;
    background: var(--grey-3);
    border: 1px solid var(--grey-5);
  }

  .ob-summary-row {
    display: flex;
    align-items: flex-start;
    gap: 0.6rem;
    font-size: 0.74rem;
    line-height: 1.48;
    color: var(--grey-9);
    animation: ob-row-in 220ms var(--ease-out) both;
  }

  .ob-summary-row > :global(.uc-icon) {
    margin-top: 0.14rem;
  }

  .ob-summary-row strong {
    color: var(--grey-11);
    font-weight: 600;
  }

  .ob-summary-row:nth-child(2) {
    animation-delay: 40ms;
  }

  .ob-summary-row:nth-child(3) {
    animation-delay: 80ms;
  }

  .ob-agent-box {
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
    padding: 0.75rem;
    border-radius: 8px;
    background: var(--grey-3);
    border: 1px solid var(--grey-5);
    animation: ob-row-in 240ms var(--ease-out) 80ms both;
  }

  .ob-agent-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.65rem;
  }

  .ob-agent-meta {
    display: flex;
    flex-direction: column;
    gap: 0.1rem;
    font-size: 0.78rem;
  }

  .ob-harnesses {
    font-size: 0.7rem;
    color: var(--accent-blue);
  }

  .ob-prompt {
    margin: 0;
    padding: 0.65rem 0.75rem;
    border-radius: 6px;
    background: var(--grey-1);
    border: 1px solid var(--grey-5);
    color: var(--grey-10);
    font-family: var(--ui-font-mono);
    font-size: 0.71rem;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 158px;
    overflow-y: auto;
    user-select: all;
  }

  .ob-agent-foot {
    margin: 0;
    font-size: 0.71rem;
    color: var(--grey-9);
  }

  .nowrap {
    white-space: nowrap;
  }

  .ob-footer {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding-top: 0.25rem;
  }

  .ob-step-label {
    font-size: 0.76rem;
    color: var(--grey-9);
  }

  @keyframes ob-enter {
    from {
      opacity: 0;
      transform: translateY(6px) scale(0.985);
      filter: blur(2px);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
      filter: blur(0px);
    }
  }

  @keyframes ob-row-in {
    from {
      opacity: 0;
      transform: translateY(5px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .ob-stage,
    .ob-scan-row,
    .ob-summary-row,
    .ob-agent-box {
      animation: none;
    }

    .dot {
      transition: background-color 150ms ease;
    }
  }
</style>
