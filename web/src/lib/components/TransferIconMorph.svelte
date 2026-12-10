<script lang="ts">
  import Icon from "./Icon.svelte";
  import type { TransferState } from "../transfers";

  interface Props {
    state: TransferState;
    size?: number;
    stealth?: boolean;
  }

  let { state, size = 16, stealth = false }: Props = $props();
</script>

<span
  class="tx-morph"
  data-state={state}
  style={`width:${size}px;height:${size}px`}
  aria-hidden="true"
>
  <span class="layer" data-active={state === "downloading" ? "" : undefined}>
    <Icon name="download" {size} motion="download" />
  </span>
  <span class="layer" data-active={state === "verifying" ? "" : undefined}>
    <Icon name="verified-shield" {size} tone="green" />
  </span>
  <span class="layer" data-active={state === "seeding" ? "" : undefined}>
    <Icon name="uncentral-seed" {size} motion="seeding" active={state === "seeding" && !stealth} />
  </span>
  <span class="layer" data-active={state === "paused" ? "" : undefined}>
    <Icon name="uncentral-paused" {size} />
  </span>
</span>

<style>
  .tx-morph {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .layer {
    position: absolute;
    inset: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    transform: scale(0.84);
    filter: blur(1.8px);
    pointer-events: none;
    transition:
      transform 200ms var(--ease-out),
      opacity 180ms var(--ease-out),
      filter 180ms var(--ease-out);
  }

  .layer[data-active] {
    opacity: 1;
    transform: scale(1);
    filter: blur(0px);
    pointer-events: auto;
  }

  @media (prefers-reduced-motion: reduce) {
    .layer {
      transform: none;
      filter: none;
      transition: opacity 160ms ease;
    }
  }
</style>
