<script lang="ts">
  import Icon from "./Icon.svelte";

  export type NodeIconState =
    | "uncentral-seed"
    | "uncentral-idle"
    | "uncentral-paused"
    | "uncentral-stealth"
    | "uncentral-panic";

  interface Props {
    state: NodeIconState;
    size?: number;
    seedingActive?: boolean;
  }

  let { state, size = 24, seedingActive = false }: Props = $props();
</script>

<span
  class="node-morph"
  data-state={state}
  style={`width:${size}px;height:${size}px`}
  aria-hidden="true"
>
  <span class="layer" data-active={state === "uncentral-seed" ? "" : undefined}>
    <Icon name="uncentral-seed" {size} motion="seeding" active={seedingActive} />
  </span>
  <span class="layer" data-active={state === "uncentral-idle" ? "" : undefined}>
    <Icon name="uncentral-idle" {size} />
  </span>
  <span class="layer" data-active={state === "uncentral-paused" ? "" : undefined}>
    <Icon name="uncentral-paused" {size} />
  </span>
  <span class="layer" data-active={state === "uncentral-stealth" ? "" : undefined}>
    <Icon name="uncentral-stealth" {size} />
  </span>
  <span class="layer" data-active={state === "uncentral-panic" ? "" : undefined}>
    <Icon name="uncentral-panic" {size} />
  </span>
</span>

<style>
  .node-morph {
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
    transform: scale(0.86);
    filter: blur(2px);
    pointer-events: none;
    transition:
      transform 220ms var(--ease-out),
      opacity 180ms var(--ease-out),
      filter 200ms var(--ease-out);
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
