<script lang="ts">
  import Icon from "./Icon.svelte";

  interface Props {
    copied: boolean;
    size?: number;
  }

  let { copied, size = 16 }: Props = $props();
</script>

<span class="copy-morph" data-copied={copied ? "" : undefined} style={`width:${size}px;height:${size}px`}>
  <span class="layer idle-layer">
    <Icon name="copy" {size} tone="inherit" motion="copy" />
  </span>
  <span class="layer ok-layer">
    <Icon name="check" {size} tone="green" />
  </span>
</span>

<style>
  .copy-morph {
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
    transition:
      transform 180ms var(--ease-out),
      opacity 180ms var(--ease-out),
      filter 180ms var(--ease-out);
  }

  .idle-layer {
    opacity: 1;
    transform: scale(1);
    filter: blur(0px);
  }

  .ok-layer {
    opacity: 0;
    transform: scale(0.86);
    filter: blur(1.5px);
  }

  .copy-morph[data-copied] .idle-layer {
    opacity: 0;
    transform: scale(0.86);
    filter: blur(1.5px);
  }

  .copy-morph[data-copied] .ok-layer {
    opacity: 1;
    transform: scale(1);
    filter: blur(0px);
  }

  @media (prefers-reduced-motion: reduce) {
    .layer {
      transform: none;
      filter: none;
      transition: opacity 150ms ease;
    }
  }
</style>
