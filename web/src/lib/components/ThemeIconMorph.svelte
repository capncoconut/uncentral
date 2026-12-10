<script lang="ts">
  import Icon from "./Icon.svelte";

  interface Props {
    scheme: "light" | "dark";
    size?: number;
  }

  let { scheme, size = 16 }: Props = $props();
</script>

<span
  class="theme-morph"
  data-scheme={scheme}
  style={`width:${size}px;height:${size}px`}
>
  <span class="layer sun-layer">
    <Icon name="sun" {size} motion="sun" />
  </span>
  <span class="layer moon-layer">
    <Icon name="moon" {size} motion="moon" />
  </span>
</span>

<style>
  .theme-morph {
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
      transform 200ms var(--ease-out),
      opacity 200ms var(--ease-out),
      filter 200ms var(--ease-out);
  }

  /* Dark mode shows sun (click to switch to light); light mode shows moon (click to switch to dark) */
  .theme-morph[data-scheme="dark"] .sun-layer,
  .theme-morph[data-scheme="light"] .moon-layer {
    opacity: 1;
    transform: scale(1) rotate(0deg);
    filter: blur(0px);
  }

  .theme-morph[data-scheme="dark"] .moon-layer {
    opacity: 0;
    transform: scale(0.84) rotate(-32deg);
    filter: blur(1.5px);
    pointer-events: none;
  }

  .theme-morph[data-scheme="light"] .sun-layer {
    opacity: 0;
    transform: scale(0.84) rotate(32deg);
    filter: blur(1.5px);
    pointer-events: none;
  }

  @media (prefers-reduced-motion: reduce) {
    .layer {
      transform: none !important;
      filter: none !important;
      transition: opacity 150ms ease;
    }
  }
</style>
