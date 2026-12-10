<script lang="ts">
  import { ICON_MASTERS, type IconName } from "../icons";

  export type IconTone = "inherit" | "current" | "green" | "red" | "blue" | "amber" | "rose" | "muted";
  export type IconMotion =
    | "none"
    | "seeding"
    | "download"
    | "copy"
    | "magnet"
    | "relay"
    | "panic"
    | "sun"
    | "moon";

  interface Props {
    name: IconName;
    size?: number;
    tone?: IconTone;
    motion?: IconMotion;
    active?: boolean;
    label?: string;
    class?: string;
  }

  let {
    name,
    size = 16,
    tone = "inherit",
    motion = "none",
    active = false,
    label,
    class: className = "",
  }: Props = $props();

  const resolvedTone = $derived.by<IconTone>(() => {
    if (tone === "current") return "current";
    if (tone !== "inherit") return tone;
    switch (name) {
      case "uncentral-seed":
      case "verified-shield":
      case "check":
        return "green";
      case "magnet":
      case "uncentral-panic":
        return "red";
      case "uncentral-paused":
      case "sun":
        return "amber";
      case "uncentral-stealth":
      case "swarm-nodes":
      case "download":
      case "moon":
        return "blue";
      case "relay":
        return "rose";
      case "uncentral-idle":
        return "muted";
      default:
        return "inherit";
    }
  });

  const svgMarkup = $derived.by(() => {
    const master = size <= 18 ? 16 : 24;
    const raw = ICON_MASTERS[name][master];
    const attrs = label
      ? `width="${size}" height="${size}" role="img" aria-label="${label.replaceAll('"', "&quot;")}"`
      : `width="${size}" height="${size}" aria-hidden="true" focusable="false"`;
    return raw.replace("<svg ", `<svg ${attrs} `);
  });
</script>

<span
  class={`uc-icon ${className}`}
  data-icon={name}
  data-tone={resolvedTone}
  data-motion={motion}
  data-active={active ? "" : undefined}
  style={`width:${size}px;height:${size}px`}
>
  {@html svgMarkup}
</span>

<style>
  .uc-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    line-height: 0;
    color: currentColor;
  }

  .uc-icon[data-tone="green"] {
    color: var(--accent-green);
  }

  .uc-icon[data-tone="red"] {
    color: var(--accent-red);
  }

  .uc-icon[data-tone="blue"] {
    color: var(--accent-blue);
  }

  .uc-icon[data-tone="amber"] {
    color: var(--accent-amber);
  }

  .uc-icon[data-tone="rose"] {
    color: var(--accent-rose);
  }

  .uc-icon[data-tone="muted"] {
    color: var(--grey-9);
  }

  .uc-icon :global(svg) {
    display: block;
    width: 100%;
    height: 100%;
    overflow: visible;
  }

  /* Two-tone metallic poles on the red horseshoe magnet */
  .uc-icon[data-icon="magnet"] :global(svg > g:nth-of-type(2)) {
    color: var(--grey-10);
  }

  /* Seeding orbital rotation: smooth linear constant motion only while actively seeding */
  .uc-icon[data-motion="seeding"][data-active] :global(svg > g:nth-of-type(2)) {
    transform-box: view-box;
    transform-origin: 50% 52%;
    animation: uc-seed-orbit 20s linear infinite;
  }

  .uc-icon[data-motion="seeding"][data-active] :global(svg > g:nth-of-type(1)) {
    animation: uc-core-breathe 3.2s ease-in-out infinite;
  }

  /* Relay signal pulse: opacity-only staggered waves */
  .uc-icon[data-motion="relay"][data-active] :global(svg > g:nth-of-type(2)) {
    animation: uc-wave-pulse 2.4s ease-in-out infinite;
  }

  .uc-icon[data-motion="relay"][data-active] :global(svg > g:nth-of-type(3)) {
    animation: uc-wave-pulse 2.4s ease-in-out 360ms infinite;
  }

  /* Interruptible CSS transitions for hover/press micro-interactions */
  .uc-icon[data-motion="download"] :global(svg > g:nth-of-type(2)) {
    transition: transform 180ms var(--ease-out);
  }

  .uc-icon[data-motion="copy"] :global(svg > g:nth-of-type(2)) {
    transition: transform 160ms var(--ease-out);
  }

  .uc-icon[data-motion="magnet"] :global(svg) {
    transition: transform 180ms var(--ease-out);
  }

  .uc-icon[data-motion="panic"] :global(svg > g:nth-of-type(2)) {
    transform-box: view-box;
    transform-origin: 50% 50%;
    transition: transform 160ms var(--ease-out);
  }

  .uc-icon[data-motion="sun"] :global(svg > g:nth-of-type(2)),
  .uc-icon[data-motion="moon"] :global(svg > g:nth-of-type(1)) {
    transform-box: view-box;
    transform-origin: 50% 50%;
    transition: transform 220ms var(--ease-out);
  }

  @media (hover: hover) and (pointer: fine) {
    :global(a:hover) .uc-icon[data-motion="download"] :global(svg > g:nth-of-type(2)),
    :global(button:hover) .uc-icon[data-motion="download"] :global(svg > g:nth-of-type(2)),
    .uc-icon[data-motion="download"][data-active] :global(svg > g:nth-of-type(2)) {
      transform: translateY(1.75px);
    }

    :global(button:hover) .uc-icon[data-motion="copy"] :global(svg > g:nth-of-type(2)),
    .uc-icon[data-motion="copy"][data-active] :global(svg > g:nth-of-type(2)) {
      transform: translate(-0.85px, -0.85px);
    }

    :global(button:hover) .uc-icon[data-motion="magnet"] :global(svg),
    .uc-icon[data-motion="magnet"][data-active] :global(svg) {
      transform: rotate(-8deg);
    }

    :global(button:hover) .uc-icon[data-motion="panic"] :global(svg > g:nth-of-type(2)) {
      transform: scale(1.08);
    }

    :global(button:hover) .uc-icon[data-motion="sun"] :global(svg > g:nth-of-type(2)) {
      transform: rotate(22.5deg);
    }

    :global(button:hover) .uc-icon[data-motion="moon"] :global(svg > g:nth-of-type(1)) {
      transform: rotate(-10deg);
    }
  }

  :global(a:active) .uc-icon[data-motion="download"] :global(svg > g:nth-of-type(2)),
  :global(button:active) .uc-icon[data-motion="download"] :global(svg > g:nth-of-type(2)) {
    transform: translateY(2.5px);
    transition-duration: 90ms;
  }

  @keyframes uc-seed-orbit {
    from {
      transform: rotate(0deg);
    }
    to {
      transform: rotate(360deg);
    }
  }

  @keyframes uc-core-breathe {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.55;
    }
  }

  @keyframes uc-wave-pulse {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.35;
    }
  }

  /* Pause infinite GPU animations when the desktop window is blurred or hidden */
  :global(html[data-window-inactive="1"]) .uc-icon[data-active] :global(svg > g) {
    animation-play-state: paused !important;
  }

  @media (prefers-reduced-motion: reduce) {
    .uc-icon[data-motion="seeding"][data-active] :global(svg > g:nth-of-type(2)) {
      animation: none;
    }

    .uc-icon[data-motion="download"] :global(svg > g:nth-of-type(2)),
    .uc-icon[data-motion="copy"] :global(svg > g:nth-of-type(2)),
    .uc-icon[data-motion="magnet"] :global(svg),
    .uc-icon[data-motion="panic"] :global(svg > g:nth-of-type(2)),
    .uc-icon[data-motion="sun"] :global(svg > g:nth-of-type(2)),
    .uc-icon[data-motion="moon"] :global(svg > g:nth-of-type(1)) {
      transform: none;
      transition: none;
    }
  }
</style>
