import "./app.css";
import { createAgent } from "@ui-sdk/svelte/agent";
import { mount } from "svelte";
import App from "./App.svelte";
import { isNativeDesktop } from "./lib/native";
import { DEMO_MODELS, DEMO_TRANSFERS } from "./lib/transfers";

declare global {
  interface Window {
    __uncentralAgent?: ReturnType<typeof createAgent>;
  }
}

window.__uncentralAgent = createAgent();

const nativeDesktop = isNativeDesktop();
const params = new URLSearchParams(window.location.search);
const demoPreview = !nativeDesktop && (import.meta.env.DEV || params.has("demo"));

let onboarded = false;
try {
  onboarded = window.localStorage?.getItem("uncentral.onboarded") === "1";
} catch {
  onboarded = false;
}

const showOnboarding =
  params.has("onboarding") ||
  ((nativeDesktop || demoPreview) && !params.has("skipOnboarding") && !onboarded);

const app = mount(App, {
  target: document.getElementById("app")!,
  props: nativeDesktop
    ? {
        nativeMode: true,
        initialTab: "transfers",
        simulateTransfers: false,
        connectRelays: true,
        showOnboarding,
      }
    : demoPreview
      ? {
          initialModels: DEMO_MODELS,
          initialTransfers: DEMO_TRANSFERS,
          initialTab: "transfers",
          simulateTransfers: true,
          showOnboarding,
        }
      : {
          showOnboarding: params.has("onboarding"),
        },
});

export default app;
