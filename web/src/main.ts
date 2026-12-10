import "./app.css";
import { createAgent } from "@ui-sdk/svelte/agent";
import { mount } from "svelte";
import App from "./App.svelte";
import { DEMO_MODELS, DEMO_TRANSFERS } from "./lib/transfers";

declare global {
  interface Window {
    __uncentralAgent?: ReturnType<typeof createAgent>;
  }
}

window.__uncentralAgent = createAgent();

const params = new URLSearchParams(window.location.search);
const demoPreview = import.meta.env.DEV || params.has("demo");

let onboarded = false;
try {
  onboarded = window.localStorage?.getItem("uncentral.onboarded") === "1";
} catch {
  onboarded = false;
}

const showOnboarding =
  params.has("onboarding") || (demoPreview && !params.has("skipOnboarding") && !onboarded);

const app = mount(App, {
  target: document.getElementById("app")!,
  props: demoPreview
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
