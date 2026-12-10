import uncentralSeed16 from "../../../assets/icons/uncentral-seed-16.svg?raw";
import uncentralSeed24 from "../../../assets/icons/uncentral-seed-24.svg?raw";
import uncentralIdle16 from "../../../assets/icons/uncentral-idle-16.svg?raw";
import uncentralIdle24 from "../../../assets/icons/uncentral-idle-24.svg?raw";
import uncentralPaused16 from "../../../assets/icons/uncentral-paused-16.svg?raw";
import uncentralPaused24 from "../../../assets/icons/uncentral-paused-24.svg?raw";
import uncentralStealth16 from "../../../assets/icons/uncentral-stealth-16.svg?raw";
import uncentralStealth24 from "../../../assets/icons/uncentral-stealth-24.svg?raw";
import uncentralPanic16 from "../../../assets/icons/uncentral-panic-16.svg?raw";
import uncentralPanic24 from "../../../assets/icons/uncentral-panic-24.svg?raw";
import verifiedShield16 from "../../../assets/icons/verified-shield-16.svg?raw";
import verifiedShield24 from "../../../assets/icons/verified-shield-24.svg?raw";
import magnet16 from "../../../assets/icons/magnet-16.svg?raw";
import magnet24 from "../../../assets/icons/magnet-24.svg?raw";
import swarmNodes16 from "../../../assets/icons/swarm-nodes-16.svg?raw";
import swarmNodes24 from "../../../assets/icons/swarm-nodes-24.svg?raw";
import search16 from "../../../assets/icons/search-16.svg?raw";
import search24 from "../../../assets/icons/search-24.svg?raw";
import copy16 from "../../../assets/icons/copy-16.svg?raw";
import copy24 from "../../../assets/icons/copy-24.svg?raw";
import check16 from "../../../assets/icons/check-16.svg?raw";
import check24 from "../../../assets/icons/check-24.svg?raw";
import close16 from "../../../assets/icons/close-16.svg?raw";
import close24 from "../../../assets/icons/close-24.svg?raw";
import download16 from "../../../assets/icons/download-16.svg?raw";
import download24 from "../../../assets/icons/download-24.svg?raw";
import relay16 from "../../../assets/icons/relay-16.svg?raw";
import relay24 from "../../../assets/icons/relay-24.svg?raw";
import sun16 from "../../../assets/icons/sun-16.svg?raw";
import sun24 from "../../../assets/icons/sun-24.svg?raw";
import moon16 from "../../../assets/icons/moon-16.svg?raw";
import moon24 from "../../../assets/icons/moon-24.svg?raw";

export const ICON_MASTERS = {
  "uncentral-seed": { 16: uncentralSeed16, 24: uncentralSeed24 },
  "uncentral-idle": { 16: uncentralIdle16, 24: uncentralIdle24 },
  "uncentral-paused": { 16: uncentralPaused16, 24: uncentralPaused24 },
  "uncentral-stealth": { 16: uncentralStealth16, 24: uncentralStealth24 },
  "uncentral-panic": { 16: uncentralPanic16, 24: uncentralPanic24 },
  "verified-shield": { 16: verifiedShield16, 24: verifiedShield24 },
  magnet: { 16: magnet16, 24: magnet24 },
  "swarm-nodes": { 16: swarmNodes16, 24: swarmNodes24 },
  search: { 16: search16, 24: search24 },
  copy: { 16: copy16, 24: copy24 },
  check: { 16: check16, 24: check24 },
  close: { 16: close16, 24: close24 },
  download: { 16: download16, 24: download24 },
  relay: { 16: relay16, 24: relay24 },
  sun: { 16: sun16, 24: sun24 },
  moon: { 16: moon16, 24: moon24 },
} as const;

export type IconName = keyof typeof ICON_MASTERS;

export const ICON_NAMES = Object.keys(ICON_MASTERS) as IconName[];
