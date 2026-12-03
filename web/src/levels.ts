import { PostureLevel } from "./api";

// Operator-facing names for the protection levels. The API keeps its stable
// identifiers; these are English source strings passed through t().
export const LEVEL_NAME: Record<PostureLevel, string> = {
  "dry-run": "Observe",
  engaged: "Light",
  enforced: "Standard",
  aggressive: "Strict",
};

export const LEVEL_HELP: Record<PostureLevel, string> = {
  "dry-run": "Counts what would be dropped, drops nothing. Safe while you set up.",
  engaged: "Drops obvious floods. Generous limits, nothing is blocked automatically.",
  enforced: "Normal limits. Port scans, floods and abusive sources are blocked automatically.",
  aggressive: "Tight limits and every suggested block applies automatically. For sustained attacks.",
};

export const LEVEL_TONE: Record<PostureLevel, "idle" | "info" | "ok" | "warn"> = {
  "dry-run": "idle",
  engaged: "info",
  enforced: "ok",
  aggressive: "warn",
};
