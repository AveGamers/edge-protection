import { useCallback, useEffect, useState, ReactNode } from "react";
import { useT } from "./i18n";

// useAsync loads data on mount and on demand, tracking loading and error state
// so every page does not reinvent it.
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const run = useCallback(() => {
    setLoading(true);
    return fn()
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(e.message ?? String(e)))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    run();
  }, [run]);

  return { data, error, loading, reload: run };
}

// usePolling reruns a loader on an interval, for the live-updating views.
export function usePolling<T>(fn: () => Promise<T>, intervalMs: number, deps: unknown[] = []) {
  const state = useAsync(fn, deps);
  useEffect(() => {
    const id = setInterval(() => state.reload(), intervalMs);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, state.reload]);
  return state;
}

export function Spinner({ label }: { label?: string }) {
  const t = useT();
  return <div className="spinner">{label ?? t("Loading…")}</div>;
}

export function ErrorBanner({ error }: { error: string }) {
  return (
    <div className="banner crit">
      <p style={{ color: "var(--crit)" }}>{error}</p>
    </div>
  );
}

export function Pill({ kind, children }: { kind: "ok" | "warn" | "crit" | "idle" | "accent"; children: ReactNode }) {
  return <span className={`pill ${kind}`}>{children}</span>;
}

export function Tile({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: string; tone?: "ok" | "warn" | "crit" }) {
  return (
    <div className="tile">
      <div className="k">{label}</div>
      <div className={`v${tone ? " " + tone : ""}`}>{value}</div>
      {sub && <div className="s">{sub}</div>}
    </div>
  );
}

// --- formatters ------------------------------------------------------------

export function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}

export function humanNumber(n: number): string {
  return n.toLocaleString(document.documentElement.lang || undefined);
}

export function humanDurationNs(ns: number): string {
  const s = ns / 1e9;
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.round(s / 60)}m`;
  return `${(s / 3600).toFixed(1)}h`;
}

export function percent(x: number, digits = 2): string {
  return `${(x * 100).toFixed(digits)} %`;
}

// --- shared components -----------------------------------------------------

export type Tone = "ok" | "warn" | "crit" | "idle" | "info";

// StatusBadge pairs a colour with a text label; colour alone never carries meaning.
export function StatusBadge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function Notice({ tone = "idle", title, children, actions }: { tone?: Tone; title: ReactNode; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className={`notice ${tone}`} role={tone === "crit" ? "alert" : "status"}>
      <div style={{ minWidth: 0 }}>
        <div className="notice-title">{title}</div>
        {children && <div className="notice-body">{children}</div>}
      </div>
      {actions && <div className="notice-actions">{actions}</div>}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function PageHeader({ title, lede, actions }: { title: ReactNode; lede?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div style={{ minWidth: 0 }}>
        <h1>{title}</h1>
        {lede && <p className="lede">{lede}</p>}
      </div>
      {actions && <div className="row">{actions}</div>}
    </div>
  );
}
