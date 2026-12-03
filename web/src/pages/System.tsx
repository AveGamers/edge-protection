import { useEffect, useState } from "react";
import { system, UnitStatus, UpdateInfo } from "../api";
import { usePolling, Spinner, ErrorBanner, PageHeader, Notice, StatusBadge, Tone } from "../lib";
import { useModal } from "../components/Modal";
import { useT, useLang } from "../i18n";

const GROUPS: [UnitStatus["group"], string][] = [
  ["core", "Edge services"],
  ["protection", "Protection"],
  ["monitoring", "Monitoring"],
];

function unitState(u: UnitStatus): [Tone, string] {
  if (!u.installed) return ["idle", "Not installed"];
  switch (u.active) {
    case "active": return ["ok", u.sub === "running" ? "Running" : "Active"];
    case "failed": return ["crit", "Failed"];
    case "activating": case "reloading": case "deactivating": return ["warn", "Changing"];
    default: return ["idle", "Stopped"];
  }
}

// System shows the node's own services with their logs and restarts, and runs
// release updates, so day-to-day operation needs no SSH session.
export function System() {
  const t = useT();
  const lang = useLang();
  const modal = useModal();
  const units = usePolling(() => system.units(), 10000);
  const [logUnit, setLogUnit] = useState("");
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState("");

  async function restart(u: UnitStatus) {
    const ok = await modal.confirm({
      title: t("Restart {unit}?", { unit: u.name }),
      body: u.name === "edged"
        ? t("The dashboard is unavailable for a few seconds and reconnects by itself.")
        : u.name === "edge-sentry" || u.name === "gate"
          ? t("Connected players are disconnected and have to rejoin.")
          : u.name === "edge-xdp"
            ? t("The XDP filter is reloaded; for a moment, traffic is not filtered.")
            : t("The service is stopped and started again."),
      confirmLabel: t("Restart"),
      danger: true,
    });
    if (!ok) return;
    setBusy(u.name); setMsg("");
    try {
      await system.restart(u.name);
      await units.reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy("");
    }
  }

  return (
    <>
      <PageHeader title={t("System")} lede={t("The services on this node, their logs, and updates.")} />
      <UpdateCard />
      {msg && <Notice tone="crit" title={msg} />}
      {units.error && <ErrorBanner error={units.error} />}
      {!units.data && !units.error && <Spinner />}
      {units.data && GROUPS.map(([g, label]) => {
        const list = units.data!.filter((u) => u.group === g && (u.installed || g === "core"));
        if (list.length === 0) return null;
        return (
          <section key={g}>
            <h2>{t(label)}</h2>
            <div className="list">
              {list.map((u) => {
                const [tone, state] = unitState(u);
                return (
                  <div className="list-row" key={u.name}>
                    <div>
                      <span className="name mono">{u.name}</span>
                      {u.installed && u.active === "active" && u.since && <span className="sub">{t("since {date}", { date: new Date(u.since * 1000).toLocaleString(lang) })}</span>}
                    </div>
                    <div><StatusBadge tone={tone}>{t(state)}</StatusBadge></div>
                    {u.installed && <div className="row" style={{ gap: 6 }}>
                      <button className="btn sm" onClick={() => setLogUnit(logUnit === u.name ? "" : u.name)} aria-expanded={logUnit === u.name}>{t("Logs")}</button>
                      {u.installed && u.restartable && <button className="btn sm" disabled={busy !== ""} onClick={() => restart(u)}>{busy === u.name ? t("Working…") : t("Restart")}</button>}
                    </div>}
                  </div>
                );
              })}
            </div>
            {logUnit && list.some((u) => u.name === logUnit) && <LogView unit={logUnit} />}
          </section>
        );
      })}
    </>
  );
}

function LogView({ unit, live = false }: { unit: string; live?: boolean }) {
  const t = useT();
  const logs = usePolling(() => system.logs(unit), live ? 3000 : 60000, [unit]);
  return (
    <div className="card" style={{ marginTop: 10 }}>
      <div className="spread" style={{ marginBottom: 8 }}>
        <strong className="mono" style={{ fontSize: 13 }}>{unit}</strong>
        <button className="btn sm" onClick={() => logs.reload()} disabled={logs.loading}>{t("Refresh")}</button>
      </div>
      {logs.error && <ErrorBanner error={logs.error} />}
      <pre className="mono scroll-x" style={{ margin: 0, fontSize: 12, maxHeight: 420, overflow: "auto", whiteSpace: "pre" }}>
        {logs.data?.text || (logs.loading ? t("Loading…") : t("No log entries."))}
      </pre>
    </div>
  );
}

function UpdateCard() {
  const t = useT();
  const modal = useModal();
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [checking, setChecking] = useState(false);
  const [started, setStarted] = useState(false);
  const [showLog, setShowLog] = useState(false);
  const [msg, setMsg] = useState("");

  async function check() {
    setChecking(true); setMsg("");
    try { setInfo(await system.updateState(true)); }
    catch (e) { setMsg(e instanceof Error ? e.message : t("Error")); }
    finally { setChecking(false); }
  }
  useEffect(() => { check(); }, []);

  // While an update runs, edged itself restarts, so failed polls are expected.
  useEffect(() => {
    if (!started && !info?.running) return;
    const iv = setInterval(() => {
      system.updateState().then((s) => setInfo((cur) => ({ ...cur, ...s, latest: cur?.latest }))).catch(() => {});
    }, 4000);
    return () => clearInterval(iv);
  }, [started, info?.running]);

  async function update(version: string) {
    const ok = await modal.confirm({
      title: t("Update to {v}?", { v: version }),
      body: t("All edge services restart; players briefly reconnect and the dashboard is unavailable for a moment. If the update fails its health check, the previous version is restored automatically."),
      confirmLabel: t("Update now"),
      danger: true,
    });
    if (!ok) return;
    setMsg("");
    try {
      await system.update(version);
      setStarted(true);
      setInfo((cur) => cur && { ...cur, running: true });
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    }
  }

  const available = info?.latest && info.newer;
  return (
    <section>
      <h2>{t("Version")}</h2>
      <div className="card">
        <div className="spread" style={{ flexWrap: "wrap", gap: 10 }}>
          <div>
            <div>{t("Installed")}: <strong className="mono">{info?.current || "—"}</strong></div>
            {info?.latest && <div className="muted" style={{ fontSize: 13 }}>{t("Latest release")}: <span className="mono">{info.latest}</span></div>}
          </div>
          <div className="row" style={{ gap: 6 }}>
            {!started && !info?.running && <button className="btn" onClick={() => setShowLog(!showLog)} aria-expanded={showLog}>{t("Last update log")}</button>}
            <button className="btn" onClick={check} disabled={checking || info?.running}>{checking ? t("Checking…") : t("Check for updates")}</button>
            {available && !info?.running && <button className="btn primary" onClick={() => update(info!.latest!)}>{t("Update to {v}", { v: info!.latest! })}</button>}
          </div>
        </div>
        {info?.error && <p className="hint">{t("The update check failed: {error}", { error: info.error })}</p>}
        {info && !info.error && !available && !info.running && info.latest && <p className="hint">{t("This node is up to date.")}</p>}
        {msg && <p className="form-error">{msg}</p>}
        {info?.running && <Notice tone="warn" title={t("Update running…")}>{t("Services restart during the update, and you may have to sign in again. The log stays available under “Last update log”.")}</Notice>}
        {started && info && !info.running && <Notice tone="info" title={t("The update process has ended.")}>{t("The log below shows whether it succeeded; if the health check failed, the previous version was restored.")}</Notice>}
      </div>
      {(started || info?.running || showLog) && <LogView unit="edge-update" live={started || !!info?.running} />}
    </section>
  );
}
