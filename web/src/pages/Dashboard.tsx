import { Link } from "react-router";
import { xdp, wg, players, metrics, services, posture, ServiceDef, Sample } from "../api";
import { usePolling, useAsync, Spinner, Tile, humanNumber, PageHeader, Notice, EmptyState, StatusBadge, Tone } from "../lib";
import { AreaChart } from "../components/Chart";
import { PostureControl } from "../components/PostureControl";
import { tunnelState } from "../components/Layout";
import { useT, T } from "../i18n";
import { useAuth, can } from "../auth";

const PROTO_LABEL: Record<string, string> = {
  "minecraft-java": "Minecraft Java",
  "minecraft-bedrock": "Minecraft Bedrock",
  udp: "UDP",
  tcp: "TCP",
  http: "HTTP",
};
const portsOf = (s: ServiceDef) => (s.listen || []).map((l) => l.port).join(", ") || "—";

function bitsPerSec(v: number): string {
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gbit/s`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} Mbit/s`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(0)} kbit/s`;
  return `${v.toFixed(0)} bit/s`;
}

function TrafficChart({ label }: { label: string }) {
  const rx = useAsync(() => metrics.range("traffic_rx", 60));
  const tx = useAsync(() => metrics.range("traffic_tx", 60));
  const combined: Sample[] =
    rx.data && tx.data && rx.data.length === tx.data.length
      ? rx.data.map((d, i) => ({ t: d.t, v: d.v + (tx.data![i]?.v ?? 0) }))
      : rx.data ?? [];
  return <AreaChart data={combined} label={label} color="var(--brand-accent)" format={bitsPerSec} />;
}

interface ServerState { tone: Tone; label: string; detail: string }

// serverState only claims what was measured: Java is pinged through gate,
// other protocols are configured but not probed.
function serverState(s: ServiceDef, probe: { reachable: boolean; online: number; max: number } | undefined, probed: boolean, probeFailed: boolean, t: T): ServerState {
  if (s.protocol !== "minecraft-java") {
    return { tone: "idle", label: t("Configured"), detail: t("Reachability not checked") };
  }
  if (probeFailed) return { tone: "idle", label: t("Status unavailable"), detail: t("The status check itself failed") };
  if (!probed) return { tone: "idle", label: t("Checking…"), detail: "" };
  if (!probe?.reachable) return { tone: "crit", label: t("Unreachable"), detail: t("Status ping got no answer") };
  return { tone: "ok", label: t("Reachable"), detail: t("{online} of {max} players", { online: humanNumber(probe.online), max: humanNumber(probe.max) }) };
}

export function Dashboard() {
  const t = useT();
  const { me } = useAuth();
  const status = usePolling(() => xdp.status(), 10000);
  const tunnels = usePolling(() => wg.devices(), 15000);
  const pc = usePolling(() => players.count(), 15000);
  const level = usePolling(() => posture.get(), 15000);
  const node = useAsync(() => services.node());
  const blockedPps = useAsync(() => metrics.range("blocked_pps", 60));
  const blockedIps = useAsync(() => metrics.range("blocked_ips", 60));

  const list = (node.data?.Services || []).filter((s) => s.enabled);
  const allServices = node.data?.Services || [];
  const probes = new Map((pc.data?.services || []).map((s) => [s.name, s]));
  const probed = pc.data !== null;
  const states = list.map((s) => ({ s, st: serverState(s, probes.get(s.name), probed, pc.error !== null && !pc.data, t) }));
  const unreachable = states.filter((x) => x.st.tone === "crit").length;
  const reachable = states.filter((x) => x.st.tone === "ok").length;
  // Kernel protection is claimed only from a successful filter status.
  const enforcing = status.data?.config.enforce === true;
  const observing = level.data?.current === "dry-run" || (status.data !== null && !enforcing);
  const tunnel = tunnelState(tunnels.data ?? null, t);

  function hero() {
    if (!node.data) return null;
    if (allServices.length === 0) return null;
    if (list.length === 0) {
      return { tone: "warn", icon: "!", title: t("All servers are disabled"), sub: t("Every server is disabled in the configuration. Enable one and apply to let players in."), action: <Link className="btn" to="/services">{t("Open servers")}</Link> };
    }
    if (unreachable > 0) {
      return { tone: "crit", icon: "!", title: t("{n} of {total} servers unreachable", { n: unreachable, total: list.length }), sub: t("Players cannot join these servers. Check that the backend is running and the tunnel is connected."), action: <Link className="btn" to="/services">{t("Check servers")}</Link> };
    }
    if (status.error) {
      return { tone: "warn", icon: "!", title: t("Limited protection"), sub: t("The kernel filter is not running, so floods are not dropped. Connection checks still work."), action: null };
    }
    if (observing) {
      return { tone: "warn", icon: "◔", title: t("Observing only"), sub: t("Traffic is analysed but nothing is dropped yet. Switch to Standard once the would-drop figures look right."), action: null };
    }
    if (!enforcing) return null;
    return { tone: "ok", icon: "✓", title: t("Protected"), sub: pc.data && reachable > 0 ? t("{n} reachable Java servers, {p} players connected.", { n: reachable, p: humanNumber(pc.data.online) }) : t("Kernel filter active at the selected protection level."), action: <Link className="btn" to="/analysis">{t("View activity")}</Link> };
  }
  const h = hero();

  return (
    <>
      <PageHeader title={t("Overview")} />

      {node.loading && !node.data && <Spinner />}

      {node.data && allServices.length === 0 && (
        <div style={{ marginBottom: 18 }}>
          <EmptyState
            title={t("No server is protected yet")}
            action={can(me?.role, "editor") ? <Link className="btn primary" to="/services">{t("Add your first server")}</Link> : undefined}
          >
            {t("Add the Minecraft server players should reach through this edge: its address for players, where it runs, and how the edge connects to it.")}
          </EmptyState>
        </div>
      )}

      {h && (
        <div className={`hero-status ${h.tone}`}>
          <div className="hero-icon" aria-hidden>{h.icon}</div>
          <div>
            <p className="hero-title">{h.title}</p>
            <p className="hero-sub">{h.sub}</p>
          </div>
          {h.action}
        </div>
      )}

      {status.error && (
        <Notice tone="crit" title={t("Kernel filter not loaded")}>
          <p>{t("Connection checks still run, but floods are not dropped in the kernel. Check the edge-xdp service on the node (systemctl status edge-xdp); the kernel needs BTF support.")}</p>
        </Notice>
      )}

      <PostureControl />

      {list.length > 0 && (
        <section>
          <h2>{t("Servers")}</h2>
          <div className="list">
            {states.map(({ s, st }) => (
              <div className="list-row" key={s.name}>
                <div>
                  <span className="name">{s.name}</span>
                  <span className="sub">{(s.hostnames || []).join(", ") || PROTO_LABEL[s.protocol] || s.protocol} · {t("Port")} {portsOf(s)}</span>
                </div>
                <div className="muted hide-sm" style={{ fontSize: 13 }}>{st.detail}</div>
                <StatusBadge tone={st.tone}>{st.label}</StatusBadge>
              </div>
            ))}
          </div>
        </section>
      )}

      {allServices.length > 0 && <section>
        <h2>{t("Traffic")}</h2>
        <div className="tiles">
          <Tile
            label={t("Players online")}
            value={pc.data ? humanNumber(pc.data.online) : "—"}
            sub={t("Minecraft Java servers")}
          />
          {status.data && (
            <>
              <Tile
                label={enforcing ? t("Dropped") : t("Would drop")}
                value={humanNumber(enforcing ? status.data.stats.pktsDropped : Math.max(0, status.data.stats.wouldDrop - status.data.stats.pktsDropped))}
                sub={t("packets since the filter started")}
              />
              <Tile label={t("Blocked addresses")} value={humanNumber(status.data.blocklistEntries)} sub={t("prefixes in the kernel filter")} />
            </>
          )}
        </div>
        <div className="chart-grid">
          <div className="chart-card"><TrafficChart label={t("Traffic in and out")} /></div>
          <div className="chart-card">
            <AreaChart
              data={blockedPps.data ?? []}
              label={t("Drop-worthy packets/s")}
              color="var(--crit)"
              format={(v) => `${v.toFixed(0)}/s`}
            />
          </div>
          <div className="chart-card">
            <AreaChart data={blockedIps.data ?? []} label={t("Blocked addresses")} color="var(--warn)" format={(v) => v.toFixed(0)} />
          </div>
        </div>
        <p className="muted" style={{ fontSize: 12 }}>
          {t("Last 60 minutes.")} <Link to="/monitoring">{t("Detailed metrics")}</Link>
        </p>
      </section>}

      {tunnel && tunnels.data && (
        <section>
          <h2>{t("Tunnels")}</h2>
          <div className="list">
            {tunnels.data.map((d) => {
              const st = tunnelState([d], t)!;
              return (
                <div className="list-row" key={d.name}>
                  <div>
                    <span className="name mono">{d.name}</span>
                    <span className="sub">{t("{n} peers", { n: d.peers.length })} · {t("Port")} {d.listenPort}</span>
                  </div>
                  <div className="hide-sm" />
                  <StatusBadge tone={st.tone}>{st.label}</StatusBadge>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </>
  );
}
