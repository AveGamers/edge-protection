import { useEffect, useState } from "react";
import { services, web, NodeConfig, ServiceDef, ServiceEndpoint, RenderedConfigs, NodeVersion } from "../api";
import { useAsync, Spinner, ErrorBanner, Pill, PageHeader, EmptyState } from "../lib";
import { useAuth, can } from "../auth";
import { useModal } from "../components/Modal";
import { useFirewall } from "../components/Firewall";
import { TlsSelect } from "../components/TlsSelect";
import { useT } from "../i18n";

const protocols = ["minecraft-java", "minecraft-bedrock", "http", "tcp", "udp"];
const transports = ["wireguard", "direct"];
const hostRouted = (p: string) => p === "minecraft-java" || p === "http";

function newEndpoint(protocol = "minecraft-java", like?: ServiceEndpoint): ServiceEndpoint {
  const http = protocol === "http";
  // All endpoints of a site must share https/insecure.
  return { https: like?.https, insecure: like?.insecure, name: "", host: "", port: http ? 8080 : 25565, transport: "wireguard", tunnel: "wg0", proxyProtocol: !http };
}
// protocolChange switches a service's protocol with the defaults that make the
// new one work: HTTP listens on 443 and its backends take no PROXY header.
function protocolChange(svc: ServiceDef, protocol: string): Partial<ServiceDef> {
  const next: Partial<ServiceDef> = { protocol };
  if (protocol !== "minecraft-java") next.offlineMessage = undefined;
  if (protocol !== "http") {
    next.tls = undefined;
    next.endpoints = svc.endpoints.map((ep) => ({ ...ep, https: undefined, insecure: undefined }));
  }
  if (protocol === "http") {
    if (svc.listen.length === 1 && svc.listen[0].port === 25565) next.listen = [{ port: 443 }];
    next.endpoints = svc.endpoints.map((ep) => ({ ...ep, proxyProtocol: false }));
  }
  return next;
}

function newService(): ServiceDef {
  return { name: "", enabled: true, protocol: "minecraft-java", listen: [{ port: 25565 }], hostnames: [], endpoints: [newEndpoint()] };
}

export function Services() {
  const t = useT();
  const { me } = useAuth();
  const modal = useModal();
  const editable = can(me?.role, "editor");
  const { data, error, loading, reload } = useAsync(() => services.node());
  // Editors may not read /api/web; then the names are typed instead of picked.
  const webState = useAsync(() => web.get().catch(() => null));
  const [node, setNode] = useState<NodeConfig | null>(null);
  const [tab, setTab] = useState<"edit" | "preview" | "history">("edit");
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);
  const firewall = useFirewall();

  useEffect(() => { if (data) setNode(structuredClone(data)); }, [data]);

  if (loading && !node) return <><h1>Services</h1><Spinner /></>;
  if (error) return <><h1>Services</h1><ErrorBanner error={error} /></>;
  if (!node) return <><h1>Services</h1></>;

  const list = node.Services || [];
  function setServices(next: ServiceDef[]) {
    setNode((n) => (n ? { ...n, Services: next } : n));
    setOk("");
  }
  function patch(i: number, p: Partial<ServiceDef>) {
    setServices(list.map((s, j) => (j === i ? { ...s, ...p } : s)));
  }

  const isAdmin = can(me?.role, "admin");

  // Save alone, for staging several edits before applying.
  async function saveOnly() {
    setMsg(""); setOk(""); setBusy(true);
    try {
      await services.update(node!);
      await reload();
      setOk(t("Saved. Not applied yet."));
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  // Save, validate, and apply in one — the main path. Validation gates the
  // apply: an invalid config is blocked, nothing is restarted.
  async function saveAndApply() {
    const okToGo = await modal.confirm({
      title: t("Save and apply?"),
      body: t("The configuration is saved, validated and applied. edge-sentry and gate restart — connected players briefly reconnect."),
      confirmLabel: t("Apply"), danger: true,
    });
    if (!okToGo) return;
    setMsg(""); setOk(""); setBusy(true);
    try {
      await services.update(node!);
      const v = await services.validate();
      if (!v.ok) {
        setMsg(t("Blocked — configuration invalid: {error}. Nothing was applied.", { error: v.error || t("unknown") }));
        return;
      }
      const r = await services.apply();
      const units = [
        ...(r.restarted || []).map((u) => t("{unit} (restart)", { unit: u })),
        ...(r.reloaded || []).map((u) => t("{unit} (reload)", { unit: u })),
      ].join(", ") || t("no change");
      // Apply the firewall too — a no-op if the ruleset did not change. The services are live already, so a failure here is reported as such.
      let fw;
      try {
        fw = await firewall.apply();
      } catch (e) {
        await reload();
        setOk(t("Saved, validated and applied: {units}", { units }));
        setMsg(t("The firewall was not applied: {error}. Try again with “Re-apply firewall”.", { error: e instanceof Error ? e.message : t("unknown") }));
        return;
      }
      await reload();
      if (fw.applied) {
        setOk(t("Applied: {units}. The firewall changed — please confirm it above.", { units }));
      } else {
        setOk(t("Saved, validated and applied: {units}", { units }) + (fw.unchanged ? " · " + t("Firewall unchanged.") : "."));
      }
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error while applying"));
    } finally {
      setBusy(false);
    }
  }

  async function firewallOnly() {
    setMsg(""); setOk(""); setBusy(true);
    try {
      const fw = await firewall.apply();
      if (fw.applied) setOk(t("Firewall applied — please confirm it above."));
      else setOk(t("Firewall is unchanged — nothing to apply."));
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally { setBusy(false); }
  }

  return (
    <>
      <PageHeader
        title={t("Servers")}
        lede={t("The game servers players reach through this edge: the address players use, where each server runs, and how the edge connects to it. Every change is validated before it goes live, and the history keeps earlier versions.")}
      />

      <div className="tabs">
        <button className={`tab${tab === "edit" ? " active" : ""}`} onClick={() => setTab("edit")}>{t("Edit")}</button>
        <button className={`tab${tab === "preview" ? " active" : ""}`} onClick={() => setTab("preview")}>{t("Preview (rendered)")}</button>
        <button className={`tab${tab === "history" ? " active" : ""}`} onClick={() => setTab("history")}>{t("History")}</button>
      </div>

      {msg && <ErrorBanner error={msg} />}
      {ok && <div className="banner ok"><p style={{ margin: 0 }}>{ok}</p></div>}

      {tab === "preview" ? (
        <Preview />
      ) : tab === "history" ? (
        <History editable={editable} onChanged={(m) => { setOk(m); reload(); }} onError={setMsg} />
      ) : (
        <>
          {list.length === 0 && (
            <EmptyState
              title={t("No servers yet")}
              action={editable ? <button className="btn primary" onClick={() => setServices([newService()])}>{t("Add your first server")}</button> : undefined}
            >
              {t("Start with the Minecraft server players should reach through this edge.")}
            </EmptyState>
          )}
          {list.map((svc, i) => (
            <ServiceCard key={i} svc={svc} editable={editable}
              dns={webState.data ? (webState.data.dns ?? []).map((d) => d.name) : null}
              certs={webState.data ? (webState.data.certificates ?? []).map((c) => c.name) : null}
              onChange={(p) => patch(i, p)}
              onRemove={() => setServices(list.filter((_, j) => j !== i))} />
          ))}
          {editable && (list.length > 0 || (data?.Services?.length ?? 0) > 0) && (
            <div className="row" style={{ marginTop: 12, flexWrap: "wrap" }}>
              {isAdmin && (
                <button className="btn primary" onClick={saveAndApply} disabled={busy || firewall.pending}>{busy ? t("Working…") : t("Save & apply")}</button>
              )}
              <button className="btn" onClick={saveOnly} disabled={busy || firewall.pending}>{isAdmin ? t("Save without applying") : t("Save draft for an admin")}</button>
              <button className="btn" onClick={() => setServices([...list, newService()])}>{t("Add another server")}</button>
              {isAdmin && !firewall.pending && (
                <button className="btn" onClick={firewallOnly} disabled={busy} title={t("Re-apply only the firewall (e.g. after a rollback)")}>{t("Re-apply firewall")}</button>
              )}
            </div>
          )}
          {editable && list.length > 0 && (
            <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>
              {isAdmin
                ? t("“Save & apply” validates and applies config and firewall in one step. If the firewall changes, a short confirmation step follows (protection against lock-out).")
                : t("Applying changes needs an admin. Your draft is saved and an admin can apply it.")}
            </p>
          )}
        </>
      )}
    </>
  );
}

function ServiceCard({ svc, editable, dns, certs, onChange, onRemove }: {
  svc: ServiceDef; editable: boolean; dns: string[] | null; certs: string[] | null;
  onChange: (p: Partial<ServiceDef>) => void;
  onRemove: () => void;
}) {
  const t = useT();
  const setEndpoint = (i: number, p: Partial<ServiceEndpoint>) =>
    onChange({ endpoints: svc.endpoints.map((e, j) => (j === i ? { ...e, ...p } : e)) });

  return (
    <section>
      <div className="card">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div className="row" style={{ gap: 10 }}>
            <input className="mono" value={svc.name} disabled={!editable}
              onChange={(e) => onChange({ name: e.target.value })} placeholder="service-name" style={{ width: 180 }} />
            {svc.enabled ? <Pill kind="ok">{t("active")}</Pill> : <Pill kind="idle">{t("disabled")}</Pill>}
          </div>
          {editable && <button className="btn danger sm" onClick={onRemove}>{t("Remove")}</button>}
        </div>

        <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
          <label className="field" style={{ minWidth: 160 }}>
            <span>{t("Protocol")}</span>
            <select className="mono" value={svc.protocol} disabled={!editable}
              onChange={(e) => onChange(protocolChange(svc, e.target.value))}>
              {protocols.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </label>
          <label className="field" style={{ minWidth: 140 }}>
            <span>{t("Listen ports")}</span>
            <input className="mono" disabled={!editable}
              value={svc.listen.map((l) => l.port).join(", ")}
              onChange={(e) => onChange({ listen: parsePorts(e.target.value) })} placeholder="25565" />
          </label>
          <label className="row" style={{ gap: 8, alignItems: "center", marginTop: 20 }}>
            <input type="checkbox" checked={svc.enabled} disabled={!editable}
              onChange={(e) => onChange({ enabled: e.target.checked })} />
            <span>{t("enabled")}</span>
          </label>
        </div>

        {hostRouted(svc.protocol) && (
          <label className="field" style={{ marginTop: 12 }}>
            <span>{t("Hostnames (comma-separated)")}</span>
            <input className="mono" disabled={!editable}
              value={(svc.hostnames || []).join(", ")}
              onChange={(e) => onChange({ hostnames: splitList(e.target.value) })}
              placeholder={svc.protocol === "http" ? "app.example.net, www.example.net" : "mc.example.net, *.play.example.net"} />
          </label>
        )}
        {svc.protocol === "http" && (
          <p className="hint">{t("Served by the built-in web proxy with automatic HTTPS. Point each hostname's DNS at this node and keep ports 80 and 443 open for certificates. List every hostname; wildcards (*.example.net) need a DNS challenge, uploaded or internal certificate below.")}</p>
        )}

        {svc.protocol === "http" && (
          <TlsSelect value={svc.tls ?? { mode: "" }} dns={dns} certs={certs} disabled={!editable}
            onChange={(tls) => onChange({ tls })} />
        )}

        {svc.protocol === "minecraft-java" && (
          <label className="field" style={{ marginTop: 12 }}>
            <span>{t("Offline text (shown on join when the backend is unreachable; § colour codes allowed)")}</span>
            <textarea className="mono" disabled={!editable} maxLength={1024} rows={2}
              value={svc.offlineMessage || ""}
              onChange={(e) => onChange({ offlineMessage: e.target.value || undefined })}
              placeholder={t("§cThe server is currently offline. Please try again later.")} />
          </label>
        )}

        <div style={{ marginTop: 14 }}>
          <div className="spread">
            <strong style={{ fontSize: 13 }}>Backends</strong>
            {editable && (
              <button className="btn sm" onClick={() => onChange({ endpoints: [...svc.endpoints, newEndpoint(svc.protocol, svc.endpoints[0])] })}>
                {t("Add backend")}
              </button>
            )}
          </div>
          <div className="card scroll-x" style={{ marginTop: 8 }}>
            <table>
              <thead>
                <tr><th>Name</th><th>Host</th><th>Port</th><th>Transport</th><th>Tunnel</th><th>PROXY</th>{svc.protocol === "http" && <><th>{t("Backend uses HTTPS")}</th><th>{t("Skip certificate check")}</th></>}{editable && <th></th>}</tr>
              </thead>
              <tbody>
                {svc.endpoints.map((ep, i) => (
                  <tr key={i}>
                    <td><input className="mono" value={ep.name} disabled={!editable} onChange={(e) => setEndpoint(i, { name: e.target.value })} placeholder="backend" style={{ width: 100 }} /></td>
                    <td><input className="mono" value={ep.host} disabled={!editable} onChange={(e) => setEndpoint(i, { host: e.target.value })} placeholder="10.200.0.2" style={{ width: 130 }} /></td>
                    <td><input className="mono" value={ep.port} disabled={!editable} onChange={(e) => setEndpoint(i, { port: Number(e.target.value.replace(/\D/g, "")) || 0 })} style={{ width: 70 }} /></td>
                    <td>
                      <select className="mono" value={ep.transport} disabled={!editable} onChange={(e) => setEndpoint(i, { transport: e.target.value, tunnel: e.target.value === "wireguard" ? (ep.tunnel || "wg0") : undefined })}>
                        {transports.map((t) => <option key={t} value={t}>{t}</option>)}
                      </select>
                    </td>
                    <td><input className="mono" value={ep.tunnel || ""} disabled={!editable || ep.transport !== "wireguard"} onChange={(e) => setEndpoint(i, { tunnel: e.target.value })} placeholder="wg0" style={{ width: 70 }} /></td>
                    <td className="num"><input type="checkbox" checked={ep.proxyProtocol} disabled={!editable || (svc.protocol === "http" && !ep.proxyProtocol)} onChange={(e) => setEndpoint(i, { proxyProtocol: e.target.checked })} /></td>
                    {svc.protocol === "http" && <>
                      <td className="num"><input type="checkbox" checked={!!ep.https} disabled={!editable} onChange={(e) => onChange({ endpoints: svc.endpoints.map((x) => ({ ...x, https: e.target.checked, insecure: e.target.checked ? x.insecure : false })) })} /></td>
                      <td className="num"><input type="checkbox" checked={!!ep.insecure} disabled={!editable || !ep.https} onChange={(e) => onChange({ endpoints: svc.endpoints.map((x) => ({ ...x, insecure: e.target.checked })) })} /></td>
                    </>}
                    {editable && <td className="num"><button className="btn danger sm" onClick={() => onChange({ endpoints: svc.endpoints.filter((_, j) => j !== i) })}>×</button></td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}

// History lists the last saved versions and rolls back to one. A rollback only
// restores the registry; the operator then applies from the Bearbeiten tab.
function History({ editable, onChanged, onError }: {
  editable: boolean;
  onChanged: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const t = useT();
  const modal = useModal();
  const { data, loading, error, reload } = useAsync(() => services.history());
  const [busy, setBusy] = useState("");

  async function rollback(v: NodeVersion) {
    const ok = await modal.confirm({
      title: t("Roll back to this version?"),
      body: <>{t("The version from")} <strong>{new Date(v.at).toLocaleString()}</strong> ({v.services} {t("services")}) {t("becomes the current configuration. Then, in the")} <strong>{t("Edit")}</strong> {t("tab, activate it with “Save & apply”.")}</>,
      confirmLabel: t("Revert"), danger: true,
    });
    if (!ok) return;
    setBusy(v.id);
    try {
      await services.rollback(v.id);
      onChanged(t("Rolled back to the version from {date}. Apply now.", { date: new Date(v.at).toLocaleString() }));
      await reload();
    } catch (e) {
      onError(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy("");
    }
  }

  if (loading) return <Spinner />;
  if (error) return <ErrorBanner error={error} />;
  const list = data ?? [];

  return (
    <section>
      <p className="muted" style={{ fontSize: 13 }}>{t("The last {n} saved versions. Rolling back resets the registry; applying happens afterwards.", { n: list.length })}</p>
      {list.length === 0 ? (
        <p className="muted">{t("No saved versions yet.")}</p>
      ) : (
        <div className="card scroll-x">
          <table>
            <thead><tr><th>{t("Time")}</th><th className="num">Services</th>{editable && <th></th>}</tr></thead>
            <tbody>
              {list.map((v) => (
                <tr key={v.id}>
                  <td className="mono">{new Date(v.at).toLocaleString()}</td>
                  <td className="num mono">{v.services}</td>
                  {editable && (
                    <td className="num">
                      <button className="btn sm" disabled={busy === v.id} onClick={() => rollback(v)}>{t("Revert")}</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Preview() {
  const t = useT();
  const { data, error, loading } = useAsync<RenderedConfigs>(() => services.rendered());
  if (loading) return <Spinner />;
  if (error) return <ErrorBanner error={error} />;
  if (!data) return null;
  return (
    <>
      <p className="muted" style={{ fontSize: 13 }}>
        {t("This is how the generated configurations would look with the currently saved state.")}
      </p>
      {data.errors && Object.entries(data.errors).map(([k, v]) => <ErrorBanner key={k} error={`${k}: ${v}`} />)}
      <RenderBlock title="edge-sentry (sentry.yml)" text={data.sentry} />
      <RenderBlock title="gate (config.yml)" text={data.gate} />
      <RenderBlock title="Firewall (nftables)" text={data.firewall} />
      <RenderBlock title={t("Web proxy (Caddy sites)")} text={data.caddy ?? ""} />
    </>
  );
}

function RenderBlock({ title, text }: { title: string; text: string }) {
  if (!text) return null;
  return (
    <section>
      <h2 style={{ fontSize: 14 }}>{title}</h2>
      <div className="card scroll-x">
        <pre className="mono" style={{ margin: 0, fontSize: 12, whiteSpace: "pre" }}>{text}</pre>
      </div>
    </section>
  );
}

function splitList(s: string): string[] {
  return s.split(",").map((x) => x.trim()).filter(Boolean);
}
function parsePorts(s: string): { port: number }[] {
  return splitList(s).map((p) => ({ port: Number(p.replace(/\D/g, "")) || 0 })).filter((l) => l.port > 0);
}
