import { FormEvent, useEffect, useState } from "react";
import { services, wgConfig } from "../api";
import { useT } from "../i18n";

// BackendTunnel connects one backend server over WireGuard: it creates the
// interface on this node and shows the config for the backend, ready to paste.
export interface BackendTunnelResult { name: string; backendAddress: string; backendAddress6?: string; backendConfig: string }

// The result can live with the parent (the wizard), so a request that finishes
// after the user moved on still shows the config, which exists only once.
export function BackendTunnel({ result: kept, onCreated }: { result?: BackendTunnelResult | null; onCreated?: (r: BackendTunnelResult) => void }) {
  const t = useT();
  const [name, setName] = useState("wg0");
  const [address, setAddress] = useState("10.66.0.1/24");
  const [port, setPort] = useState("51820");
  const [udpPorts, setUdpPorts] = useState("");
  const [address6, setAddress6] = useState("");
  const [endpoint, setEndpoint] = useState(window.location.hostname.replace(/^\[|\]$/g, ""));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [own, setOwn] = useState<BackendTunnelResult | null>(null);
  const result = kept ?? own;
  const [copied, setCopied] = useState(false);

  // Suggest values no existing tunnel uses yet, and the node's public address
  // as the endpoint when the dashboard is opened by domain or a private IP.
  useEffect(() => {
    wgConfig.list().then((names) => {
      let i = 0;
      while (names.includes(`wg${i}`)) i++;
      setName(`wg${i}`);
      setAddress(`10.66.${i}.1/24`);
      setPort(String(51820 + i));
    }).catch(() => { /* keep the defaults */ });
    services.node().then((n) => {
      const v4 = (n.PublicAddrs ?? []).find((a) => !a.includes(":"));
      if (v4) setEndpoint(v4);
    }).catch(() => { /* keep the browser's host */ });
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setMsg("");
    try {
      const r = { name: name.trim(), ...(await wgConfig.backend({
        name: name.trim(), address: address.trim(), address6: address6.trim() || undefined, port: Number(port), endpoint: endpoint.trim(),
        udpPorts: udpPorts.split(/[\s,]+/).filter(Boolean).map(Number),
      })) };
      setOwn(r);
      onCreated?.(r);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(result!.backendConfig);
      setCopied(true);
    } catch { /* select the text by hand */ }
  }

  if (result) {
    return (
      <div className="card" style={{ marginBottom: 12 }}>
        <p><strong>{t("Tunnel {name} created.", { name: result.name })}</strong> {t("Set up the backend with this config. It holds the backend's private key and is shown only now.")}</p>
        <ol>
          <li>{t("On the backend:")} <span className="mono">apt install wireguard-tools</span></li>
          <li>{t("Save the config as")} <span className="mono">/etc/wireguard/edge.conf</span></li>
          <li><span className="mono">systemctl enable --now wg-quick@edge</span></li>
          <li>{t("Under Servers, use {addr} as the backend address and {name} as the tunnel.", { addr: result.backendAddress, name: result.name })}</li>
          {result.backendAddress6 && <li>{t("For IPv6 players of forwarded services, add {addr} as a second backend of the same service.", { addr: result.backendAddress6 })}</li>}
          <li>{t("UDP servers (Geyser, voice) must listen on {addr}, or their port must be listed under UDP ports above: otherwise they answer from their public address and players time out.", { addr: result.backendAddress })}</li>
        </ol>
        <textarea className="mono" readOnly value={result.backendConfig} onFocus={(e) => e.currentTarget.select()}
          style={{ width: "100%", minHeight: 300, resize: "vertical", boxSizing: "border-box" }} />
        <div className="row" style={{ marginTop: 8 }}>
          <button className="btn primary" type="button" onClick={copy}>{copied ? t("Copied") : t("Copy")}</button>
        </div>
        <p className="muted" style={{ fontSize: 12 }}>{t("The firewall opens the tunnel port with the next apply.")}</p>
      </div>
    );
  }

  return (
    <form className="card" onSubmit={submit} style={{ marginBottom: 12 }}>
      <h3 style={{ marginTop: 0 }}>{t("Connect a backend")}</h3>
      <p className="muted">{t("Creates a WireGuard tunnel to one backend server and the config to paste there. Players keep their real address.")}</p>
      <label>{t("Address of this server reachable by the backend")}</label>
      <input className="mono" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="203.0.113.5" />
      <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
        <div style={{ flex: 1 }}>
          <label>{t("Interface name")}</label>
          <input className="mono" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div style={{ flex: 1 }}>
          <label>{t("Tunnel address of this server")}</label>
          <input className="mono" value={address} onChange={(e) => setAddress(e.target.value)} />
        </div>
        <div style={{ flex: 1 }}>
          <label>{t("Port")}</label>
          <input className="mono" value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" />
        </div>
      </div>
      <label style={{ marginTop: 12 }}>{t("IPv6 tunnel address of this server (optional)")}</label>
      <input className="mono" value={address6} onChange={(e) => setAddress6(e.target.value)} placeholder="fd66::1/64" />
      <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
        {t("Needed only for IPv6 backends of forwarded services (Bedrock, TCP, UDP), so IPv6 players reach them. Java players on IPv6 work without it.")}
      </p>
      <label style={{ marginTop: 12 }}>{t("UDP ports of servers that listen on 0.0.0.0 (optional)")}</label>
      <input className="mono" value={udpPorts} onChange={(e) => setUdpPorts(e.target.value)} placeholder="19132" />
      <p className="muted" style={{ fontSize: 12, marginTop: 4 }}>
        {t("For servers that cannot bind to one address, such as the Bedrock Dedicated Server. Their replies from these ports go through the tunnel; the ports are then no longer reachable directly on the backend.")}
      </p>
      <button className="btn primary" type="submit" style={{ marginTop: 12 }} disabled={busy || !name.trim() || !endpoint.trim()}>
        {busy ? t("Working…") : t("Create tunnel")}
      </button>
      <div className="form-error">{msg}</div>
    </form>
  );
}
