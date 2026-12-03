import { FormEvent, useState } from "react";
import { wg, wgConfig, WGDevice } from "../api";
import { usePolling, useAsync, Spinner, ErrorBanner, StatusBadge, humanBytes } from "../lib";
import { useAuth, can } from "../auth";
import { useModal } from "../components/Modal";
import { useT } from "../i18n";
import { tunnelState } from "../components/Layout";
import { BackendTunnel, BackendTunnelResult } from "../components/BackendTunnel";

function shortKey(k: string): string {
  return k.length > 16 ? k.slice(0, 13) + "…" : k;
}

export function Tunnel() {
  const t = useT();
  const { me } = useAuth();
  const editable = can(me?.role, "admin");

  return (
    <>
      <h1>Tunnel</h1>
      <p className="lede">
        {t("WireGuard interfaces to the backends. The interface files")}{" "}
        (<span className="mono">/etc/wireguard/&lt;name&gt;.conf</span>{t(") are edited here as text — exactly the wg-quick format. A peer counts as healthy while its last handshake is under three minutes old.")}
      </p>

      {editable && (
        <div className="banner warn">
          <p>
            <strong>{t("Caution.")}</strong> {t("These tunnels carry the backend traffic.")} {t("\"Apply\" loads the config into the running kernel immediately (for an active interface via")} <span className="mono">wg syncconf</span>{t(", without dropping the connection; otherwise via")} <span className="mono">wg-quick up</span>{t("). A wrong change can disconnect players.")}
          </p>
        </div>
      )}

      {editable ? <ConfigEditor /> : <p className="muted">{t("Managing tunnels requires admin rights.")}</p>}

      <LiveStatus />
    </>
  );
}

// --- config editor ---------------------------------------------------------

function ConfigEditor() {
  const t = useT();
  const { data, error, loading, reload } = useAsync(() => wgConfig.list());
  const [creating, setCreating] = useState(false);
  const [connecting, setConnecting] = useState(false);
  // Kept here: the backend config exists only once, even if the form is closed meanwhile.
  const [created, setCreated] = useState<BackendTunnelResult | null>(null);

  return (
    <section>
      <div className="spread" style={{ marginBottom: 12 }}>
        <h2 style={{ border: "none", margin: 0, padding: 0 }}>{t("Interface files")}</h2>
        <div className="row">
          <button className="btn primary" onClick={() => { setConnecting(!connecting); if (connecting) setCreated(null); }}>
            {connecting ? t("Close") : t("Connect a backend")}
          </button>
          <button className="btn" onClick={() => setCreating(!creating)}>
            {creating ? t("Cancel") : t("New")}
          </button>
        </div>
      </div>

      {(connecting || created) && <BackendTunnel result={created} onCreated={(r) => { setCreated(r); reload(); }} />}

      {creating && <NewConfigForm onDone={() => { setCreating(false); reload(); }} />}

      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}
      {data && data.length === 0 && <p className="muted">{t("No interface files in /etc/wireguard.")}</p>}

      {data && data.map((name) => <ConfigCard key={name} name={name} onDelete={reload} />)}
    </section>
  );
}

function ConfigCard({ name, onDelete }: { name: string; onDelete: () => void }) {
  const t = useT();
  const modal = useModal();
  const { data, error, loading, reload } = useAsync(() => wgConfig.read(name), [name]);
  const [text, setText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");

  // The editor's working copy starts from the loaded file; null means "not yet
  // edited", so we fall back to the freshly loaded text.
  const value = text ?? data?.text ?? "";
  const dirty = text !== null && text !== data?.text;

  async function apply() {
    setBusy(true); setMsg(""); setOk("");
    try {
      await wgConfig.write(name, value);
      setText(null);
      await reload();
      setOk(t("Applied."));
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!await modal.confirm({
      title: t("Delete interface?"),
      body: <>Interface <span className="mono">{name}</span> {t("is brought down (")}<span className="mono">wg-quick down</span>{t(") and the file is removed. Existing peers are disconnected.")}</>,
      danger: true, confirmLabel: t("Delete"),
    })) return;
    setBusy(true); setMsg(""); setOk("");
    try {
      await wgConfig.remove(name);
      onDelete();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
      setBusy(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: 12 }}>
      <div className="spread" style={{ marginBottom: 8 }}>
        <span className="mono"><strong>{name}</strong>.conf</span>
        <div className="row">
          <button className="btn primary sm" onClick={apply} disabled={busy || loading || !dirty}>
            {busy ? t("Working…") : t("Apply")}
          </button>
          <button className="btn danger sm" onClick={remove} disabled={busy}>{t("Delete")}</button>
        </div>
      </div>
      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}
      {data && (
        <textarea
          className="mono"
          spellCheck={false}
          value={value}
          onChange={(e) => setText(e.target.value)}
          style={{ width: "100%", minHeight: 220, resize: "vertical", boxSizing: "border-box" }}
        />
      )}
      {ok && <div className="banner ok"><p style={{ margin: 0 }}>{ok}</p></div>}
      {msg && <div className="form-error">{msg}</div>}
    </div>
  );
}

function NewConfigForm({ onDone }: { onDone: () => void }) {
  const t = useT();
  const [name, setName] = useState("wg0");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [publicKey, setPublicKey] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setMsg(""); setBusy(true);
    try {
      const res = await wgConfig.create(name.trim());
      setPublicKey(res.publicKey);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  if (publicKey) {
    return (
      <div className="card" style={{ marginBottom: 12 }}>
        <p>
          <strong>Interface <span className="mono">{name}</span> {t("created.")}</strong> {t("A template with a freshly generated private key is now in")} <span className="mono">/etc/wireguard/{name}.conf</span> {t("— fill in Address and peers below and apply. Public key for the other side:")}
        </p>
        <p className="mono" style={{ wordBreak: "break-all", userSelect: "all" }}>{publicKey}</p>
        <button className="btn primary" onClick={onDone}>{t("Done")}</button>
      </div>
    );
  }

  return (
    <form className="card" onSubmit={submit} style={{ marginBottom: 12 }}>
      <label>{t("Interface name")}</label>
      <input className="mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="wg0" />
      <p className="muted" style={{ fontSize: 12 }}>{t("Lowercase letters, digits,")} <span className="mono">-</span> {t("or")} <span className="mono">_</span>{t(", max. 15 characters.")}</p>
      <button className="btn primary" type="submit" disabled={busy || !name.trim()}>{t("Create")}</button>
      <div className="form-error">{msg}</div>
    </form>
  );
}

// --- live status (read-only) ----------------------------------------------

function LiveStatus() {
  const t = useT();
  const { data, error, loading } = usePolling(() => wg.devices(), 15000);

  return (
    <section>
      <h2>{t("Live status")}</h2>
      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}
      {data && data.length === 0 && <p className="muted">{t("No interface active.")}</p>}
      {data && data.map((d) => <DeviceStatus key={d.name} device={d} />)}
    </section>
  );
}

function DeviceStatus({ device: d }: { device: WGDevice }) {
  const t = useT();
  const st = tunnelState([d], t)!;
  return (
    <div style={{ marginBottom: 16 }}>
      <div className="spread" style={{ marginBottom: 8 }}>
        <span className="mono"><strong>{d.name}</strong> · Port {d.listenPort} · {shortKey(d.publicKey)}</span>
        <StatusBadge tone={st.tone}>{st.label}</StatusBadge>
      </div>
      {d.peers.length === 0 ? (
        <p className="muted" style={{ fontSize: 12 }}>{t("No peers.")}</p>
      ) : (
        <div className="card scroll-x">
          <table>
            <thead>
              <tr>
                <th></th>
                <th>Peer</th>
                <th>Endpoint</th>
                <th>Handshake</th>
                <th className="num">RX</th>
                <th className="num">TX</th>
                <th>Allowed IPs</th>
              </tr>
            </thead>
            <tbody>
              {d.peers.map((p) => (
                <tr key={p.publicKey}>
                  <td><span className={`dot${p.healthy ? "" : " crit"}`} /></td>
                  <td className="mono">{shortKey(p.publicKey)}</td>
                  <td className="mono muted">{p.endpoint ?? "—"}</td>
                  <td className="mono muted">{p.since ? t("{n}s ago", { n: Math.round(p.since / 1e9) }) : t("never")}</td>
                  <td className="num mono">{humanBytes(p.rxBytes)}</td>
                  <td className="num mono">{humanBytes(p.txBytes)}</td>
                  <td className="mono muted" style={{ fontSize: 12 }}>{p.allowedIPs.join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
