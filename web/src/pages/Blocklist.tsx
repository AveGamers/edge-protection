import { FormEvent, useState } from "react";
import { xdp } from "../api";
import { useAsync, Spinner, ErrorBanner, Pill, humanDurationNs } from "../lib";
import { useAuth, can } from "../auth";
import { useT } from "../i18n";

const reasonNames: Record<number, string> = {
  0: "none",
  1: "blocklist",
  2: "malformed",
  3: "port-closed",
  4: "syn-rate",
  5: "udp-rate",
  6: "raknet-invalid",
};

export function Blocklist() {
  const t = useT();
  const { me } = useAuth();
  const editable = can(me?.role, "editor");
  const { data, error, loading, reload } = useAsync(() => xdp.blocklist());
  const [prefix, setPrefix] = useState("");
  const [ttl, setTtl] = useState("24h");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function add(e: FormEvent) {
    e.preventDefault();
    setMsg("");
    setBusy(true);
    try {
      await xdp.block(prefix.trim(), ttl === "permanent" ? undefined : ttl);
      setPrefix("");
      setTtl("24h");
      await reload();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  async function remove(p: string) {
    setBusy(true);
    try {
      await xdp.unblock(p);
      await reload();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>{t("Blocked addresses")}</h1>
      <p className="lede">
        {t("Blocked prefixes are dropped in the kernel before they cost a socket. IPv4 and IPv6; a block applies to all ports.")}
      </p>

      {editable && (
        <section>
          <form className="card" onSubmit={add}>
            <div className="row" style={{ alignItems: "flex-end" }}>
              <div style={{ flex: 2, minWidth: 200 }}>
                <label>{t("Prefix or address")}</label>
                <input
                  className="mono"
                  value={prefix}
                  onChange={(e) => setPrefix(e.target.value)}
                  placeholder="1.2.3.4, 10.0.0.0/8, 2001:db8::/32"
                />
              </div>
              <div style={{ flex: 1, minWidth: 140 }}>
                <label htmlFor="block-ttl">{t("Block duration")}</label>
                <select id="block-ttl" value={ttl} onChange={(e) => setTtl(e.target.value)}>
                  <option value="1h">{t("1 hour")}</option>
                  <option value="6h">{t("6 hours")}</option>
                  <option value="24h">{t("24 hours")}</option>
                  <option value="168h">{t("7 days")}</option>
                  <option value="permanent">{t("Permanent (until removed)")}</option>
                </select>
              </div>
              <button className="btn primary" type="submit" disabled={busy || !prefix.trim()}>
                {t("Block")}
              </button>
            </div>
            <div className="form-error">{msg}</div>
          </form>
        </section>
      )}

      <section>
        {loading && !data && <Spinner />}
        {error && <ErrorBanner error={error} />}
        {data && data.length === 0 && <p className="muted">{t("Blocklist is empty.")}</p>}
        {data && data.length > 0 && (
          <div className="card scroll-x">
            <table>
              <thead>
                <tr>
                  <th>{t("Prefix")}</th>
                  <th>{t("Expires")}</th>
                  <th>{t("Reason")}</th>
                  {editable && <th></th>}
                </tr>
              </thead>
              <tbody>
                {data.map((e) => (
                  <tr key={e.Prefix}>
                    <td className="mono">{e.Prefix}</td>
                    <td className="mono muted">
                      {e.Expired ? <Pill kind="idle">{t("expired")}</Pill> : e.Expires ? humanDurationNs(e.Expires) : t("never")}
                    </td>
                    <td>{reasonNames[e.Reason] ? t(reasonNames[e.Reason]) : e.Reason}</td>
                    {editable && (
                      <td className="num">
                        <button className="btn danger sm" onClick={() => remove(e.Prefix)} disabled={busy}>
                          {t("Unblock")}
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
