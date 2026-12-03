import { useState } from "react";
import { xdp, XDPConfig } from "../api";
import { useAsync, Spinner, ErrorBanner, Tile, humanNumber } from "../lib";
import { useAuth, can } from "../auth";
import { useT } from "../i18n";

export function Filter() {
  const t = useT();
  const { me } = useAuth();
  const editable = can(me?.role, "editor");
  const { data, error, loading, reload } = useAsync(() => xdp.status());
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState("");

  async function patch(change: Partial<XDPConfig>) {
    if (!data) return;
    setSaving(true);
    setMsg("");
    try {
      await xdp.setConfig(change);
      await reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally {
      setSaving(false);
    }
  }

  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBanner error={error} />;
  if (!data) return null;

  const c = data.config;
  const s = data.stats;

  return (
    <>
      <h1>XDP-Filter</h1>
      <p className="lede">
        {t("Kernel filter for L3/L4 and volumetric traffic. Drops known attackers and floods before conntrack or a socket is involved.")}
      </p>

      {!c.enforce && (
        <div className="banner warn">
          <p>
            <strong>Dry-Run.</strong> {t("The filter only counts what it would drop and drops nothing. Watch the")} <em>would-drop</em>{t("values against real traffic before enforcing.")}
          </p>
        </div>
      )}

      <section>
        <div className="tiles">
          <Tile label="Filter" value={c.enforce ? t("Dropping") : "Dry-Run"} tone={c.enforce ? "ok" : "warn"} />
          <Tile label={t("Passed")} value={humanNumber(s.pktsPassed)} />
          <Tile label={t("Dropped")} value={humanNumber(s.pktsDropped)} />
          <Tile label="Would-drop" value={humanNumber(s.wouldDrop)} sub={t("relevant in dry-run")} />
          <Tile label={t("Blocklist hits")} value={humanNumber(s.blocklistHit)} />
          <Tile label={t("SYN-limited")} value={humanNumber(s.synRate)} />
          <Tile label={t("RakNet invalid")} value={humanNumber(s.raknetInvalid)} />
          <Tile label="IPv4 / IPv6" value={`${humanNumber(s.ipv4)} / ${humanNumber(s.ipv6)}`} />
        </div>
      </section>

      <section>
        <h2>{t("Configuration")}</h2>
        {!editable && <p className="muted">{t("Read-only access — changes require the “editor” role.")}</p>}

        <div className="card">
          <div className="spread" style={{ marginBottom: 16 }}>
            <div>
              <strong>{t("Enforce (dry-run off)")}</strong>
              <div className="muted" style={{ fontSize: 12 }}>
                {t("Enforcing means the filter actually drops traffic. Check the numbers first.")}
              </div>
            </div>
            <label className="toggle">
              <input
                type="checkbox"
                checked={c.enforce}
                disabled={!editable || saving}
                onChange={(e) => patch({ enforce: e.target.checked })}
              />
              <span className="track" />
            </label>
          </div>

          <div className="row" style={{ gap: 20, alignItems: "flex-start" }}>
            <div style={{ minWidth: 180 }}>
              <label>{t("SYN rate (per source/s)")}</label>
              <input
                className="mono"
                type="number"
                defaultValue={c.synRate}
                disabled={!editable}
                onBlur={(e) => patch({ synRate: Number(e.target.value) })}
              />
            </div>
            <div style={{ minWidth: 180 }}>
              <label>{t("SYN burst")}</label>
              <input
                className="mono"
                type="number"
                defaultValue={c.synBurst}
                disabled={!editable}
                onBlur={(e) => patch({ synBurst: Number(e.target.value) })}
              />
            </div>
            <div style={{ minWidth: 180 }}>
              <label>{t("UDP rate (per source/s)")}</label>
              <input
                className="mono"
                type="number"
                defaultValue={c.udpRate}
                disabled={!editable}
                onBlur={(e) => patch({ udpRate: Number(e.target.value) })}
              />
            </div>
            <div style={{ minWidth: 180 }}>
              <label>{t("UDP burst")}</label>
              <input
                className="mono"
                type="number"
                defaultValue={c.udpBurst}
                disabled={!editable}
                onBlur={(e) => patch({ udpBurst: Number(e.target.value) })}
              />
            </div>
          </div>
          <div className="form-error">{msg}</div>
        </div>
      </section>
    </>
  );
}
