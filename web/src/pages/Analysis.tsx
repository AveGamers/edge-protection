import { useState } from "react";
import { analysis, sampling, SamplingStatus, Finding, Talker } from "../api";
import { usePolling, Spinner, ErrorBanner, Pill, Tile, humanNumber, humanBytes, percent } from "../lib";
import { useAuth, can } from "../auth";
import { useT, T } from "../i18n";

function sevPill(sev: Finding["severity"], t: T) {
  const kind = sev === "critical" ? "crit" : sev === "warning" ? "warn" : "accent";
  const label = sev === "critical" ? t("critical") : sev === "warning" ? t("suspicious") : "info";
  return <Pill kind={kind}>{label}</Pill>;
}

// SamplingControls shows the current capture mode and lets an editor force a
// fine capture. While this page is open its polling already keeps the capture
// deep; the button is for holding it deep a few minutes after leaving.
function SamplingControls() {
  const t = useT();
  const { me } = useAuth();
  const editable = can(me?.role, "editor");
  const { data, reload } = usePolling<SamplingStatus>(() => sampling.status(), 10000);
  const [busy, setBusy] = useState(false);
  if (!data || data.mode === "off") return null;

  const deep = data.deep;
  async function forceDeep() {
    setBusy(true);
    try { await sampling.deep(); await reload(); } finally { setBusy(false); }
  }

  return (
    <div className="row" style={{ gap: 10, alignItems: "center" }}>
      <Pill kind={deep ? "ok" : "idle"}>
        Sampling {deep ? t("fine") : t("coarse")} · 1:{data.sampleEvery}
      </Pill>
      {editable && (
        <button className="btn sm" onClick={forceDeep} disabled={busy}
          title={t("Capture at fine resolution for 5 minutes, even without an open page")}>
          {t("Capture finer")}
        </button>
      )}
    </div>
  );
}

function EvidenceLine({ evidence }: { evidence: Record<string, unknown> }) {
  const parts = Object.entries(evidence).map(([k, v]) => `${k}=${typeof v === "number" ? humanNumber(v) : String(v)}`);
  return <span className="mono muted" style={{ fontSize: 12 }}>{parts.join("  ·  ")}</span>;
}

export function Analysis() {
  const t = useT();
  // Poll: the analyzer publishes a fresh window every ~30s, so a 10s poll keeps
  // the view close to live without hammering the endpoint. Each poll also tells
  // the sampler someone is watching, which keeps the capture fine.
  const { data, error, loading } = usePolling(() => analysis.snapshot(), 10000);

  return (
    <>
      <div className="spread">
        <h1>{t("Analysis")}</h1>
        <SamplingControls />
      </div>
      <p className="lede">
        {t("What the filter saw in the last time window — rates, suspicious sources and the findings derived from them. Every finding with a suggested action appears as a proposal under")} <strong>{t("Proposals")}</strong>,
        {t("nothing is blocked automatically.")}
      </p>

      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}

      {data && (
        <>
          <section className="tiles">
            <Tile label={t("Rate (window)")} value={humanNumber(Math.round(data.windowPps))} sub={t("packets/s")} />
            <Tile label="Baseline" value={humanNumber(Math.round(data.baselinePps))} sub={t("packets/s (rolling)")} />
            <Tile
              label={t("Drop share")}
              value={data.totalPackets > 0 ? percent(data.totalDropped / data.totalPackets, 1) : "—"}
              sub={t("{a} of {b}", { a: humanNumber(data.totalDropped), b: humanNumber(data.totalPackets) })}
              tone={data.totalPackets > 0 && data.totalDropped / data.totalPackets > 0.5 ? "warn" : undefined}
            />
            <Tile label={t("Sources tracked")} value={humanNumber(data.tracked)} sub={t("window {n}s", { n: Math.round(data.window / 1e9) })} />
          </section>

          <section>
            <h2>{t("Findings")}</h2>
            {!data.findings || data.findings.length === 0 ? (
              <p className="muted">{t("Nothing suspicious in the last window.")}</p>
            ) : (
              <div className="card scroll-x">
                <table>
                  <thead>
                    <tr>
                      <th>{t("Severity")}</th>
                      <th>{t("Type")}</th>
                      <th>{t("Description")}</th>
                      <th>{t("Evidence")}</th>
                      <th>{t("Proposal")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.findings.map((f) => (
                      <tr key={f.id}>
                        <td>{sevPill(f.severity, t)}</td>
                        <td className="mono">{f.kind}</td>
                        <td>{f.summary}</td>
                        <td><EvidenceLine evidence={f.evidence} /></td>
                        <td className="mono">
                          {f.action ? <Pill kind="warn">{f.action.type} {f.action.prefix}</Pill> : <span className="muted">—</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section>
            <h2>Top-Talker</h2>
            {!data.topTalkers || data.topTalkers.length === 0 ? (
              <p className="muted">{t("No data in the last window.")}</p>
            ) : (
              <div className="card scroll-x">
                <table>
                  <thead>
                    <tr>
                      <th>{t("Source")}</th>
                      <th className="num">{t("Packets")}</th>
                      <th className="num">{t("Dropped")}</th>
                      <th className="num">{t("Drop rate")}</th>
                      <th className="num">SYN</th>
                      <th className="num">{t("Volume")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.topTalkers.slice(0, 20).map((t: Talker) => (
                      <tr key={t.addr}>
                        <td className="mono">{t.addr}</td>
                        <td className="num mono">{humanNumber(t.packets)}</td>
                        <td className="num mono">{humanNumber(t.dropped)}</td>
                        <td className="num mono">{percent(t.dropRate, 0)}</td>
                        <td className="num mono">{humanNumber(t.syns)}</td>
                        <td className="num mono">{humanBytes(t.bytes)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </>
  );
}
