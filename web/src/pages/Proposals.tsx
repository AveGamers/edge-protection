import { useState } from "react";
import { proposals, Proposal } from "../api";
import { usePolling, Spinner, ErrorBanner, Pill, humanNumber } from "../lib";
import { useAuth, can } from "../auth";
import { useModal } from "../components/Modal";
import { useT, T } from "../i18n";

function statePill(s: Proposal["state"], t: T) {
  switch (s) {
    case "pending":
      return <Pill kind="warn">{t("pending")}</Pill>;
    case "applied":
      return <Pill kind="crit">{t("blocked")}</Pill>;
    case "rejected":
      return <Pill kind="idle">{t("rejected")}</Pill>;
    case "rolled_back":
      return <Pill kind="idle">{t("rolled back")}</Pill>;
    case "expired":
      return <Pill kind="idle">{t("expired")}</Pill>;
  }
}

function sevPill(sev: Proposal["severity"], t: T) {
  const kind = sev === "critical" ? "crit" : sev === "warning" ? "warn" : "accent";
  const label = sev === "critical" ? t("critical") : sev === "warning" ? t("suspicious") : "info";
  return <Pill kind={kind}>{label}</Pill>;
}

export function Proposals() {
  const t = useT();
  const { me } = useAuth();
  const modal = useModal();
  const editable = can(me?.role, "editor");
  const { data, error, loading, reload } = usePolling(() => proposals.list(), 12000);
  const [busy, setBusy] = useState<string>("");
  const [msg, setMsg] = useState("");

  async function act(fn: () => Promise<unknown>, id: string) {
    setBusy(id);
    setMsg("");
    try {
      await fn();
      await reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy("");
    }
  }

  const list = data ?? [];
  const pending = list.filter((p) => p.state === "pending");
  const rest = list.filter((p) => p.state !== "pending");

  return (
    <>
      <h1>{t("Proposals")}</h1>
      <p className="lede">
        {t("Rule candidates from traffic analysis. Each proposal is a small, reversible action with its evidence. Nothing takes effect until you approve it —")} <strong>{t("Block")}</strong> {t("writes the prefix to the kernel filter,")}
        <strong> {t("Roll back")}</strong> {t("removes it again.")}
      </p>

      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}
      {msg && <ErrorBanner error={msg} />}

      {data && (
        <>
          <section>
            <h2>{t("Pending")} ({pending.length})</h2>
            {pending.length === 0 ? (
              <p className="muted">{t("No pending proposals. The analysis currently reports nothing actionable.")}</p>
            ) : (
              pending.map((p) => (
                <ProposalCard key={p.id} p={p} editable={editable} busy={busy === p.id}
                  onApprove={() => act(() => proposals.approve(p.id), p.id)}
                  onReject={async () => { const note = await modal.prompt({ title: t("Reject proposal"), label: t("Reason (optional)") }); if (note === null) return; act(() => proposals.reject(p.id, note || undefined), p.id); }}
                  onRollback={() => act(() => proposals.rollback(p.id), p.id)} />
              ))
            )}
          </section>

          <section>
            <h2>{t("History")}</h2>
            {rest.length === 0 ? (
              <p className="muted">{t("No decided proposals yet.")}</p>
            ) : (
              <div className="card scroll-x">
                <table>
                  <thead>
                    <tr>
                      <th>Status</th>
                      <th>{t("Prefix")}</th>
                      <th>{t("Type")}</th>
                      <th>{t("Description")}</th>
                      <th>{t("Decided by")}</th>
                      {editable && <th></th>}
                    </tr>
                  </thead>
                  <tbody>
                    {rest.map((p) => (
                      <tr key={p.id}>
                        <td>{statePill(p.state, t)}</td>
                        <td className="mono">{p.prefix}</td>
                        <td className="mono">{p.kind}</td>
                        <td>{p.summary}</td>
                        <td className="muted">{p.decidedBy || "—"}{p.note ? ` — ${p.note}` : ""}</td>
                        {editable && (
                          <td className="num">
                            {p.state === "applied" && (
                              <button className="btn sm" disabled={busy === p.id} onClick={() => act(() => proposals.rollback(p.id), p.id)}>
                                {t("Roll back")}
                              </button>
                            )}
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
      )}
    </>
  );
}

function ProposalCard({
  p, editable, busy, onApprove, onReject, onRollback,
}: {
  p: Proposal;
  editable: boolean;
  busy: boolean;
  onApprove: () => void;
  onReject: () => void;
  onRollback: () => void;
}) {
  const t = useT();
  const ev = Object.entries(p.evidence).map(([k, v]) => `${k}=${typeof v === "number" ? humanNumber(v) : String(v)}`);
  return (
    <div className="card" style={{ marginBottom: 12 }}>
      <div className="spread" style={{ marginBottom: 8 }}>
        <div className="row" style={{ gap: 8 }}>
          {sevPill(p.severity, t)}
          {statePill(p.state, t)}
          <span className="mono">{p.prefix}</span>
        </div>
        <span className="muted mono" style={{ fontSize: 12 }}>
          {t("{n}× seen", { n: p.seen })} · TTL {p.ttl}
        </span>
      </div>
      <p style={{ margin: "4px 0" }}>{p.summary}</p>
      <p className="mono muted" style={{ fontSize: 12, marginBottom: 12 }}>{ev.join("  ·  ")}</p>
      {editable ? (
        <div className="row">
          <button className="btn danger" disabled={busy} onClick={onApprove}>{t("Block")}</button>
          <button className="btn" disabled={busy} onClick={onReject}>{t("Reject")}</button>
          {p.state === "applied" && <button className="btn sm" disabled={busy} onClick={onRollback}>{t("Roll back")}</button>}
        </div>
      ) : (
        <p className="muted" style={{ fontSize: 12 }}>{t("Only editors can approve proposals.")}</p>
      )}
    </div>
  );
}
