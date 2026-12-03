import { audit } from "../api";
import { usePolling, Spinner, ErrorBanner, Pill } from "../lib";
import { useT } from "../i18n";

function outcomePill(o: string) {
  if (o === "ok") return <Pill kind="ok">ok</Pill>;
  if (o === "denied") return <Pill kind="warn">denied</Pill>;
  return <Pill kind="crit">{o}</Pill>;
}

export function Audit() {
  const t = useT();
  const { data, error, loading } = usePolling(() => audit.recent(200), 20000);

  return (
    <>
      <h1>{t("Audit log")}</h1>
      <p className="lede">
        {t("Who changed what, and when. Every write action and every sign-in is recorded here.")}
      </p>

      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}
      {data && data.length === 0 && <p className="muted">{t("No entries yet.")}</p>}

      {data && data.length > 0 && (
        <div className="card scroll-x">
          <table>
            <thead>
              <tr>
                <th>{t("Time")}</th>
                <th>{t("User")}</th>
                <th>{t("Action")}</th>
                <th>{t("Outcome")}</th>
                <th>{t("Target / detail")}</th>
                <th>{t("From")}</th>
              </tr>
            </thead>
            <tbody>
              {data.map((e, i) => (
                <tr key={i}>
                  <td className="mono muted" style={{ fontSize: 12 }}>
                    {new Date(e.time).toLocaleString()}
                  </td>
                  <td>{e.user || "—"}</td>
                  <td className="mono">{e.action}</td>
                  <td>{outcomePill(e.outcome)}</td>
                  <td className="muted">
                    {e.target && <span className="mono">{e.target} </span>}
                    {e.detail}
                  </td>
                  <td className="mono muted" style={{ fontSize: 12 }}>
                    {e.from ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
