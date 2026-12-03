import { FormEvent, useState } from "react";
import { alerts } from "../api";
import { useAsync, Spinner, ErrorBanner, Pill } from "../lib";
import { useT } from "../i18n";

export function Alerts() {
  const t = useT();
  const { data, error, loading, reload } = useAsync(() => alerts.get());
  const [url, setUrl] = useState("");
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);

  async function save(e: FormEvent) {
    e.preventDefault();
    setMsg("");
    setBusy(true);
    try {
      await alerts.set(url.trim());
      setUrl("");
      await reload();
      setOk(true);
      setMsg(t("Saved and Alertmanager reloaded."));
    } catch (err) {
      setOk(false);
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  async function clear() {
    setBusy(true);
    setMsg("");
    try {
      await alerts.set("");
      await reload();
      setOk(true);
      setMsg(t("Webhook removed."));
    } catch (err) {
      setOk(false);
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>Alerts</h1>
      <p className="lede">
        {t("Notifications for critical events (filter down, backend unreachable, tunnel dead, high drop rate) are sent to a Discord webhook.")}
      </p>

      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}

      {data && (
        <section>
          <div className="card" style={{ maxWidth: 520 }}>
            <div className="spread" style={{ marginBottom: 16 }}>
              <strong>Discord-Webhook</strong>
              {data.configured ? <Pill kind="ok">{t("configured")}</Pill> : <Pill kind="idle">{t("not set")}</Pill>}
            </div>

            <form onSubmit={save}>
              <div className="field">
                <label>{t("Webhook URL")}</label>
                <input
                  className="mono"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://discord.com/api/webhooks/…"
                  autoComplete="off"
                />
              </div>
              <div className="row">
                <button className="btn primary" type="submit" disabled={busy || !url.trim()}>
                  {t("Save")}
                </button>
                {data.configured && (
                  <button className="btn danger" type="button" onClick={clear} disabled={busy}>
                    {t("Remove")}
                  </button>
                )}
              </div>
              <div className="form-error" style={{ color: ok ? "var(--ok)" : "var(--crit)" }}>
                {msg}
              </div>
            </form>

            <p className="muted" style={{ fontSize: 12, marginTop: 8, marginBottom: 0 }}>
              {t("The URL is stored and never shown again — treat it as a secret, like a password. Create one in Discord under Server Settings → Integrations → Webhooks.")}
            </p>
          </div>
        </section>
      )}
    </>
  );
}
