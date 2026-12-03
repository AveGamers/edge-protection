import { ChangeEvent, FormEvent, useEffect, useRef, useState } from "react";
import { branding as brandingApi } from "../api";
import { DEFAULT_NAME, useBranding } from "../branding";
import { useT } from "../i18n";

const DEFAULT_ACCENT = "#2563eb";

export function Appearance() {
  const t = useT();
  const { b, loaded, set } = useBranding();
  const [name, setName] = useState(b.name);
  const [accent, setAccent] = useState(b.accent);
  const [loginText, setLoginText] = useState(b.loginText);
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);

  // The provider loads asynchronously: take its values once, then never
  // overwrite what the admin is typing. The form stays disabled until then.
  const filled = useRef(false);
  useEffect(() => {
    if (!loaded || filled.current) return;
    filled.current = true;
    setName(b.name);
    setAccent(b.accent);
    setLoginText(b.loginText);
  }, [loaded, b.name, b.accent, b.loginText]);

  async function run(fn: () => Promise<void>, done: string) {
    setBusy(true);
    setMsg("");
    try {
      await fn();
      setOk(true);
      setMsg(done);
    } catch (err) {
      setOk(false);
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  const save = (e: FormEvent) => {
    e.preventDefault();
    run(async () => set(await brandingApi.set({ name, accent, loginText })), t("Saved."));
  };

  const upload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (file) run(async () => set(await brandingApi.setLogo(file)), t("Logo saved."));
  };

  return (
    <>
      <h1>{t("Appearance")}</h1>
      <p className="lede">{t("Name, colour and logo of this dashboard. The logo is also used as the browser icon.")}</p>

      <section>
        <div className="card" style={{ maxWidth: 560 }}>
          <form onSubmit={save}>
            <fieldset disabled={!loaded || busy} style={{ border: 0, padding: 0, margin: 0 }}>
            <div className="field">
              <label htmlFor="b-name">{t("Name")}</label>
              <input id="b-name" value={name} maxLength={40} placeholder={DEFAULT_NAME} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="b-accent">{t("Accent colour")}</label>
              <div className="row">
                <input
                  id="b-accent"
                  type="color"
                  value={accent || DEFAULT_ACCENT}
                  onChange={(e) => setAccent(e.target.value)}
                  style={{ width: 48, padding: 2 }}
                />
                <input
                  className="mono"
                  value={accent}
                  placeholder={DEFAULT_ACCENT}
                  onChange={(e) => setAccent(e.target.value.trim())}
                  aria-label={t("Accent colour")}
                  style={{ width: 120 }}
                />
                {accent && (
                  <button type="button" className="btn" onClick={() => setAccent("")}>
                    {t("Default")}
                  </button>
                )}
              </div>
            </div>
            <div className="field">
              <label htmlFor="b-login">{t("Text on the sign-in page")}</label>
              <textarea id="b-login" rows={3} maxLength={300} value={loginText} onChange={(e) => setLoginText(e.target.value)} />
            </div>
            <div className="row">
              <button className="btn primary" type="submit">
                {t("Save")}
              </button>
            </div>
            </fieldset>
          </form>

          <hr style={{ border: 0, borderTop: "1px solid var(--border)", margin: "20px 0" }} />

          <div className="field">
            <label htmlFor="b-logo">{t("Logo")}</label>
            <div className="row" style={{ alignItems: "center", flexWrap: "nowrap" }}>
              {b.logo ? (
                <img src={b.logo} alt="" style={{ width: 40, height: 40, objectFit: "contain", borderRadius: 6, background: "var(--bg-inset)" }} />
              ) : (
                <span className="muted">{t("No logo, the default mark is used.")}</span>
              )}
              <input id="b-logo" type="file" accept="image/png,image/jpeg,image/webp,image/x-icon,.ico" onChange={upload} disabled={busy || !loaded} style={{ flex: "1 1 200px", width: "auto" }} />
              {b.logo && (
                <button type="button" className="btn danger" disabled={busy} onClick={() => run(async () => set(await brandingApi.clearLogo()), t("Logo removed."))}>
                  {t("Remove")}
                </button>
              )}
            </div>
            <p className="muted" style={{ fontSize: 12, marginTop: 6 }}>
              {t("PNG, JPEG, WebP or ICO, at most 256 KiB. Square images work best.")}
            </p>
          </div>

          <div className="form-error" style={{ color: ok ? "var(--ok)" : "var(--crit)" }}>
            {msg}
          </div>
        </div>
      </section>
    </>
  );
}
