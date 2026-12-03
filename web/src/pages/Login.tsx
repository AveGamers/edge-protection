import { FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { useAuth } from "../auth";
import { oidc, OIDCStatus } from "../api";
import { useT, LangSwitch } from "../i18n";
import { BrandMark, DEFAULT_NAME, useBranding } from "../branding";

export function Login() {
  const t = useT();
  const { login } = useAuth();
  const { b: brand } = useBranding();
  const nav = useNavigate();
  const params = new URLSearchParams(window.location.search);
  // One-time marker from the password-change screen; the URL alone cannot claim it.
  const [passwordSet] = useState(() => {
    try {
      const v = sessionStorage.getItem("passwordSet") === "1";
      sessionStorage.removeItem("passwordSet");
      return v;
    } catch { return false; }
  });
  const [username, setUsername] = useState(() => params.get("user") ?? "");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTOTP, setNeedTOTP] = useState(false);
  const [error, setError] = useState(() => {
    // The OIDC callback redirects here with ?error=… on a failed federated login.
    const p = new URLSearchParams(window.location.search).get("error");
    return p ? decodeURIComponent(p) : "";
  });
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<OIDCStatus | null>(null);

  useEffect(() => {
    oidc.status().then(setSso).catch(() => setSso(null));
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const res = await login(username, password, needTOTP ? totp : undefined);
      if (res.needTOTP) {
        setNeedTOTP(true);
        setBusy(false);
        return;
      }
      nav("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Sign-in failed"));
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand">
          <BrandMark />
          {brand.name || DEFAULT_NAME}
        </div>
        {brand.loginText && <p className="login-text">{brand.loginText}</p>}
        {passwordSet && (
          <div className="notice ok" role="status">
            <div className="notice-title">{t("Password set. Sign in with your new password.")}</div>
          </div>
        )}

        <div className="field">
          <label htmlFor="u">{t("Username")}</label>
          <input
            id="u"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoFocus={!username}
            autoComplete="username"
            disabled={needTOTP}
          />
        </div>
        <div className="field">
          <label htmlFor="p">{t("Password")}</label>
          <input
            id="p"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus={!!username}
            autoComplete="current-password"
            disabled={needTOTP}
          />
        </div>

        {needTOTP && (
          <div className="field">
            <label htmlFor="t">{t("Two-factor code")}</label>
            <input
              id="t"
              className="mono"
              value={totp}
              onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 6))}
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="000000"
              autoFocus
            />
          </div>
        )}

        <button className="btn primary" type="submit" disabled={busy} style={{ width: "100%", justifyContent: "center" }}>
          {busy ? "…" : needTOTP ? t("Verify") : t("Sign in")}
        </button>

        {sso?.enabled && !needTOTP && (
          <>
            <div className="login-or"><span>{t("or")}</span></div>
            <a className="btn" href={sso.loginURL} style={{ width: "100%", justifyContent: "center" }}>
              {sso.buttonLabel || "Single Sign-On"}
            </a>
          </>
        )}

        <div className="form-error">{error}</div>
        <div style={{ display: "flex", justifyContent: "center", marginTop: 12 }}>
          <LangSwitch />
        </div>
      </form>
    </div>
  );
}
