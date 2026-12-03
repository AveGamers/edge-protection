import { FormEvent, useState } from "react";
import { auth } from "../api";
import { useAuth } from "../auth";
import { Pill } from "../lib";
import { useT } from "../i18n";

export function Account() {
  const t = useT();
  const { me, refresh, logout } = useAuth();

  return (
    <>
      <h1>{t("Account")}</h1>
      <p className="lede">
        {t("Signed in as")} <strong>{me?.username}</strong> {t("with the role")} <span className="mono">{me?.role}</span>.
      </p>

      <ChangePassword onDone={logout} />
      <TwoFactor enrolled={!!me?.hasTOTP} onDone={refresh} />
    </>
  );
}

function ChangePassword({ onDone }: { onDone: () => void }) {
  const t = useT();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setMsg("");
    if (next !== confirm) {
      setMsg(t("The new passwords do not match."));
      return;
    }
    if (next.length < 12) {
      setMsg(t("The new password must be at least 12 characters."));
      return;
    }
    setBusy(true);
    try {
      await auth.changePassword(current, next);
      // The server ends all sessions on a password change; sign out.
      onDone();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
      setBusy(false);
    }
  }

  return (
    <section>
      <h2>{t("Change password")}</h2>
      <form className="card" onSubmit={submit} style={{ maxWidth: 420 }}>
        <div className="field">
          <label>{t("Current password")}</label>
          <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" />
        </div>
        <div className="field">
          <label>{t("New password")}</label>
          <input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" />
        </div>
        <div className="field">
          <label>{t("Confirm new password")}</label>
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" />
        </div>
        <button className="btn primary" type="submit" disabled={busy}>
          {t("Change")}
        </button>
        <div className="form-error">{msg}</div>
        <p className="muted" style={{ fontSize: 12, marginTop: 8, marginBottom: 0 }}>
          {t("After changing it you are signed out everywhere and must sign in again.")}
        </p>
      </form>
    </section>
  );
}

function TwoFactor({ enrolled, onDone }: { enrolled: boolean; onDone: () => void }) {
  const t = useT();
  const [enroll, setEnroll] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [currentCode, setCurrentCode] = useState("");
  const [password, setPassword] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function begin() {
    setMsg("");
    setBusy(true);
    try {
      const r = await auth.totpEnroll();
      setEnroll({ secret: r.secret, qr: r.qrCode });
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault();
    if (!enroll) return;
    setMsg("");
    setBusy(true);
    try {
      await auth.totpConfirm(enroll.secret, code, enrolled ? { currentCode } : { password });
      setEnroll(null);
      setCode("");
      setCurrentCode("");
      await onDone();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Code is incorrect"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <h2>
        {t("Two-factor authentication")} {enrolled ? <Pill kind="ok">{t("active")}</Pill> : <Pill kind="idle">{t("off")}</Pill>}
      </h2>
      <div className="card" style={{ maxWidth: 420 }}>
        {enrolled && !enroll && (
          <p className="muted" style={{ margin: 0 }}>
            {t("A second factor is set up. Generate a new code to replace it.")}
          </p>
        )}

        {!enroll && (
          <button className="btn" onClick={begin} disabled={busy} style={{ marginTop: enrolled ? 12 : 0 }}>
            {enrolled ? t("Set up again") : t("Set up")}
          </button>
        )}

        {enroll && (
          <form onSubmit={confirm}>
            <p style={{ marginTop: 0 }}>{t("Scan with an authenticator app, then enter the code shown.")}</p>
            <img className="qr" src={enroll.qr} alt={t("TOTP QR code")} width={200} height={200} />
            <p className="mono muted" style={{ fontSize: 12, wordBreak: "break-all" }}>
              {t("Manual:")} {enroll.secret}
            </p>
            <div className="field">
              <label>{t("6-digit code")}</label>
              <input
                className="mono"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                inputMode="numeric"
                placeholder="000000"
              />
            </div>
            {!enrolled && (
              <div className="field">
                <label htmlFor="totp-password">{t("Your password")}</label>
                <input
                  id="totp-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                />
              </div>
            )}
            {enrolled && (
              <div className="field">
                <label htmlFor="totp-current">{t("Code from your current authenticator")}</label>
                <input
                  id="totp-current"
                  className="mono"
                  value={currentCode}
                  onChange={(e) => setCurrentCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  inputMode="numeric"
                  placeholder="000000"
                />
              </div>
            )}
            <button className="btn primary" type="submit" disabled={busy || code.length !== 6 || (enrolled ? currentCode.length !== 6 : password === "")}>
              {t("Activate")}
            </button>
          </form>
        )}
        <div className="form-error">{msg}</div>
      </div>
    </section>
  );
}
