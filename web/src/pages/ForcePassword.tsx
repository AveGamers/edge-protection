import { FormEvent, useState } from "react";
import { auth } from "../api";
import { useAuth } from "../auth";
import { useT } from "../i18n";

// ForcePassword blocks the whole app when the account is flagged
// mustChangePassword — the seeded admin's one-time password. There is no way
// past it but to set a real password, which then signs the user out to log in
// fresh. This is what the first login should have prompted; it lives here so it
// cannot be skipped by navigating elsewhere.
export function ForcePassword() {
  const t = useT();
  const { me } = useAuth();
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
      // The server ended all sessions, so a full reload lands on the login
      // screen; clearing the client state first would redirect without the hint.
      try { sessionStorage.setItem("passwordSet", "1"); } catch { /* storage unavailable */ }
      window.location.href = `/login?user=${encodeURIComponent(me?.username ?? "")}`;
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand">
          <span className="brand-mark" />
          {t("Set a password")}
        </div>
        <p style={{ fontSize: 13 }}>
          {t("This is your first sign-in. Set your own password before continuing.")}
        </p>
        <div className="field">
          <label>{t("Current (one-time) password")}</label>
          <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" autoFocus />
        </div>
        <div className="field">
          <label>{t("New password")}</label>
          <input type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" />
        </div>
        <div className="field">
          <label>{t("Confirm new password")}</label>
          <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" />
        </div>
        <button className="btn primary" type="submit" disabled={busy} style={{ width: "100%", justifyContent: "center" }}>
          {busy ? "…" : t("Set password and sign in again")}
        </button>
        <div className="form-error">{msg}</div>
      </form>
    </div>
  );
}
