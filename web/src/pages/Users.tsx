import { FormEvent, useState } from "react";
import { users, Role } from "../api";
import { useAsync, Spinner, ErrorBanner, Pill } from "../lib";
import { useAuth } from "../auth";
import { useModal } from "../components/Modal";
import { useT } from "../i18n";

const roles: Role[] = ["viewer", "editor", "admin"];

export function Users() {
  const t = useT();
  const { me } = useAuth();
  const modal = useModal();
  const { data, error, loading, reload } = useAsync(() => users.list());
  const [msg, setMsg] = useState("");
  const [created, setCreated] = useState<{ username: string; password: string } | null>(null);
  const [busy, setBusy] = useState("");

  async function act(fn: () => Promise<unknown>, who: string) {
    setBusy(who);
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

  return (
    <>
      <h1>{t("Users")}</h1>
      <p className="lede">
        {t("Accounts for people and for machines. A")} <strong>{t("service account")}</strong> {t("with a fixed password is the way to give an AI agent access via")} <span className="mono">edge-mcp</span> {t("—")} <em>viewer</em> {t("to read,")}
        <em> editor</em> {t("to approve proposals.")}
      </p>

      {created && (
        <div className="banner ok">
          <p style={{ margin: 0 }}>
            {t("Account")} <strong>{created.username}</strong> {t("created. Password")} <span className="mono">{created.password}</span>{" "}
            {t("— shown")} <strong>{t("only now")}</strong> {t("— write it down.")}
          </p>
          <button className="btn sm" style={{ marginTop: 8 }} onClick={() => setCreated(null)}>{t("Got it")}</button>
        </div>
      )}

      <CreateUser onCreated={(u, pw) => { if (pw) setCreated({ username: u, password: pw }); reload(); }} onError={setMsg} />

      {msg && <ErrorBanner error={msg} />}
      {loading && !data && <Spinner />}
      {error && <ErrorBanner error={error} />}

      {data && (
        <section>
          <div className="card scroll-x">
            <table>
              <thead>
                <tr>
                  <th>{t("User")}</th>
                  <th>{t("Role")}</th>
                  <th>2FA</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {data.map((u) => {
                  const self = u.username === me?.username;
                  return (
                    <tr key={u.username}>
                      <td className="mono">
                        {u.username} {self && <span className="muted">{t("(you)")}</span>}
                        {u.service && <Pill kind="accent">Service</Pill>}
                        {u.oidc && <Pill kind="accent">SSO</Pill>}
                        {u.mustChangePassword && <Pill kind="warn">{t("Password change pending")}</Pill>}
                      </td>
                      <td>
                        <select
                          className="mono"
                          value={u.role}
                          disabled={self || busy === u.username}
                          onChange={(e) => act(() => users.update(u.username, { role: e.target.value as Role }), u.username)}
                        >
                          {roles.map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      </td>
                      <td>{u.hasTOTP ? <Pill kind="ok">{t("on")}</Pill> : <Pill kind="idle">{t("off")}</Pill>}</td>
                      <td>{u.disabled ? <Pill kind="crit">{t("disabled")}</Pill> : <Pill kind="ok">{t("active")}</Pill>}</td>
                      <td className="num">
                        <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                          {u.oidc && (
                            <button className="btn sm" disabled={busy === u.username}
                              title={t("Unlink the identity; the next SSO login with this name links it again")}
                              onClick={async () => { if (await modal.confirm({ title: t("Re-link {user}?", { user: u.username }), body: t("The account is unbound from its identity-provider identity and its sessions end. The next SSO login with this name binds it again."), confirmLabel: t("Re-link"), danger: true })) act(() => users.update(u.username, { oidcRelink: true }), u.username); }}>
                              {t("Re-link")}
                            </button>
                          )}
                          {!u.oidc && (
                            <button className="btn sm" disabled={busy === u.username}
                              onClick={async () => { const pw = await modal.prompt({ title: t("Password for {user}", { user: u.username }), label: t("New password (min. 12 characters)"), placeholder: "…" }); if (pw) act(() => users.update(u.username, { password: pw }), u.username); }}>
                              {t("Password")}
                            </button>
                          )}
                          <button className="btn sm" disabled={busy === u.username}
                            onClick={() => act(() => users.update(u.username, { service: !u.service }), u.username)}
                            title={u.service ? t("Mark as regular account") : t("Mark as service account (no password change)")}>
                            {u.service ? t("Not a service") : "Service"}
                          </button>
                          {!self && (
                            <button className="btn sm" disabled={busy === u.username}
                              onClick={() => act(() => users.update(u.username, { disabled: !u.disabled }), u.username)}>
                              {u.disabled ? t("Enable") : t("Disable")}
                            </button>
                          )}
                          {!self && (
                            <button className="btn danger sm" disabled={busy === u.username}
                              onClick={async () => { if (await modal.confirm({ title: t("Delete account {user}?", { user: u.username }), danger: true, confirmLabel: t("Delete") })) act(() => users.remove(u.username), u.username); }}>
                              {t("Delete")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}

function CreateUser({ onCreated, onError }: { onCreated: (u: string, pw?: string) => void; onError: (m: string) => void }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [service, setService] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    onError("");
    if (service && password.length < 12) {
      onError(t("A service account needs a fixed password of at least 12 characters."));
      return;
    }
    setBusy(true);
    try {
      const r = await users.create({
        username: username.trim(),
        role,
        password: password || undefined,
        service,
      });
      onCreated(r.user.username, r.oneTimePassword);
      setUsername(""); setPassword(""); setService(false); setRole("viewer"); setOpen(false);
    } catch (err) {
      onError(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <section>
        <button className="btn primary" onClick={() => setOpen(true)}>{t("Create user")}</button>
      </section>
    );
  }

  return (
    <section>
      <form className="card" onSubmit={submit} style={{ maxWidth: 560 }}>
        <div className="row" style={{ alignItems: "flex-end" }}>
          <div style={{ flex: 2, minWidth: 180 }}>
            <label>{t("Username")}</label>
            <input className="mono" value={username} onChange={(e) => setUsername(e.target.value)} placeholder={t("e.g. mcp-agent")} autoFocus />
          </div>
          <div style={{ flex: 1, minWidth: 120 }}>
            <label>{t("Role")}</label>
            <select className="mono" value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {roles.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
        </div>

        <label className="row" style={{ gap: 8, marginTop: 12, cursor: "pointer" }}>
          <input type="checkbox" checked={service} onChange={(e) => setService(e.target.checked)} />
          <span>{t("Service account (fixed password, no forced change — for")} <span className="mono">edge-mcp</span>)</span>
        </label>

        <div style={{ marginTop: 12 }}>
          <label>{service ? t("Password (required)") : t("Password (optional — empty = a one-time password is generated)")}</label>
          <input className="mono" type={service ? "text" : "password"} value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={service ? t("min. 12 characters") : t("leave empty for a one-time password")} autoComplete="new-password" />
        </div>

        <div className="row" style={{ marginTop: 14 }}>
          <button className="btn primary" type="submit" disabled={busy || !username.trim()}>{t("Create")}</button>
          <button className="btn" type="button" onClick={() => setOpen(false)}>{t("Cancel")}</button>
        </div>
      </form>
    </section>
  );
}
