import { FormEvent, useEffect, useState } from "react";
import { oidc, OIDCConfig, RoleMapping, Role } from "../api";
import { Spinner, ErrorBanner, Pill } from "../lib";
import { useT } from "../i18n";

const roles: Role[] = ["viewer", "editor", "admin"];
const emptyCfg: OIDCConfig = {
  enabled: false, issuer: "", clientID: "", redirectURL: "", buttonLabel: "",
  groupsClaim: "groups", usernameClaim: "", defaultRole: "viewer", autoProvision: true, roleMappings: [],
};

export function OIDCSettings() {
  const t = useT();
  const [cfg, setCfg] = useState<OIDCConfig | null>(null);
  const [secretSet, setSecretSet] = useState(false);
  const [providerError, setProviderError] = useState("");
  const [secret, setSecret] = useState("");
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    oidc.get().then((r) => {
      const c = { ...emptyCfg, ...r.config };
      if (!c.redirectURL) c.redirectURL = `${window.location.origin}/api/auth/oidc/callback`;
      if (!c.roleMappings) c.roleMappings = [];
      setCfg(c); setSecretSet(r.secretSet); setProviderError(r.providerError || "");
    }).catch((e) => setMsg(e instanceof Error ? e.message : t("Error")));
  }, []);

  function set<K extends keyof OIDCConfig>(k: K, v: OIDCConfig[K]) {
    setCfg((c) => (c ? { ...c, [k]: v } : c));
  }
  function setMapping(i: number, patch: Partial<RoleMapping>) {
    setCfg((c) => c ? { ...c, roleMappings: (c.roleMappings || []).map((m, j) => j === i ? { ...m, ...patch } : m) } : c);
  }
  function addMapping() {
    setCfg((c) => c ? { ...c, roleMappings: [...(c.roleMappings || []), { group: "", role: "viewer" }] } : c);
  }
  function removeMapping(i: number) {
    setCfg((c) => c ? { ...c, roleMappings: (c.roleMappings || []).filter((_, j) => j !== i) } : c);
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    if (!cfg) return;
    setMsg(""); setOk(""); setBusy(true);
    try {
      const body: OIDCConfig = { ...cfg, roleMappings: (cfg.roleMappings || []).filter((m) => m.group.trim() !== "") };
      if (secret) body.clientSecret = secret;
      await oidc.set(body);
      setOk(t("Saved. Provider reachable."));
      setSecret(""); setProviderError("");
      const r = await oidc.get();
      setSecretSet(r.secretSet);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  if (!cfg) return <><h1>Single Sign-On (OIDC)</h1>{msg ? <ErrorBanner error={msg} /> : <Spinner />}</>;

  return (
    <>
      <h1>Single Sign-On (OIDC) {cfg.enabled ? <Pill kind="ok">{t("active")}</Pill> : <Pill kind="idle">{t("off")}</Pill>}</h1>
      <p className="lede">
        {t("Sign in via PocketID, Authentik or any other OIDC provider —")} <strong>{t("in addition")}</strong> {t("to local sign-in. Roles come from a claim of your provider; you define the mapping freely below.")}
      </p>

      {providerError && <ErrorBanner error={t("Provider unreachable: {error}", { error: providerError })} />}
      {msg && <ErrorBanner error={msg} />}
      {ok && <div className="banner ok"><p style={{ margin: 0 }}>{ok}</p></div>}

      <form className="card" onSubmit={save} style={{ maxWidth: 640 }}>
        <label className="row" style={{ gap: 8, cursor: "pointer" }}>
          <input type="checkbox" checked={cfg.enabled} onChange={(e) => set("enabled", e.target.checked)} />
          <span>{t("Enable OIDC sign-in")}</span>
        </label>

        <Field label={t("Issuer URL")} hint={t("Base URL of the provider (discovery at /.well-known/openid-configuration)")}>
          <input className="mono" value={cfg.issuer} onChange={(e) => set("issuer", e.target.value)} placeholder="https://id.example.com" />
        </Field>
        <Field label={t("Client ID")}>
          <input className="mono" value={cfg.clientID} onChange={(e) => set("clientID", e.target.value)} placeholder="edge-protection" />
        </Field>
        <Field label={t("Client secret")} hint={secretSet ? t("A secret is set. Leave empty to keep it.") : t("Stored only, never shown again.")}>
          <input className="mono" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={secretSet ? t("•••••••• (set)") : ""} autoComplete="new-password" />
        </Field>
        <Field label={t("Redirect URL")} hint={t("Enter this exact URL at the provider as the callback / redirect URI.")}>
          <input className="mono" value={cfg.redirectURL} onChange={(e) => set("redirectURL", e.target.value)} />
        </Field>
        <Field label={t("Button text")}>
          <input value={cfg.buttonLabel} onChange={(e) => set("buttonLabel", e.target.value)} placeholder={t("Sign in with Authentik")} />
        </Field>

        <div className="row" style={{ gap: 12 }}>
          <Field label={t("Groups claim")} hint={t("Claim containing the groups")}>
            <input className="mono" value={cfg.groupsClaim} onChange={(e) => set("groupsClaim", e.target.value)} placeholder="groups" />
          </Field>
          <Field label={t("Username claim")} hint={t("empty = preferred_username")}>
            <input className="mono" value={cfg.usernameClaim} onChange={(e) => set("usernameClaim", e.target.value)} placeholder="preferred_username" />
          </Field>
        </div>

        <h2 style={{ fontSize: 15, marginTop: 20 }}>{t("Role mapping")}</h2>
        <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
          {t("Group name from your provider → edge role. If more than one matches, the highest wins.")}
        </p>
        <div className="card scroll-x" style={{ marginBottom: 12 }}>
          <table>
            <thead><tr><th>{t("Group (in provider)")}</th><th>{t("Role")}</th><th></th></tr></thead>
            <tbody>
              {(cfg.roleMappings || []).map((m, i) => (
                <tr key={i}>
                  <td><input className="mono" value={m.group} onChange={(e) => setMapping(i, { group: e.target.value })} placeholder="edge-admins" /></td>
                  <td>
                    <select className="mono" value={m.role} onChange={(e) => setMapping(i, { role: e.target.value as Role })}>
                      {roles.map((r) => <option key={r} value={r}>{r}</option>)}
                    </select>
                  </td>
                  <td className="num"><button type="button" className="btn danger sm" onClick={() => removeMapping(i)}>{t("Remove")}</button></td>
                </tr>
              ))}
              {(cfg.roleMappings || []).length === 0 && <tr><td colSpan={3} className="muted">{t("No mapping yet.")}</td></tr>}
            </tbody>
          </table>
        </div>
        <button type="button" className="btn sm" onClick={addMapping}>{t("Add mapping")}</button>

        <div className="row" style={{ gap: 12, marginTop: 16 }}>
          <Field label={t("Default role")} hint={t("for users without a matching group")}>
            <select className="mono" value={cfg.defaultRole || ""} onChange={(e) => set("defaultRole", e.target.value as Role | "")}>
              <option value="">{t("— no access —")}</option>
              {roles.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <div style={{ flex: 1 }}>
            <label className="row" style={{ gap: 8, cursor: "pointer", marginTop: 24 }}>
              <input type="checkbox" checked={!!cfg.autoProvision} onChange={(e) => set("autoProvision", e.target.checked)} />
              <span>{t("Create accounts automatically")}</span>
            </label>
          </div>
        </div>

        <div className="row" style={{ marginTop: 18 }}>
          <button className="btn primary" type="submit" disabled={busy}>{busy ? "…" : t("Save")}</button>
        </div>
      </form>
    </>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="field" style={{ flex: 1 }}>
      <label>{label}</label>
      {children}
      {hint && <p className="muted" style={{ fontSize: 11, margin: "3px 0 0" }}>{hint}</p>}
    </div>
  );
}
