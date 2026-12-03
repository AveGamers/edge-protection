import { FormEvent, useEffect, useState } from "react";
import { web, WebState, WebCertificate, TLSConfig } from "../api";
import { useAsync, Spinner, ErrorBanner, PageHeader, Notice, StatusBadge } from "../lib";
import { useModal } from "../components/Modal";
import { TlsSelect } from "../components/TlsSelect";
import { useT } from "../i18n";

const CA_LABELS: Record<string, string> = {
  letsencrypt: "Let's Encrypt",
  "letsencrypt-staging": "Let's Encrypt (staging)",
  zerossl: "ZeroSSL",
  google: "Google Trust Services",
  buypass: "Buypass",
};
const DAY = 86400000;

interface DNSRow { name: string; provider: string; isNew: boolean }
interface Form {
  domain: string; tls: TLSConfig;
  email: string; ca: string; directory: string; eabKeyId: string; eabMac: string; eabClear: boolean;
  dns: DNSRow[]; vals: Record<string, Record<string, string>>;
}

function toForm(s: WebState): Form {
  return {
    domain: s.domain ?? "", tls: s.tls ?? { mode: "" },
    email: s.acme.email ?? "", ca: s.acme.ca ?? "", directory: s.acme.directory ?? "", eabKeyId: s.acme.eabKeyId ?? "",
    eabMac: "", eabClear: false,
    dns: (s.dns ?? []).map((d) => ({ ...d, isNew: false })),
    vals: Object.fromEntries((s.dns ?? []).map((d) => [d.name, { ...(s.dnsValues?.[d.name] ?? {}) }])),
  };
}

export function WebSettings() {
  const t = useT();
  const { data, error, loading, reload } = useAsync(() => web.get());
  const [form, setForm] = useState<Form | null>(null);
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (data) setForm(toForm(data)); }, [data]);

  if (loading && !form) return <><PageHeader title={t("Domain & certificates")} /><Spinner /></>;
  if (error) return <><PageHeader title={t("Domain & certificates")} /><ErrorBanner error={error} /></>;
  if (!form || !data) return null;

  const set = (p: Partial<Form>) => { setForm({ ...form, ...p }); setOk(""); };
  const providers = Object.keys(data.providers ?? {}).sort();
  const certs = data.certificates ?? [];

  async function save(e: FormEvent) {
    e.preventDefault();
    setMsg(""); setOk("");
    const f = form!;
    const dnsValues: Record<string, Record<string, string | null>> = {};
    for (const d of f.dns) {
      const out: Record<string, string | null> = {};
      for (const fld of data!.providers[d.provider] ?? []) {
        const v = f.vals[d.name]?.[fld.key] ?? "";
        out[fld.key] = fld.secret ? (v === "" ? null : v) : v;
      }
      dnsValues[d.name] = out;
    }
    setBusy(true);
    try {
      const next = await web.save({
        settings: {
          domain: f.domain.trim() || undefined,
          tls: f.domain.trim() ? f.tls : { mode: "" },
          acme: { email: f.email.trim() || undefined, ca: f.ca || undefined, directory: f.ca === "custom" ? f.directory.trim() : undefined, eabKeyId: f.eabKeyId.trim() || undefined },
          dns: f.dns.map(({ name, provider }) => ({ name: name.trim(), provider })),
        },
        eabMacKey: f.eabClear ? "" : f.eabMac === "" ? null : f.eabMac,
        dnsValues,
      });
      setForm(toForm(next));
      await reload();
      setOk(t("Saved and applied to the web proxy."));
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  const setDns = (i: number, p: Partial<DNSRow>) => set({ dns: form.dns.map((d, j) => (j === i ? { ...d, ...p } : d)) });
  const setVal = (name: string, key: string, v: string) => set({ vals: { ...form.vals, [name]: { ...form.vals[name], [key]: v } } });

  return (
    <>
      <PageHeader
        title={t("Domain & certificates")}
        lede={t("The hostname of this dashboard and the certificates the web proxy uses. Saving applies the change to the web proxy immediately; if it refuses the configuration, the previous one stays.")}
      />
      {msg && <Notice tone="crit" title={msg} />}
      {ok && <Notice tone="ok" title={ok} />}

      <form onSubmit={save}>
        <section>
          <h2>{t("Dashboard")}</h2>
          <div className="field">
            <label htmlFor="w-domain">{t("Domain")}</label>
            <input id="w-domain" className="mono" value={form.domain} onChange={(e) => set({ domain: e.target.value })} placeholder="edge.example.net" />
            <div className="hint">{t("The dashboard is always also reachable at https://<server IP> with an internal certificate, so a domain that does not resolve yet never locks you out.")}</div>
          </div>
          {form.domain.trim() && <TlsSelect value={form.tls} onChange={(tls) => set({ tls })} dns={form.dns.filter((d) => !d.isNew).map((d) => d.name)} certs={certs.map((c) => c.name)} />}
        </section>

        <section>
          <h2>{t("ACME account")}</h2>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="w-email">{t("Email")}</label>
              <input id="w-email" type="email" value={form.email} onChange={(e) => set({ email: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="w-ca">{t("Certificate authority")}</label>
              <select id="w-ca" value={form.ca} onChange={(e) => set({ ca: e.target.value })}>
                <option value="">{t("Let's Encrypt (ZeroSSL fallback)")}</option>
                {data.cas.map((c) => <option key={c} value={c}>{CA_LABELS[c] ?? c}</option>)}
                <option value="custom">{t("Custom ACME server")}</option>
              </select>
            </div>
          </div>
          {form.ca === "custom" && (
            <div className="field">
              <label htmlFor="w-dir">{t("ACME directory URL")}</label>
              <input id="w-dir" className="mono" value={form.directory} onChange={(e) => set({ directory: e.target.value })} placeholder="https://acme.example.net/directory" />
            </div>
          )}
          <div className="form-grid">
            <div className="field">
              <label htmlFor="w-eabid">{t("EAB key ID")}</label>
              <input id="w-eabid" className="mono" value={form.eabKeyId} onChange={(e) => set({ eabKeyId: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="w-eabmac">{t("EAB HMAC key")}</label>
              <input id="w-eabmac" type="password" autoComplete="new-password" className="mono" value={form.eabMac} disabled={form.eabClear}
                placeholder={data.eabMacKeySet && !form.eabClear ? t("stored") : ""} onChange={(e) => set({ eabMac: e.target.value })} />
              {data.eabMacKeySet && (
                <label className="hint row" style={{ gap: 6, cursor: "pointer" }}>
                  <input type="checkbox" checked={form.eabClear} style={{ width: "auto" }} onChange={(e) => set({ eabClear: e.target.checked, eabMac: "" })} />
                  <span>{t("Clear the stored key")}</span>
                </label>
              )}
              <div className="hint">{t("Only needed for CAs that require external account binding. Leave empty to keep the stored key.")}</div>
            </div>
          </div>
        </section>

        <section>
          <h2>{t("DNS accounts")}</h2>
          <p className="muted">{t("Credentials for the DNS challenge. They are needed for wildcard certificates.")}</p>
          {form.dns.map((d, i) => (
            <div className="card" key={i} style={{ marginBottom: 12 }}>
              <div className="form-grid">
                <div className="field">
                  <label>{t("Name")}</label>
                  <input className="mono" value={d.name} disabled={!d.isNew} placeholder="cf-main"
                    onChange={(e) => setDns(i, { name: e.target.value })} />
                </div>
                <div className="field">
                  <label>{t("Provider")}</label>
                  <select value={d.provider} onChange={(e) => setDns(i, { provider: e.target.value })}>
                    <option value="">—</option>
                    {providers.map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                </div>
              </div>
              <div className="form-grid">
                {(data.providers[d.provider] ?? []).map((fld) => {
                  const stored = !d.isNew && fld.secret && data.dnsSecretSet?.[d.name]?.[fld.key];
                  return (
                    <div className="field" key={fld.key}>
                      <label>{fld.key}</label>
                      <input className="mono" type={fld.secret ? "password" : "text"} autoComplete="off"
                        value={form.vals[d.name]?.[fld.key] ?? ""} placeholder={stored ? t("stored") : ""}
                        onChange={(e) => setVal(d.name, fld.key, e.target.value)} />
                    </div>
                  );
                })}
              </div>
              <button type="button" className="btn danger sm" onClick={() => set({ dns: form.dns.filter((_, j) => j !== i) })}>{t("Remove")}</button>
            </div>
          ))}
          <button type="button" className="btn" onClick={() => set({ dns: [...form.dns, { name: "", provider: "", isNew: true }] })}>{t("Add DNS account")}</button>
        </section>

        <div className="row" style={{ marginBottom: 32 }}>
          <button className="btn primary" type="submit" disabled={busy}>{busy ? t("Working…") : t("Save")}</button>
        </div>
      </form>

      <Certificates certs={certs} onChange={async (m) => { setOk(m); await reload(); }} onError={setMsg} />
    </>
  );
}

function Certificates({ certs, onChange, onError }: { certs: WebCertificate[]; onChange: (m: string) => Promise<void>; onError: (m: string) => void }) {
  const t = useT();
  const modal = useModal();
  const [name, setName] = useState("");
  const [chain, setChain] = useState("");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);

  const readFile = (set: (s: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => {
    e.target.files?.[0]?.text().then(set);
  };

  async function add(e: FormEvent) {
    e.preventDefault();
    onError(""); setBusy(true);
    try {
      await web.addCert({ name: name.trim(), chain, key });
      setName(""); setChain(""); setKey("");
      await onChange(t("Certificate uploaded."));
    } catch (err) {
      onError(err instanceof Error ? err.message : t("Error"));
    } finally { setBusy(false); }
  }

  async function remove(c: WebCertificate) {
    const go = await modal.confirm({
      title: t("Delete certificate?"),
      body: t("The certificate “{name}” is removed. Sites that still use it stop working until you pick another certificate.", { name: c.name }),
      confirmLabel: t("Delete"), danger: true,
    });
    if (!go) return;
    onError("");
    try {
      await web.delCert(c.name);
      await onChange(t("Certificate deleted."));
    } catch (err) {
      onError(err instanceof Error ? err.message : t("Error"));
    }
  }

  return (
    <section>
      <h2>{t("Certificates")}</h2>
      {certs.length === 0 ? <p className="muted">{t("No uploaded certificates yet.")}</p> : (
        <div className="list">
          {certs.map((c) => {
            const left = new Date(c.notAfter).getTime() - Date.now();
            return (
              <div className="list-row" key={c.name}>
                <div><span className="name mono">{c.name}</span><span className="sub">{(c.names ?? []).join(", ")}</span></div>
                <div>
                  {left < 0 ? <StatusBadge tone="crit">{t("expired")}</StatusBadge>
                    : <StatusBadge tone={left < 30 * DAY ? "warn" : "ok"}>{t("expires {date}", { date: new Date(c.notAfter).toLocaleDateString() })}</StatusBadge>}
                </div>
                <button className="btn danger sm" onClick={() => remove(c)}>{t("Delete")}</button>
              </div>
            );
          })}
        </div>
      )}
      <form onSubmit={add} style={{ marginTop: 16 }}>
        <h3 style={{ fontSize: 14 }}>{t("Upload a certificate")}</h3>
        <div className="field">
          <label htmlFor="c-name">{t("Name")}</label>
          <input id="c-name" className="mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="shop" />
          <div className="hint">{t("Lowercase letters, digits and hyphens.")}</div>
        </div>
        <div className="field">
          <label htmlFor="c-chain">{t("Certificate chain (PEM)")}</label>
          <textarea id="c-chain" className="mono" rows={5} value={chain} onChange={(e) => setChain(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" style={{ width: "100%", resize: "vertical", boxSizing: "border-box" }} spellCheck={false} />
          <label className="btn sm" style={{ marginTop: 6, alignSelf: "flex-start" }}>
            {t("Load from file")}
            <input type="file" hidden onChange={readFile(setChain)} />
          </label>
        </div>
        <div className="field">
          <label htmlFor="c-key">{t("Private key (PEM)")}</label>
          <textarea id="c-key" className="mono" rows={5} value={key} onChange={(e) => setKey(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" style={{ width: "100%", resize: "vertical", boxSizing: "border-box" }} spellCheck={false} />
          <label className="btn sm" style={{ marginTop: 6, alignSelf: "flex-start" }}>
            {t("Load from file")}
            <input type="file" hidden onChange={readFile(setKey)} />
          </label>
        </div>
        <button className="btn" type="submit" disabled={busy || !name || !chain || !key}>{busy ? t("Working…") : t("Upload")}</button>
      </form>
    </section>
  );
}
