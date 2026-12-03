import { TLSConfig } from "../api";
import { useT } from "../i18n";

// TlsSelect picks how a hostname gets its certificate. A null list means the
// accounts could not be loaded (not an admin), so the name is typed instead.
export function TlsSelect({ value, onChange, dns, certs, disabled, automatic }: {
  value: TLSConfig; onChange: (v: TLSConfig) => void;
  dns: string[] | null; certs: string[] | null; disabled?: boolean; automatic?: boolean;
}) {
  const t = useT();
  const name = (key: "dns" | "certificate", list: string[] | null) =>
    list ? (
      <select className="mono" value={value[key] ?? ""} disabled={disabled} onChange={(e) => onChange({ ...value, [key]: e.target.value })}>
        <option value="">—</option>
        {list.map((n) => <option key={n} value={n}>{n}</option>)}
      </select>
    ) : (
      <input className="mono" value={value[key] ?? ""} disabled={disabled} onChange={(e) => onChange({ ...value, [key]: e.target.value })} />
    );
  return (
    <div className="form-grid">
      <div className="field">
        <label>{t("Certificate")}</label>
        <select value={value.mode} disabled={disabled} onChange={(e) => onChange({ mode: e.target.value as TLSConfig["mode"] })}>
          {automatic !== false && <option value="">{t("Automatic (ACME)")}</option>}
          <option value="dns">{t("DNS challenge")}</option>
          <option value="certificate">{t("Uploaded certificate")}</option>
          <option value="internal">{t("Internal CA")}</option>
        </select>
      </div>
      {value.mode === "dns" && <div className="field"><label>{t("DNS account")}</label>{name("dns", dns)}</div>}
      {value.mode === "certificate" && <div className="field"><label>{t("Uploaded certificate")}</label>{name("certificate", certs)}</div>}
    </div>
  );
}
