import { useEffect, useState } from "react";
import { protection, ProtectionConfig, FeedResult, ProtectionStatus } from "../api";
import { useAsync, Spinner, ErrorBanner, Pill, humanNumber } from "../lib";
import { PostureControl } from "../components/PostureControl";
import { useT } from "../i18n";

// CrowdSecEnroll connects this instance to the CrowdSec Console with an enroll
// key (distinct from the bouncer key the feed provider uses). It is the "adopt"
// step: after enrolling, the instance appears in app.crowdsec.net to be
// validated there. The field is always shown — console enrollment cannot be
// detected locally with confidence (the online API credentials exist by default
// from the community-blocklist registration), so hiding it would be wrong.
function CrowdSecEnroll() {
  const t = useT();
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function enroll() {
    setErr(""); setMsg(""); setBusy(true);
    try {
      const r = await protection.crowdsecEnroll(key.trim());
      setMsg(r.message || t("Enrollment started — please confirm in app.crowdsec.net."));
      setKey("");
    } catch (e) { setErr(e instanceof Error ? e.message : t("Error")); }
    finally { setBusy(false); }
  }

  return (
    <div className="card" style={{ maxWidth: 680, marginBottom: 8 }}>
      <strong>{t("Set up CrowdSec")}</strong>
      <p className="muted" style={{ fontSize: 12, margin: "6px 0 10px" }}>
        {t("Just enter your")} <strong>{t("Enroll key")}</strong> {t("from app.crowdsec.net — the system sets up the rest itself: create the bouncer, wire it up, enable CrowdSec and connect the instance to the console. Then confirm the instance in the console (“adopt”). Shares alert metadata with an external service.")}
      </p>
      {err && <p className="form-error" style={{ marginTop: 0 }}>{err}</p>}
      {msg && <div className="banner ok" style={{ marginBottom: 8 }}><p style={{ margin: 0, fontSize: 13 }}>{msg}</p></div>}
      <div className="row" style={{ gap: 8, alignItems: "flex-end" }}>
        <div className="field" style={{ flex: 1, marginBottom: 0 }}>
          <label>{t("Enroll key")}</label>
          <input className="mono" value={key} placeholder={t("from app.crowdsec.net → Security Engines → Enroll")}
            onChange={(e) => setKey(e.target.value)} />
        </div>
        <button className="btn primary" onClick={enroll} disabled={busy || key.trim().length < 8}>
          {busy ? "…" : t("Enroll")}
        </button>
      </div>
    </div>
  );
}

const categoryLabel: Record<string, string> = {
  blocklist: "Blocklist",
  reputation: "Reputation",
  vpn: "VPN / Proxy / Tor",
  geo: "GeoIP",
  engine: "Engine",
};

// Each feature tab collects the providers of one or more categories, so the page
// reads as "what protection do I want" rather than a flat list of feeds.
const TABS = [
  { id: "overview", label: "Overview" },
  { id: "blocklists", label: "Blocklists" },
  { id: "vpn", label: "VPN / Proxy" },
  { id: "geoip", label: "GeoIP" },
  { id: "crowdsec", label: "CrowdSec" },
  { id: "whitelist", label: "Whitelist" },
] as const;
type TabID = (typeof TABS)[number]["id"];

function tabForCategory(cat: string): TabID {
  if (cat === "vpn") return "vpn";
  if (cat === "geo") return "geoip";
  if (cat === "engine") return "crowdsec";
  return "blocklists"; // blocklist + reputation
}

export function Protection() {
  const t = useT();
  const { data, error, loading, reload } = useAsync(() => protection.get());
  const [cfg, setCfg] = useState<ProtectionConfig | null>(null);
  const [status, setStatus] = useState<ProtectionStatus | null>(null);
  const [available, setAvailable] = useState<FeedResult[]>([]);
  const [tab, setTab] = useState<TabID>("overview");
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);
  // Raw text for the free-form fields. Parsing on every keystroke would eat the
  // separator the moment it is typed (a comma between countries, a newline
  // between whitelist entries), so these stay as text and are parsed on save.
  const [geoText, setGeoText] = useState("");
  const [cidrText, setCidrText] = useState("");
  const [userText, setUserText] = useState("");

  useEffect(() => {
    if (data) {
      setCfg({ providers: {}, whitelistCIDR: [], whitelistUsernames: [], refreshHours: 6, ...data.config });
      setAvailable(data.available || []);
      setStatus(data.status || null);
      setGeoText((data.config.geoCountries || []).join(", "));
      setCidrText((data.config.whitelistCIDR || []).join("\n"));
      setUserText((data.config.whitelistUsernames || []).join("\n"));
    }
  }, [data]);

  if (loading && !cfg) return <><h1>Protection Features</h1><Spinner /></>;
  if (error) return <><h1>Protection Features</h1><ErrorBanner error={error} /></>;
  if (!cfg) return <><h1>Protection Features</h1></>;

  const providers = cfg.providers || {};
  const statusById = new Map((status?.providers || []).map((p) => [p.providerId, p]));
  const enabledCount = (tabId: TabID) =>
    available.filter((p) => tabForCategory(p.category) === tabId && providers[p.providerId]?.enabled).length;

  function setProvider(id: string, patch: Partial<{ enabled: boolean; apiKey: string; url: string }>) {
    setCfg((c) => c ? { ...c, providers: { ...c.providers, [id]: { enabled: false, ...c.providers?.[id], ...patch } } } : c);
    setOk("");
  }
  function patchCfg(patch: Partial<ProtectionConfig>) {
    setCfg((c) => (c ? { ...c, ...patch } : c));
    setOk("");
  }

  async function save() {
    setMsg(""); setOk(""); setBusy(true);
    try {
      const toSend: ProtectionConfig = {
        ...cfg!,
        geoCountries: geoText.split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean),
        whitelistCIDR: cidrText.split("\n").map((s) => s.trim()).filter(Boolean),
        whitelistUsernames: userText.split("\n").map((s) => s.trim()).filter(Boolean),
      };
      await protection.set(toSend);
      setOk(t("Saved. Feeds are refreshed in the background."));
      await reload();
    } catch (e) { setMsg(e instanceof Error ? e.message : t("Error")); }
    finally { setBusy(false); }
  }
  async function refreshNow() {
    setMsg(""); setOk(""); setBusy(true);
    try {
      const st = await protection.refresh();
      setStatus(st);
      setOk(t("Updated: {n} prefixes blocked.", { n: humanNumber(st.totalBlocked) }));
    } catch (e) { setMsg(e instanceof Error ? e.message : t("Error")); }
    finally { setBusy(false); }
  }

  function providerCard(p: FeedResult) {
    const pc = providers[p.providerId] || { enabled: false };
    const st = statusById.get(p.providerId);
    return (
      <div className="card" key={p.providerId} style={{ maxWidth: 680, marginBottom: 8 }}>
        <div className="spread">
          <label className="row" style={{ gap: 8, cursor: "pointer" }}>
            <input type="checkbox" checked={!!pc.enabled} onChange={(e) => setProvider(p.providerId, { enabled: e.target.checked })} />
            <span><strong>{t(p.name)}</strong> <Pill kind="accent">{categoryLabel[p.category] || p.category}</Pill></span>
          </label>
          {st && (st.error
            ? <Pill kind="crit">{t("Error")}</Pill>
            : st.count !== undefined ? <span className="mono muted" style={{ fontSize: 12 }}>{humanNumber(st.count)} IPs</span> : null)}
        </div>
        {st?.error && <p className="form-error" style={{ marginTop: 6, marginBottom: 0 }}>{st.error}</p>}
        {p.providerId === "geoip" && (
          <div className="field" style={{ marginTop: 8 }}>
            <label>{t("Countries to block — ISO codes (e.g. RU, CN, KP)")}</label>
            <input className="mono" value={geoText} placeholder="RU, CN, KP"
              onChange={(e) => { setGeoText(e.target.value); setOk(""); }} />
          </div>
        )}
        {p.needsKey && p.providerId !== "crowdsec" && (
          <div className="field" style={{ marginTop: 8 }}>
            <label>{t("API key")}{pc.hasKey ? " " + t("(stored — leave empty to keep it)") : ""}</label>
            <input className="mono" type="password" autoComplete="off"
              value={pc.apiKey || ""} placeholder={pc.hasKey ? "••••••••" : t("Enter key")}
              onChange={(e) => setProvider(p.providerId, { apiKey: e.target.value })} />
          </div>
        )}
        {p.providerId === "crowdsec" && (
          <p className="muted" style={{ fontSize: 12, margin: "8px 0 0" }}>
            {t("The bouncer is set up automatically when you enroll (above) — you do not need a key.")}
          </p>
        )}
      </div>
    );
  }

  const featureTab = (tabId: TabID, intro: string) => {
    const list = available.filter((p) => tabForCategory(p.category) === tabId);
    return (
      <section>
        <p className="lede" style={{ maxWidth: 680 }}>{intro}</p>
        {list.length ? list.map(providerCard) : <p className="muted">{t("No sources.")}</p>}
      </section>
    );
  };

  return (
    <>
      <h1>Protection Features {cfg.enabled ? <Pill kind="ok">{t("active")}</Pill> : <Pill kind="idle">{t("off")}</Pill>}</h1>

      <PostureControl />

      {msg && <ErrorBanner error={msg} />}
      {ok && <div className="banner ok"><p style={{ margin: 0 }}>{ok}</p></div>}

      <div className="tabs">
        {TABS.map((tb) => {
          const n = tb.id !== "overview" && tb.id !== "whitelist" ? enabledCount(tb.id) : 0;
          return (
            <button key={tb.id} className={`tab${tab === tb.id ? " active" : ""}`} onClick={() => setTab(tb.id)}>
              {t(tb.label)}{n > 0 ? ` · ${n}` : ""}
            </button>
          );
        })}
      </div>

      {tab === "overview" && (
        <section>
          <p className="lede" style={{ maxWidth: 680 }}>
            {t("External threat sources, loaded periodically and enforced with an expiry time. Blocklists block hard in the kernel filter; VPN/proxy/GeoIP are checked at login, where the username whitelist can override a hit. The IP whitelist is subtracted from all feeds in general.")}
          </p>
          <div className="card" style={{ maxWidth: 680 }}>
            <label className="row" style={{ gap: 8, cursor: "pointer" }}>
              <input type="checkbox" checked={cfg.enabled} onChange={(e) => patchCfg({ enabled: e.target.checked })} />
              <span><strong>{t("Enable threat feeds")}</strong> <span className="muted">{t("(master switch)")}</span></span>
            </label>
            <div className="row" style={{ gap: 16, marginTop: 10, alignItems: "flex-end" }}>
              <div className="field" style={{ maxWidth: 160 }}>
                <label>{t("Refresh interval (hours)")}</label>
                <input className="mono" value={cfg.refreshHours ?? 6}
                  onChange={(e) => patchCfg({ refreshHours: Number(e.target.value.replace(/\D/g, "")) || 6 })} />
              </div>
              {status && (
                <div className="muted" style={{ fontSize: 12 }}>
                  {t("Last run:")} {status.lastRun ? new Date(status.lastRun).toLocaleString() : "—"} ·{" "}
                  <strong>{humanNumber(status.totalBlocked)}</strong> {t("prefixes blocked")}
                </div>
              )}
            </div>
          </div>
          <div className="card" style={{ maxWidth: 680, marginTop: 8 }}>
            <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>{t("Active sources per feature")}</div>
            {(["blocklists", "vpn", "geoip", "crowdsec"] as TabID[]).map((id) => {
              const label = t(TABS.find((x) => x.id === id)!.label);
              const total = available.filter((p) => tabForCategory(p.category) === id).length;
              return (
                <div className="spread" key={id} style={{ padding: "3px 0" }}>
                  <span>{label}</span>
                  <span className="mono muted">{enabledCount(id)} / {total} {t("active")}</span>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {tab === "blocklists" && featureTab("blocklists",
        t("Curated blocklists and IP reputation. Blocked hard in the kernel filter (XDP) — no username exception, since legitimate players are practically never found here. AbuseIPDB needs a free API key."))}

      {tab === "vpn" && featureTab("vpn",
        t("VPN, proxy and Tor ranges. Checked at login (edge-sentry), so a legitimate player can override a hit via the username whitelist in the Whitelist tab."))}

      {tab === "geoip" && featureTab("geoip",
        t("Country blocking via the free DB-IP Lite database (no key needed). Checked at login; coarse — maintain the username whitelist for known players from blocked regions."))}

      {tab === "crowdsec" && (
        <section>
          <p className="lede" style={{ maxWidth: 680 }}>
            {t("Local CrowdSec engine: learns from SSH, HTTP and Minecraft L7 behaviour and shares bans into the kernel filter. To set it up, the enroll key below is enough — the system handles the rest (bouncer, wiring, activation).")}
          </p>
          <CrowdSecEnroll />
          {available.filter((p) => tabForCategory(p.category) === "crowdsec").map(providerCard)}
        </section>
      )}

      {tab === "whitelist" && (
        <section>
          <p className="lede" style={{ maxWidth: 680 }}>
            {t("Exceptions against false positives.")} <strong>IP/CIDR</strong> {t("applies to all feeds (hard and soft).")}
            <strong> {t("Usernames")}</strong> {t("only override VPN/proxy/GeoIP at login — against a hard blocklist block the name does not help, the IP does.")}
          </p>
          <div className="card" style={{ maxWidth: 680 }}>
            <div className="field">
              <label>{t("IP addresses / CIDR (never block) — one per line")}</label>
              <textarea className="mono" rows={4} style={{ width: "100%", resize: "vertical" }}
                value={cidrText} onChange={(e) => { setCidrText(e.target.value); setOk(""); }}
                placeholder={"203.0.113.5\n198.51.100.0/24"} />
            </div>
            <div className="field">
              <label>{t("Minecraft usernames (overrides VPN/proxy/GeoIP at login) — one per line")}</label>
              <textarea className="mono" rows={4} style={{ width: "100%", resize: "vertical" }}
                value={userText} onChange={(e) => { setUserText(e.target.value); setOk(""); }}
                placeholder={"Notch\njeb_"} />
            </div>
          </div>
        </section>
      )}

      <div className="row" style={{ marginTop: 12, position: "sticky", bottom: 0, paddingTop: 8 }}>
        <button className="btn primary" onClick={save} disabled={busy}>{busy ? "…" : t("Save")}</button>
        <button className="btn" onClick={refreshNow} disabled={busy || !cfg.enabled}>{t("Refresh now")}</button>
      </div>
    </>
  );
}
