import { FormEvent, useEffect, useState } from "react";
import { Link } from "react-router";
import { services, NodeConfig, auth } from "../api";
import { useAsync, Spinner, ErrorBanner, PageHeader, Notice } from "../lib";
import { useFirewall } from "../components/Firewall";
import { useModal } from "../components/Modal";
import { ipInPrefix, validPrefix } from "../netutil";
import { useT } from "../i18n";

const splitList = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

// parsePorts returns null for an invalid entry so the form can say which one.
function parsePorts(s: string): number[] | string {
  const out: number[] = [];
  for (const p of splitList(s)) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return p;
    out.push(n);
  }
  return out;
}

interface Form { name: string; wan: string; publicAddrs: string; sshPorts: string; adminSources: string; openSSH: boolean; webPorts: string }

function toForm(n: NodeConfig): Form {
  return {
    name: n.Name ?? "",
    wan: n.WAN ?? "",
    publicAddrs: (n.PublicAddrs ?? []).join(", "),
    sshPorts: (n.Management?.SSHPorts ?? []).join(", "),
    adminSources: (n.Management?.AdminSources ?? []).join(", "),
    openSSH: n.Management?.OpenSSH ?? false,
    webPorts: (n.WebPorts ?? [80, 443]).join(", "),
  };
}

// NodeSettings edits the node's own network and management settings: the
// fields that shape the firewall and decide who can never be blocked.
export function NodeSettings() {
  const t = useT();
  const firewall = useFirewall();
  const modal = useModal();
  const { data, error, loading, reload } = useAsync(() => services.node());
  const me = useAsync(() => auth.me());
  const [form, setForm] = useState<Form | null>(null);
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (data) setForm(toForm(data)); }, [data]);

  if (loading && !form) return <><PageHeader title={t("Node")} /><Spinner /></>;
  if (error) return <><PageHeader title={t("Node")} /><ErrorBanner error={error} /></>;
  if (!form || !data) return null;

  const set = (p: Partial<Form>) => { setForm({ ...form, ...p }); setOk(""); };

  function build(): NodeConfig | string {
    const ssh = parsePorts(form!.sshPorts);
    if (typeof ssh === "string") return t("“{v}” is not a valid SSH port.", { v: ssh });
    if (ssh.length === 0) return t("Enter at least one SSH port, or you lock yourself out.");
    const web = parsePorts(form!.webPorts);
    if (typeof web === "string") return t("“{v}” is not a valid web port.", { v: web });
    // The API takes prefixes only: a bare address becomes a single host, a mapped IPv4 address plain IPv4.
    const sources = splitList(form!.adminSources).map((c) => c.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, ""));
    const bad = sources.find((c) => !validPrefix(c) || /^::ffff:/i.test(c));
    if (bad) return t("“{v}” is not a valid network. Use an address like 198.51.100.7 or a range like 198.51.100.0/24.", { v: bad });
    for (let i = 0; i < sources.length; i++) if (!sources[i].includes("/")) sources[i] += sources[i].includes(":") ? "/128" : "/32";
    return {
      ...data!,
      Name: form!.name.trim(),
      WAN: form!.wan.trim(),
      PublicAddrs: splitList(form!.publicAddrs),
      // The API takes prefixes only, so a bare address becomes a single-host range.
      Management: { SSHPorts: ssh, AdminSources: sources, OpenSSH: form!.openSSH },
      WebPorts: web,
    };
  }

  async function save(e: FormEvent, applyFirewall: boolean) {
    e.preventDefault();
    setMsg(""); setOk("");
    const node = build();
    if (typeof node === "string") { setMsg(node); return; }
    const sources = node.Management?.AdminSources ?? [];
    const ip = me.data?.clientIp;
    if (!form!.openSSH && sources.length > 0 && !(ip && sources.some((c) => ipInPrefix(ip, c)))) {
      const go = await modal.confirm({
        title: ip ? t("Your address is not in the admin networks") : t("Your address is unknown"),
        body: ip
          ? t("You are connected from {ip}. With these settings SSH only accepts the listed networks, so you could lose SSH access from here. Continue only if you administer from one of them.", { ip })
          : t("Your connection address could not be read. With these settings SSH only accepts the listed networks. Continue only if you administer from one of them."),
        confirmLabel: t("Save anyway"),
        danger: true,
      });
      if (!go) return;
    }
    const pagePort = Number(location.port) || (location.protocol === "https:" ? 443 : 80);
    const before = data!.WebPorts ?? [80, 443];
    // An apply also covers a draft that already dropped the port, so default ports count as live.
    const live = before.includes(pagePort) || (applyFirewall && (pagePort === 80 || pagePort === 443));
    // An enabled HTTP service on the port keeps Caddy reachable there anyway.
    const servedByService = (data!.Services ?? []).some((s) => s.enabled && s.protocol === "http" && s.listen.some((l) => l.port === pagePort));
    if (live && !servedByService && !(node.WebPorts ?? []).includes(pagePort)) {
      const go = await modal.confirm({
        title: t("This page is served on port {p}", { p: pagePort }),
        body: t("Removing it from the web ports blocks new connections to this dashboard. Your open tab may still confirm the firewall change, but after that you can only reach the dashboard through another port or SSH."),
        confirmLabel: t("Remove anyway"),
        danger: true,
      });
      if (!go) return;
    }
    setBusy(true);
    try {
      await services.updateNode(node);
      await reload();
      if (!applyFirewall) {
        setOk(t("Saved. The firewall still runs the previous settings until you apply it."));
        return;
      }
      const fw = await firewall.apply();
      setOk(fw.applied ? t("Saved and applied — please confirm the firewall change above.") : t("Saved. The firewall was already up to date."));
    } catch (err) {
      setMsg(err instanceof Error ? err.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title={t("Node")}
        lede={t("This machine's network and management access. These settings shape the firewall: get the SSH ports and your admin networks right before applying.")}
      />
      {msg && <Notice tone="crit" title={msg} />}
      {ok && <Notice tone="ok" title={ok} />}

      <form onSubmit={(e) => save(e, true)}>
        <section>
          <h2>{t("Network")}</h2>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="n-name">{t("Node name")}</label>
              <input id="n-name" value={form.name} onChange={(e) => set({ name: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="n-wan">{t("Internet interface")}</label>
              <input id="n-wan" className="mono" value={form.wan} onChange={(e) => set({ wan: e.target.value })} placeholder="eth0" />
              <div className="hint">{t("The interface players reach this node on, as shown by “ip link”.")}</div>
            </div>
          </div>
          <div className="field">
            <label htmlFor="n-pub">{t("Public addresses")}</label>
            <input id="n-pub" className="mono" value={form.publicAddrs} onChange={(e) => set({ publicAddrs: e.target.value })} placeholder="203.0.113.10, 2001:db8::10" />
            <div className="hint">{t("This node's own public IPs. Players who connect by IP instead of hostname are routed through them.")}</div>
          </div>
        </section>

        <section>
          <h2>{t("Management access")}</h2>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="n-ssh">{t("SSH ports")}</label>
              <input id="n-ssh" className="mono" value={form.sshPorts} onChange={(e) => set({ sshPorts: e.target.value })} placeholder="22" />
            </div>
            <div className="field">
              <label htmlFor="n-web">{t("Web ports")}</label>
              <input id="n-web" className="mono" value={form.webPorts} onChange={(e) => set({ webPorts: e.target.value })} placeholder="80, 443" />
              <div className="hint">{t("Where this dashboard and certificate checks are served. Leave empty to serve none.")}</div>
            </div>
          </div>
          <div className="field">
            <label htmlFor="n-admin">{t("Admin networks")}</label>
            <input id="n-admin" className="mono" value={form.adminSources} onChange={(e) => set({ adminSources: e.target.value })} placeholder="198.51.100.7/32, 2001:db8:1::/48" />
            <div className="hint">{t("Addresses you administer from. They are never blocked, and SSH is limited to them unless you keep SSH open below.")}</div>
          </div>
          <label className="row" style={{ gap: 8, alignItems: "center", cursor: "pointer" }}>
            <input type="checkbox" checked={form.openSSH} onChange={(e) => set({ openSSH: e.target.checked })} style={{ width: "auto" }} />
            <span>{t("Keep SSH reachable from anywhere")}</span>
          </label>
          {!form.openSSH && splitList(form.adminSources).length === 0 && (
            <p className="hint">{t("Without admin networks SSH stays reachable from anywhere. Add your networks to restrict it.")}</p>
          )}
          {me.data?.clientIp && <p className="hint">{t("You are connected from {ip}.", { ip: me.data.clientIp })}</p>}
        </section>

        <section>
          <h2>{t("Tunnels")}</h2>
          {(data.Tunnels ?? []).length === 0 ? (
            <p className="muted">{t("No WireGuard tunnel yet.")} <Link to="/tunnel">{t("Set up a tunnel")}</Link></p>
          ) : (
            <div className="list">
              {(data.Tunnels ?? []).map((tn) => (
                <div className="list-row" key={tn.Interface}>
                  <div><span className="name mono">{tn.Interface}</span><span className="sub">{t("UDP port {p} is opened on the internet interface", { p: tn.ListenPort })}</span></div>
                  <div className="hide-sm" />
                  <Link to="/tunnel" className="btn sm">{t("Manage")}</Link>
                </div>
              ))}
            </div>
          )}
        </section>

        <div className="row">
          <button className="btn primary" type="submit" disabled={busy || me.loading || firewall.pending}>{busy ? t("Working…") : t("Save & apply firewall")}</button>
          <button className="btn" type="button" disabled={busy || me.loading} onClick={(e) => save(e, false)}>{t("Save without applying")}</button>
        </div>
        <p className="hint" style={{ marginTop: 8 }}>
          {t("Applying the firewall opens and closes ports for every saved change, including service drafts. It shows a confirmation for a few minutes; if you lose access, the watchdog restores the previous firewall automatically.")}
        </p>
      </form>
    </>
  );
}
