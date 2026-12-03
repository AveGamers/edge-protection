import { ReactNode, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { setup } from "../api";
import { useAuth } from "../auth";
import { useT } from "../i18n";
import { Account } from "./Account";
import { NodeSettings } from "./NodeSettings";
import { WebSettings } from "./WebSettings";
import { Services } from "./Services";
import { BackendTunnel, BackendTunnelResult } from "../components/BackendTunnel";
import { useFirewall } from "../components/Firewall";

interface Step { title: string; hint: string; body: ReactNode }

// Setup walks a fresh node through the settings pages in order. Each step is
// the regular page, so everything set here stays editable there afterwards.
export function Setup() {
  const t = useT();
  const nav = useNavigate();
  const { refresh } = useAuth();
  const [params, setParams] = useSearchParams();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  const [tunnel, setTunnel] = useState<BackendTunnelResult | null>(null);
  const firewall = useFirewall();

  const steps: Step[] = [
    { title: t("Account"), hint: t("Secure your account with a second factor (recommended)."), body: <Account /> },
    { title: t("Node"), hint: t("Check the network interface and public addresses, and limit SSH to your own address if you like."), body: <NodeSettings /> },
    { title: t("Domain & certificates"), hint: t("Optional: a domain for this dashboard and how certificates are obtained. Without one, the dashboard stays reachable by IP."), body: <WebSettings /> },
    { title: t("Tunnel"), hint: t("Optional: connect backend servers over WireGuard. Skip this when the backends are reachable directly."), body: <BackendTunnel result={tunnel} onCreated={setTunnel} /> },
    { title: t("Servers"), hint: t("Add the servers players and visitors reach through this node, then save and apply."), body: <Services /> },
    { title: t("Done"), hint: "", body: null },
  ];
  const n = Math.min(Math.max(Math.floor(Number(params.get("step"))) || 0, 0), steps.length - 1);
  const go = (i: number) => { setParams({ step: String(i) }); window.scrollTo(0, 0); };
  const last = n === steps.length - 1;

  // Finishing applies the firewall first: if that changes anything, the admin
  // confirms it and finishes again, so the setup never ends on stale rules.
  async function finish(skip = false) {
    setBusy(true); setMsg(""); setOk("");
    try {
      if (!skip) {
        const fw = await firewall.apply();
        if (fw.applied) {
          setOk(t("Firewall applied — please confirm it above, then finish."));
          setBusy(false);
          return;
        }
      }
      await setup.done();
      await refresh();
      nav("/", { replace: true });
    } catch (e) {
      setMsg(e instanceof Error ? e.message : t("Error"));
      setBusy(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div style={{ minWidth: 0 }}>
          <h1>{t("Setup")}</h1>
          <p className="lede">{t("Step {n} of {total}: {title}", { n: n + 1, total: steps.length, title: steps[n].title })}</p>
        </div>
        <button className="btn" onClick={() => finish(true)} disabled={busy}>{t("Skip setup")}</button>
      </div>
      <ol className="row" style={{ listStyle: "none", padding: 0, gap: 6, flexWrap: "wrap" }} aria-label={t("Steps")}>
        {steps.map((s, i) => (
          <li key={i}>
            <button className={`btn sm${i === n ? " primary" : ""}`} onClick={() => go(i)} aria-current={i === n ? "step" : undefined}>
              {i + 1}. {s.title}
            </button>
          </li>
        ))}
      </ol>
      {steps[n].hint && <div className="banner"><p style={{ margin: 0 }}>{steps[n].hint}</p></div>}

      {last ? (
        <div className="card">
          <p><strong>{t("The node is set up.")}</strong> {t("Everything stays editable: Node, Domain & certificates, Tunnels and Servers are in the menu.")}</p>
          <p>{t("Finishing applies the firewall with every setting from this setup, including tunnel ports. If it changes, confirm it and finish again.")}</p>
          <button className="btn primary" onClick={() => finish()} disabled={busy || firewall.pending}>{t("Finish")}</button>
          {ok && <div className="banner ok"><p style={{ margin: 0 }}>{ok}</p></div>}
        </div>
      ) : (
        <div key={n}>{steps[n].body}</div>
      )}

      <div className="spread" style={{ marginTop: 24 }}>
        <button className="btn" onClick={() => go(n - 1)} disabled={n === 0}>{t("Back")}</button>
        {!last && <button className="btn primary" onClick={() => go(n + 1)}>{t("Next")}</button>}
      </div>
      {msg && <div className="form-error">{msg}</div>}
    </>
  );
}
