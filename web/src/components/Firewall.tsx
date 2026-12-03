import { createContext, ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import { services } from "../api";
import { useT } from "../i18n";
import { useAuth, can } from "../auth";
import { Notice, StatusBadge } from "../lib";

type FirewallApplyResult = Awaited<ReturnType<typeof services.firewallApply>>;

interface FirewallState {
  pending: boolean;
  /** Starts tracking a change returned by a firewall apply. */
  track: (r: FirewallApplyResult) => void;
  /** Applies the rendered firewall; returns the result for the caller's message. */
  apply: () => Promise<FirewallApplyResult>;
}

const Ctx = createContext<FirewallState | null>(null);

// FirewallProvider keeps the unconfirmed-firewall state for the whole app,
// backed by the server, so the confirmation survives navigation and reloads and
// is visible on every page while the watchdog counts down.
export function FirewallProvider({ children }: { children: ReactNode }) {
  const t = useT();
  const { me } = useAuth();
  const isAdmin = can(me?.role, "admin");
  const [id, setId] = useState("");
  const [deadline, setDeadline] = useState<number | null>(null);
  const [remaining, setRemaining] = useState(0);
  const [busy, setBusy] = useState(false);
  // note holds an English source string (translated at render) or a server error.
  const [note, setNote] = useState<{ tone: "ok" | "crit"; text: string } | null>(null);
  const [confirmErr, setConfirmErr] = useState("");
  // Bumped by every local change; a poll that started before it is stale.
  const gen = useRef(0);

  // Bumped by every poll; only the newest poll's answer applies.
  const seq = useRef(0);

  const refresh = useCallback(() => {
    const started = gen.current;
    const mine = ++seq.current;
    services.firewallPending()
      .then((p) => {
        if (gen.current !== started || seq.current !== mine) return;
        if (p.pending && p.remaining && p.id) {
          setId(p.id);
          setDeadline(Date.now() + p.remaining * 1000);
        } else {
          setDeadline(null);
        }
      })
      .catch(() => { /* keeps the last known state */ });
  }, []);

  useEffect(() => {
    if (!me) return;
    refresh();
    const iv = setInterval(refresh, 15000);
    return () => clearInterval(iv);
  }, [me, refresh]);

  useEffect(() => {
    if (deadline === null) return;
    const tick = () => {
      const r = Math.max(0, Math.round((deadline - Date.now()) / 1000));
      setRemaining(r);
      if (r === 0) {
        setDeadline(null);
        setNote({ tone: "crit", text: "Firewall confirmation expired — the watchdog rolls back to the previous state." });
      }
    };
    tick();
    const iv = setInterval(tick, 1000);
    return () => clearInterval(iv);
  }, [deadline]);

  const track = useCallback((r: FirewallApplyResult) => {
    gen.current++;
    setNote(null);
    setConfirmErr("");
    if (r.applied && r.id) {
      setId(r.id);
      // The server's remaining time, so a skewed browser clock cannot hide the confirmation.
      setDeadline(Date.now() + r.remaining * 1000);
    }
  }, []);

  const apply = useCallback(async () => {
    const r = await services.firewallApply();
    track(r);
    return r;
  }, [track]);

  async function confirm() {
    setBusy(true);
    setConfirmErr("");
    try {
      await services.firewallConfirm(id);
      gen.current++;
      setDeadline(null);
      setNote({ tone: "ok", text: "Firewall confirmed and saved permanently." });
    } catch (e) {
      setConfirmErr(e instanceof Error ? e.message : t("Error while confirming"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Ctx.Provider value={{ pending: deadline !== null, track, apply }}>
      {deadline !== null && (
        <div className="fw-banner">
          <Notice
            tone="warn"
            title={t("Firewall changed — please confirm.")}
            actions={
              <>
                <StatusBadge tone="warn">{remaining}s</StatusBadge>
                {isAdmin
                  ? <button className="btn primary" onClick={confirm} disabled={busy}>{t("Confirm (connection is up)")}</button>
                  : null}
              </>
            }
          >
            <p>
              {t("Check that the dashboard and SSH are still reachable. Without confirmation the watchdog rolls back automatically.")}
              {!isAdmin && <> {t("An admin has to confirm this change.")}</>}
            </p>
            {confirmErr && <p className="form-error">{confirmErr}</p>}
          </Notice>
        </div>
      )}
      {note && deadline === null && (
        <div className="fw-banner">
          <Notice tone={note.tone} title={t(note.text)} actions={<button className="icon-btn" onClick={() => setNote(null)}>{t("Close")}</button>} />
        </div>
      )}
      {children}
    </Ctx.Provider>
  );
}

export function useFirewall(): FirewallState {
  const c = useContext(Ctx);
  if (!c) throw new Error("useFirewall must be used within FirewallProvider");
  return c;
}
