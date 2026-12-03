import { useEffect, useState } from "react";
import { posture, PostureLevel, PostureState } from "../api";
import { useModal } from "./Modal";
import { useT } from "../i18n";
import { useAuth, can } from "../auth";
import { Notice } from "../lib";
import { LEVEL_HELP, LEVEL_NAME } from "../levels";

// PostureControl is the master protection switch: one control that moves the
// whole edge between observing and dropping (XDP, sentry L7 limits and block
// automation at once). Raising the level drops real traffic, so it confirms
// first. Only admins may change it; everyone else sees it read-only.
export function PostureControl({ onChange }: { onChange?: (level: PostureLevel) => void } = {}) {
  const t = useT();
  const modal = useModal();
  const { me } = useAuth();
  const editable = can(me?.role, "admin");
  const [state, setState] = useState<PostureState | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    posture.get().then(setState).catch((e) => setErr(e instanceof Error ? e.message : t("Error")));
  }, []);

  if (err && !state) {
    return <Notice tone="crit" title={t("Protection level unavailable")}>{err}</Notice>;
  }
  if (!state) return null;

  const order = state.levels.map((l) => l.level);
  const curIdx = order.indexOf(state.current);

  async function choose(level: PostureLevel) {
    if (!state || busy || level === state.current) return;
    const raising = order.indexOf(level) > curIdx;
    const name = t(LEVEL_NAME[level]);
    const ok = await modal.confirm({
      title: t("Switch protection to {label}?", { label: name }),
      body: (
        <>
          {t(LEVEL_HELP[level])}
          {raising && <><br /><br />{t("Higher levels drop real traffic. Raise with care while players are online.")}</>}
        </>
      ),
      danger: raising,
      confirmLabel: t("Switch to {label}", { label: name }),
    });
    if (!ok) return;
    setBusy(true);
    setErr("");
    try {
      const next = await posture.set(level);
      setState(next);
      onChange?.(next.current);
    } catch (e) {
      setErr(e instanceof Error ? e.message : t("Error"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <div className="spread" style={{ marginBottom: 10 }}>
        <strong>{t("Protection level")}</strong>
        {!editable && <span className="muted" style={{ fontSize: 12 }}>{t("Only admins can change this")}</span>}
      </div>
      <div className="level-seg" role="group" aria-label={t("Protection level")}>
        {order.map((level) => (
          <button
            key={level}
            type="button"
            className="level-opt"
            aria-pressed={level === state.current}
            disabled={busy || !editable}
            onClick={() => choose(level)}
          >
            <b>{t(LEVEL_NAME[level])}</b>
          </button>
        ))}
      </div>
      <p className="level-help">{t(LEVEL_HELP[state.current])}</p>
      {err && <p className="form-error">{err}</p>}
    </div>
  );
}
