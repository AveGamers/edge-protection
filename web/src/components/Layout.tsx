import { ReactNode, useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router";
import { BrandMark, DEFAULT_NAME, useBranding } from "../branding";
import { useAuth, can } from "../auth";
import { wg, meta, posture, system, PostureLevel, WGDevice, Me } from "../api";
import { useT, LangSwitch, T } from "../i18n";
import { StatusBadge, Tone } from "../lib";
import { LEVEL_NAME, LEVEL_TONE } from "../levels";

interface NavItem { to: string; label: string; min?: "viewer" | "editor" | "admin"; end?: boolean }
interface NavGroup { label: string; items: NavItem[] }

// Navigation follows the operator's tasks, not the system's components.
const NAV: NavGroup[] = [
  { label: "Overview", items: [
    { to: "/", label: "Overview", end: true },
    { to: "/monitoring", label: "Detailed metrics" },
  ] },
  { label: "Servers", items: [
    { to: "/services", label: "Servers" },
    { to: "/tunnel", label: "Tunnels" },
  ] },
  { label: "Attack response", items: [
    { to: "/analysis", label: "Traffic findings" },
    { to: "/proposals", label: "Suggested blocks" },
    { to: "/blocklist", label: "Blocked addresses" },
  ] },
  { label: "Protection", items: [
    { to: "/protection", label: "Protection settings", min: "admin" },
    { to: "/filter", label: "Advanced filter" },
  ] },
  { label: "Settings", items: [
    { to: "/setup", label: "Setup wizard", min: "admin" },
    { to: "/node", label: "Node", min: "admin" },
    { to: "/web", label: "Domain & certificates", min: "admin" },
    { to: "/system", label: "System", min: "admin" },
    { to: "/users", label: "Users", min: "admin" },
    { to: "/oidc", label: "Single sign-on", min: "admin" },
    { to: "/alerts", label: "Notifications", min: "admin" },
    { to: "/appearance", label: "Appearance", min: "admin" },
    { to: "/audit", label: "Audit log", min: "admin" },
  ] },
];

const visibleGroups = (role: Me["role"] | undefined) =>
  NAV.map((g) => ({ ...g, items: g.items.filter((i) => !i.min || can(role, i.min)) })).filter((g) => g.items.length > 0);

// tunnelState reports what the tunnels actually do. No devices means there is
// nothing to report, not that everything is healthy.
export function tunnelState(devices: WGDevice[] | null, t: T): { tone: Tone; label: string } | null {
  if (!devices || devices.length === 0) return null;
  const states = devices.map((d) => {
    const peers = d.peers ?? [];
    if (peers.length === 0) return "nopeers";
    if (peers.some((p) => !p.lastHandshake)) return "waiting";
    return peers.every((p) => p.healthy) ? "ok" : "degraded";
  });
  if (states.includes("degraded")) return { tone: "crit", label: t("Tunnel degraded") };
  if (states.includes("nopeers")) return { tone: "warn", label: t("Tunnel without peers") };
  if (states.includes("waiting")) return { tone: "warn", label: t("Waiting for handshake") };
  return { tone: "ok", label: t("Tunnel connected") };
}

function StatusStrip() {
  const t = useT();
  const { me } = useAuth();
  const [level, setLevel] = useState<PostureLevel | null>(null);
  const [devices, setDevices] = useState<WGDevice[] | null>(null);
  const [update, setUpdate] = useState("");

  // edged checks for releases in the background; this only reads its last answer.
  useEffect(() => {
    if (!can(me?.role, "admin")) return;
    let live = true;
    const tick = () =>
      system.updateState().then((u) => live && setUpdate(u.newer && u.latest && !u.running ? u.latest : "")).catch(() => {});
    tick();
    const id = setInterval(tick, 5 * 60 * 1000);
    return () => { live = false; clearInterval(id); };
  }, [me?.role]);

  useEffect(() => {
    let live = true;
    const tick = async () => {
      try {
        const p = await posture.get();
        if (live) setLevel(p.current);
      } catch { /* keeps the last known value */ }
      try {
        const d = await wg.devices();
        if (live) setDevices(d);
      } catch { /* keeps the last known value */ }
    };
    tick();
    const id = setInterval(tick, 10000);
    return () => { live = false; clearInterval(id); };
  }, []);

  const tunnel = tunnelState(devices, t);
  return (
    <div className="status-strip">
      {level && <StatusBadge tone={LEVEL_TONE[level]}>{t("Protection")}: {t(LEVEL_NAME[level])}</StatusBadge>}
      {tunnel && <span className="hide-sm"><StatusBadge tone={tunnel.tone}>{tunnel.label}</StatusBadge></span>}
      {update && (
        <Link to="/system" style={{ textDecoration: "none" }}>
          <StatusBadge tone="info">{t("Update available: {v}", { v: update })}</StatusBadge>
        </Link>
      )}
    </div>
  );
}

function ThemeToggle() {
  const t = useT();
  const [theme, setTheme] = useState<string>(() => document.documentElement.getAttribute("data-theme") || "dark");
  const flip = () => {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("theme", next); } catch { /* storage unavailable */ }
    setTheme(next);
  };
  return (
    <button type="button" className="icon-btn" onClick={flip} aria-label={t("Toggle theme")} title={t("Toggle theme")}>
      {theme === "dark" ? "☾" : "☀"}
    </button>
  );
}

function NavLinks({ groups, t, onNavigate }: { groups: NavGroup[]; t: T; onNavigate?: () => void }) {
  return (
    <>
      {groups.map((g) => (
        <div className="nav-group" key={g.label}>
          <div className="nav-label">{t(g.label)}</div>
          {g.items.map((i) => (
            <NavLink key={i.to} to={i.to} end={i.end} onClick={onNavigate}>{t(i.label)}</NavLink>
          ))}
        </div>
      ))}
    </>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const t = useT();
  const { me, logout } = useAuth();
  const { b: brand } = useBranding();
  const nav = useNavigate();
  const loc = useLocation();
  const [version, setVersion] = useState("");
  const [moreOpen, setMoreOpen] = useState(false);
  const sheetRef = useRef<HTMLDialogElement>(null);
  const moreBtnRef = useRef<HTMLButtonElement>(null);
  const groups = visibleGroups(me?.role);

  // A native modal dialog traps focus and closes on Escape; focus returns to
  // the More button when it closes.
  useEffect(() => {
    const d = sheetRef.current;
    if (!d) return;
    if (moreOpen && !d.open) d.showModal();
    if (!moreOpen && d.open) {
      d.close();
      moreBtnRef.current?.focus();
    }
  }, [moreOpen]);

  useEffect(() => {
    meta.version().then((v) => setVersion(v.version)).catch(() => setVersion(""));
  }, []);
  useEffect(() => setMoreOpen(false), [loc.pathname]);

  const doLogout = async () => {
    await logout();
    nav("/login");
  };
  const versionLabel = !version ? "" : /^\d/.test(version) ? `v${version}` : version;

  return (
    <>
      <header className="topbar">
        <Link to="/" className="brand" style={{ color: "var(--text)", textDecoration: "none" }}>
          <BrandMark />
          <span className="brand-name">{brand.name || DEFAULT_NAME}</span>
        </Link>
        <StatusStrip />
        <div className="topbar-user">
          <LangSwitch />
          <ThemeToggle />
          <Link to="/account" className="user-link">{me?.username}</Link>
          <button type="button" className="icon-btn" onClick={doLogout}>{t("Sign out")}</button>
        </div>
      </header>

      <div className="shell">
        <nav className="sidebar" aria-label={t("Main navigation")}>
          <div className="nav-scroll">
            <NavLinks groups={groups} t={t} />
          </div>
          <div className="sidebar-foot">
            <span className="version">{versionLabel}</span>
          </div>
        </nav>
        <main>{children}</main>
      </div>

      <nav className="tabbar" aria-label={t("Main navigation")}>
        <NavLink to="/" end><span className="tab-ico" aria-hidden>◉</span>{t("Overview")}</NavLink>
        <NavLink to="/services"><span className="tab-ico" aria-hidden>▤</span>{t("Servers")}</NavLink>
        <NavLink to="/analysis"><span className="tab-ico" aria-hidden>⚑</span>{t("Attacks")}</NavLink>
        <button type="button" ref={moreBtnRef} onClick={() => setMoreOpen(true)} aria-expanded={moreOpen} aria-haspopup="dialog">
          <span className="tab-ico" aria-hidden>☰</span>{t("More")}
        </button>
      </nav>

      <dialog
        ref={sheetRef}
        className="sheet"
        aria-label={t("Menu")}
        onClose={() => setMoreOpen(false)}
        onClick={(e) => { if (e.target === e.currentTarget) setMoreOpen(false); }}
      >
        <div className="spread" style={{ marginBottom: 4 }}>
          <strong>{t("Menu")}</strong>
          <button type="button" className="icon-btn" onClick={() => setMoreOpen(false)}>{t("Close")}</button>
        </div>
        <NavLinks groups={groups} t={t} onNavigate={() => setMoreOpen(false)} />
        <div className="nav-group">
          <div className="nav-label">{t("Account")}</div>
          <NavLink to="/account" onClick={() => setMoreOpen(false)}>{me?.username} · {t("Account")}</NavLink>
        </div>
        <div className="sheet-foot">
          <LangSwitch />
          <ThemeToggle />
          <button type="button" className="btn" onClick={doLogout}>{t("Sign out")}</button>
          <span className="version" style={{ marginLeft: "auto" }}>{versionLabel}</span>
        </div>
      </dialog>
    </>
  );
}
