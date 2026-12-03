import { useState } from "react";
import { useT } from "../i18n";

const dashboards = [
  { id: "edge-overview", name: "Overview" },
  { id: "edge-minecraft", name: "Minecraft L7" },
  { id: "edge-tunnel", name: "Tunnel" },
  { id: "edge-system", name: "System" },
];

export function Monitoring() {
  const t = useT();
  // All four Grafana dashboards, embedded behind the same SSO. Tabs switch the
  // iframe rather than opening a new tab, so the operator stays in the panel.
  const [active, setActive] = useState(dashboards[0].id);

  return (
    <>
      <h1>Monitoring</h1>
      <p className="lede">
        {t("Live metrics for XDP, Sentry, WireGuard and the system. Embedded, same sign-in as here.")}
      </p>

      <div className="tabs">
        {dashboards.map((d) => (
          <button key={d.id} className={`tab${active === d.id ? " active" : ""}`} onClick={() => setActive(d.id)}>
            {t(d.name)}
          </button>
        ))}
        <a
          className="tab"
          href={`/grafana/d/${active}`}
          target="_blank"
          rel="noreferrer"
          style={{ marginLeft: "auto" }}
        >
          {t("Open in Grafana")} ↗
        </a>
      </div>

      <iframe
        key={active}
        className="embed"
        src={`/grafana/d/${active}?kiosk`}
        title={`Grafana ${active}`}
      />
    </>
  );
}
