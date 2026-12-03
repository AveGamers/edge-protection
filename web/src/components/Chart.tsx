import { Sample } from "../api";
import { useT } from "../i18n";

// AreaChart draws a compact filled line chart from a series of samples, in SVG
// so it inherits the theme colours and needs no charting dependency. Kept
// deliberately simple: this is a dashboard glance, not an analysis tool — for
// that, the Grafana embed is one click away.
export function AreaChart({
  data,
  color = "var(--brand-accent)",
  height = 90,
  format,
  label,
}: {
  data: Sample[];
  color?: string;
  height?: number;
  format?: (v: number) => string;
  label?: string;
}) {
  const t = useT();
  const width = 600; // viewBox width; the SVG scales to its container
  const pad = 4;

  if (!data || data.length < 2) {
    return (
      <>
        {label && <div className="chart-head"><span className="chart-label">{label}</span></div>}
        <div className="chart-empty" style={{ height }}>
          {data && data.length === 0 ? t("No data yet") : "…"}
        </div>
      </>
    );
  }

  const xs = data.map((d) => d.t);
  const ys = data.map((d) => d.v);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const maxY = Math.max(...ys, 0);
  const minY = Math.min(...ys, 0);
  const spanX = maxX - minX || 1;
  const spanY = maxY - minY || 1;

  const px = (x: number) => pad + ((x - minX) / spanX) * (width - 2 * pad);
  const py = (y: number) => height - pad - ((y - minY) / spanY) * (height - 2 * pad);

  const line = data.map((d, i) => `${i === 0 ? "M" : "L"}${px(d.t).toFixed(1)},${py(d.v).toFixed(1)}`).join(" ");
  const area = `${line} L${px(maxX).toFixed(1)},${(height - pad).toFixed(1)} L${px(minX).toFixed(1)},${(
    height - pad
  ).toFixed(1)} Z`;

  const last = ys[ys.length - 1];
  const peak = maxY;
  const fmt = format ?? ((v) => v.toFixed(0));
  const gid = `g-${Math.round(Math.random() * 1e6)}`;

  return (
    <div>
      {label && (
        <div className="chart-head">
          <span className="chart-label">{label}</span>
          <span className="chart-now mono">
            {fmt(last)} <span className="muted">· max {fmt(peak)}</span>
          </span>
        </div>
      )}
      <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" className="chart-svg" style={{ height }}>
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.35" />
            <stop offset="100%" stopColor={color} stopOpacity="0.02" />
          </linearGradient>
        </defs>
        <path d={area} fill={`url(#${gid})`} />
        <path d={line} fill="none" stroke={color} strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
        <circle cx={px(maxX)} cy={py(last)} r="2.5" fill={color} />
      </svg>
    </div>
  );
}
