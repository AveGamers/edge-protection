import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { branding as brandingApi, Branding } from "./api";

export const DEFAULT_NAME = "Edge Protection";
const empty: Branding = { name: "", accent: "", loginText: "", logo: "" };

const Ctx = createContext<{ b: Branding; set: (b: Branding) => void }>({ b: empty, set: () => {} });

// White or black text on the accent, whichever reads better (WCAG luminance).
function onAccent(hex: string): string {
  const lin = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  const l = 0.2126 * lin(1) + 0.7152 * lin(3) + 0.0722 * lin(5);
  return l > 0.18 ? "#000000" : "#ffffff";
}

function apply(b: Branding) {
  document.title = b.name || DEFAULT_NAME;

  let icon = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
  if (!icon) {
    icon = document.createElement("link");
    icon.rel = "icon";
    document.head.appendChild(icon);
  }
  icon.href = b.logo || "/favicon.svg";
  icon.type = b.logo ? "" : "image/svg+xml";

  const root = document.documentElement.style;
  const vars = ["--accent-fill", "--accent-fill-hover", "--on-accent", "--brand-mark"];
  if (b.accent) {
    root.setProperty("--accent-fill", b.accent);
    root.setProperty("--accent-fill-hover", `color-mix(in srgb, ${b.accent} 85%, black)`);
    root.setProperty("--on-accent", onAccent(b.accent));
    root.setProperty("--brand-mark", b.accent);
  } else {
    vars.forEach((v) => root.removeProperty(v));
  }
}

export function BrandingProvider({ children }: { children: ReactNode }) {
  const [b, setB] = useState<Branding>(empty);
  useEffect(() => {
    brandingApi.get().then(setB).catch(() => {});
  }, []);
  useEffect(() => apply(b), [b]);
  const set = useCallback((next: Branding) => setB(next), []);
  return <Ctx.Provider value={{ b, set }}>{children}</Ctx.Provider>;
}

export const useBranding = () => useContext(Ctx);

// BrandMark is the header/login logo: the uploaded logo, or the default mark.
export function BrandMark() {
  const { b } = useBranding();
  return b.logo ? <img className="brand-logo" src={b.logo} alt="" /> : <span className="brand-mark" />;
}
