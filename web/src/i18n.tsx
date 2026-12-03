import { createContext, useCallback, useContext, useEffect, useMemo, useState, ReactNode } from "react";
import { de } from "./locales/de";

export type Lang = "en" | "de";
export type T = (text: string, vars?: Record<string, string | number>) => string;

// The English source text is the key; a missing entry falls back to it.
const dicts: Record<Lang, Record<string, string>> = { en: {}, de };

function initialLang(): Lang {
  try {
    const saved = localStorage.getItem("lang");
    if (saved === "en" || saved === "de") return saved;
  } catch { /* storage unavailable */ }
  return navigator.language?.toLowerCase().startsWith("de") ? "de" : "en";
}

interface I18n {
  lang: Lang;
  setLang: (l: Lang) => void;
  t: T;
}

const I18nContext = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setLang = useCallback((l: Lang) => {
    try { localStorage.setItem("lang", l); } catch { /* storage unavailable */ }
    setLangState(l);
  }, []);

  const value = useMemo<I18n>(() => {
    const dict = dicts[lang];
    const t: T = (text, vars) => {
      const s = Object.prototype.hasOwnProperty.call(dict, text) ? dict[text] : text;
      return vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : s;
    };
    return { lang, setLang, t };
  }, [lang, setLang]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

function useI18n(): I18n {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useT must be used within I18nProvider");
  return ctx;
}

export function useT(): T {
  return useI18n().t;
}

export function useLang(): Lang {
  return useI18n().lang;
}

export function LangSwitch() {
  const { lang, setLang } = useI18n();
  return (
    <span className="row" style={{ gap: 4 }}>
      {(["en", "de"] as Lang[]).map((l) => (
        <button
          key={l}
          type="button"
          className="icon-btn"
          onClick={() => setLang(l)}
          aria-pressed={lang === l}
          style={{ fontWeight: lang === l ? 700 : 400, opacity: lang === l ? 1 : 0.65 }}
        >
          {l.toUpperCase()}
        </button>
      ))}
    </span>
  );
}
