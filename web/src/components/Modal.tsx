import { createContext, useCallback, useContext, useState, ReactNode, FormEvent } from "react";
import { useT } from "../i18n";

// A small in-app modal system replacing window.confirm/prompt: confirm() and
// prompt() return promises that resolve when the user acts, so calling code
// reads the same as before but the UI is a real, styled dialog.

interface ConfirmOptions {
  title: string;
  body?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
}
interface PromptOptions {
  title: string;
  body?: ReactNode;
  label?: string;
  placeholder?: string;
  initial?: string;
  confirmLabel?: string;
}

interface ModalApi {
  confirm: (o: ConfirmOptions) => Promise<boolean>;
  prompt: (o: PromptOptions) => Promise<string | null>;
}

const ModalContext = createContext<ModalApi | null>(null);

export function useModal(): ModalApi {
  const ctx = useContext(ModalContext);
  if (!ctx) throw new Error("useModal must be used within ModalProvider");
  return ctx;
}

type State =
  | { kind: "confirm"; opts: ConfirmOptions; resolve: (v: boolean) => void }
  | { kind: "prompt"; opts: PromptOptions; resolve: (v: string | null) => void }
  | null;

export function ModalProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>(null);

  const confirm = useCallback(
    (opts: ConfirmOptions) => new Promise<boolean>((resolve) => setState({ kind: "confirm", opts, resolve })),
    [],
  );
  const prompt = useCallback(
    (opts: PromptOptions) => new Promise<string | null>((resolve) => setState({ kind: "prompt", opts, resolve })),
    [],
  );

  function close() { setState(null); }

  return (
    <ModalContext.Provider value={{ confirm, prompt }}>
      {children}
      {state && (
        <div className="modal-backdrop" onMouseDown={(e) => {
          // Click outside cancels.
          if (e.target === e.currentTarget) {
            if (state.kind === "confirm") state.resolve(false);
            else state.resolve(null);
            close();
          }
        }}>
          {state.kind === "confirm" ? (
            <ConfirmDialog opts={state.opts} onDone={(v) => { state.resolve(v); close(); }} />
          ) : (
            <PromptDialog opts={state.opts} onDone={(v) => { state.resolve(v); close(); }} />
          )}
        </div>
      )}
    </ModalContext.Provider>
  );
}

function ConfirmDialog({ opts, onDone }: { opts: ConfirmOptions; onDone: (v: boolean) => void }) {
  const t = useT();
  return (
    <div className="modal" role="dialog" aria-modal="true">
      <h3 className="modal-title">{opts.title}</h3>
      {opts.body && <div className="modal-body">{opts.body}</div>}
      <div className="modal-actions">
        <button className="btn" onClick={() => onDone(false)} autoFocus>{opts.cancelLabel || t("Cancel")}</button>
        <button className={`btn ${opts.danger ? "danger" : "primary"}`} onClick={() => onDone(true)}>
          {opts.confirmLabel || "OK"}
        </button>
      </div>
    </div>
  );
}

function PromptDialog({ opts, onDone }: { opts: PromptOptions; onDone: (v: string | null) => void }) {
  const t = useT();
  const [value, setValue] = useState(opts.initial || "");
  function submit(e: FormEvent) { e.preventDefault(); onDone(value); }
  return (
    <form className="modal" role="dialog" aria-modal="true" onSubmit={submit}>
      <h3 className="modal-title">{opts.title}</h3>
      {opts.body && <div className="modal-body">{opts.body}</div>}
      <div className="field" style={{ marginTop: 8 }}>
        {opts.label && <label>{opts.label}</label>}
        <input value={value} onChange={(e) => setValue(e.target.value)} placeholder={opts.placeholder} autoFocus />
      </div>
      <div className="modal-actions">
        <button type="button" className="btn" onClick={() => onDone(null)}>{t("Cancel")}</button>
        <button type="submit" className="btn primary">{opts.confirmLabel || "OK"}</button>
      </div>
    </form>
  );
}
