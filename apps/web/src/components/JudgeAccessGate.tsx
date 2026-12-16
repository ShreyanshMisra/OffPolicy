import { useEffect, useRef, useState } from "react";
import { setAccessCodePrompt } from "../lib/api";
import { Button } from "./ui";

/**
 * Shown only when the server enforces OFFPOLICY_JUDGE_ACCESS_CODE and a request comes back 401. The code is exchanged
 * at POST /api/auth/session for a token bound to this browser session; it is kept in this tab's sessionStorage only.
 */
export function JudgeAccessGate() {
  const [pending, setPending] = useState<{ retry: boolean; resolve: (code: string | null) => void } | null>(null);
  const [code, setCode] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setAccessCodePrompt(
      (retry) =>
        new Promise<string | null>((resolve) => {
          setCode("");
          setPending({ retry, resolve });
        }),
    );
    return () => setAccessCodePrompt(null);
  }, []);

  useEffect(() => {
    if (pending) inputRef.current?.focus();
  }, [pending]);

  if (!pending) return null;
  const finish = (value: string | null) => {
    pending.resolve(value);
    setPending(null);
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-night/80 px-4" role="dialog" aria-modal="true" aria-labelledby="judge-gate-title">
      <form
        className="w-full max-w-md space-y-4 rounded-xl border border-signal/40 bg-surface p-6"
        data-testid="judge-access-gate"
        onSubmit={(e) => {
          e.preventDefault();
          if (code.trim()) finish(code.trim());
        }}
      >
        <div>
          <div className="label-eyebrow">Judge access</div>
          <h2 id="judge-gate-title" className="display mt-1 text-lg font-700">
            Enter the judge access code
          </h2>
          <p className="mt-2 text-sm text-fg-muted">
            This deployment only accepts actions from authorised judges. The code is exchanged for a token tied to this
            browser tab.
          </p>
          <p dir="rtl" lang="ar" className="rtl mt-2 text-sm text-fg-muted">
            لا تقبل هذه النسخة أي إجراء إلا من المحكّمين المصرّح لهم. أدخل رمز الدخول ليتم استبداله برمز مرتبط بهذه
            الجلسة.
          </p>
        </div>
        {pending.retry && (
          <p className="mono text-xs text-threat" data-testid="judge-access-invalid">
            That code was not accepted. · لم يُقبل الرمز.
          </p>
        )}
        <input
          ref={inputRef}
          type="password"
          autoComplete="off"
          value={code}
          onChange={(e) => setCode(e.target.value)}
          aria-label="Judge access code"
          data-testid="judge-access-input"
          className="mono w-full rounded-lg border border-line-soft bg-night/70 px-3 py-2 text-sm text-fg outline-none focus:border-signal"
        />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" type="button" onClick={() => finish(null)} data-testid="judge-access-cancel">
            Cancel
          </Button>
          <Button type="submit" disabled={!code.trim()} data-testid="judge-access-submit">
            Unlock
          </Button>
        </div>
      </form>
    </div>
  );
}
