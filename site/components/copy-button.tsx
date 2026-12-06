'use client';
// The landing page's only client code besides the layout's search: copy a
// step of the paste checklist. No inline handler; React binds it.
import { useEffect, useState } from 'react';

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  // "Copied" goes back to "Copy" after two seconds; a failure stays shown.
  useEffect(() => {
    if (state !== 'copied') return;
    const t = setTimeout(() => setState('idle'), 2000);
    return () => clearTimeout(t);
  }, [state]);
  return (
    <button
      type="button"
      className="rounded-md border border-fd-border bg-fd-background px-2.5 py-1 text-xs font-medium text-fd-foreground hover:bg-fd-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-fd-primary"
      aria-label={`Copy ${label}`}
      onClick={() => {
        // Without a secure context navigator.clipboard is undefined and the
        // call throws before any promise exists.
        try {
          navigator.clipboard.writeText(text).then(
            () => setState('copied'),
            () => setState('failed'),
          );
        } catch {
          setState('failed');
        }
      }}
    >
      <span aria-live="polite">{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : 'Copy'}</span>
    </button>
  );
}
