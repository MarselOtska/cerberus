'use client';
// Opens the layout's search dialog from the landing page's own navigation.
import { useSearchContext } from 'fumadocs-ui/contexts/search';

export function SearchButton() {
  const { setOpenSearch } = useSearchContext();
  return (
    <button
      type="button"
      onClick={() => setOpenSearch(true)}
      className="focus-ring flex h-9 items-center gap-2 rounded-lg border border-white/5 bg-white/5 px-3 text-sm text-secondary-text transition-colors hover:text-white"
    >
      <svg viewBox="0 0 16 16" className="size-4" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
        <circle cx="7" cy="7" r="4.5" />
        <path d="m10.5 10.5 3 3" />
      </svg>
      <span className="hidden sm:inline">Search</span>
      <kbd className="hidden font-mono text-xs text-muted-text sm:inline">⌘K</kbd>
    </button>
  );
}
