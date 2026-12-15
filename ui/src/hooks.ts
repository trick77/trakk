import {
  type RefObject,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

export type Loaded<T> = {
  data: T | null;
  error: Error | null;
  // True until the answer for the current key is in. Data meanwhile is the
  // previous answer when it has the same owner, so a refetch does not empty
  // (and re-animate) a panel; the panel marks itself busy instead.
  loading: boolean;
};

// How long a kept answer is shown again without asking: a range switched
// away from and back to within it costs no request.
export const KEPT_MS = 60_000;
const KEPT_MAX = 200;

// The kept answers, by key, oldest first (a Map keeps insertion order).
const keptAnswers = new Map<
  string,
  { owner: string | undefined; data: unknown; at: number; id: number }
>();

let clock = () => Date.now();
// Names each kept answer: two answered on the same clock reading differ.
let keptId = 0;

function keptAnswer(key: string, owner: string | undefined) {
  const k = keptAnswers.get(key);
  if (!k || k.owner !== owner || clock() - k.at >= KEPT_MS) return null;
  return k;
}

function keep(key: string, owner: string | undefined, data: unknown) {
  const id = ++keptId;
  keptAnswers.delete(key);
  keptAnswers.set(key, { owner, data, at: clock(), id });
  for (const old of keptAnswers.keys()) {
    if (keptAnswers.size <= KEPT_MAX) break;
    keptAnswers.delete(old);
  }
  return id;
}

// forgetKept drops every kept answer (tests); now, when given, is the clock
// their age is read on from then on: a fixed one ages none while a test runs.
export function forgetKept(now?: () => number) {
  keptAnswers.clear();
  if (now) clock = now;
}

// useApi loads once per key (null: nothing to load) and aborts the
// previous request when the key changes, so a late answer never lands.
// owner says whose data it is (the site): another owner's answer is never
// handed out for this key, not even while this one loads. reuse: an answer
// to the same key and owner younger than KEPT_MS is shown at once, unasked
// (read-only panels; never one a page changes and reloads).
export function useApi<T>(
  key: string | null,
  load: (signal: AbortSignal) => Promise<T>,
  owner?: string,
  reuse = false,
): Loaded<T> {
  const [state, setState] = useState<{
    key: string | null;
    owner: string | undefined;
    data: T | null;
    error: Error | null;
    // The kept answer data is; 0: none.
    id: number;
  }>({ key: null, owner: undefined, data: null, error: null, id: 0 });
  const run = useEffectEvent((signal: AbortSignal) => load(signal));
  // A kept answer newer than what is shown is taken while rendering, so the
  // panel never shows a loading state for it. Only what this state took from
  // the kept answers saves a request: an older answer of its own is asked
  // for again.
  const k = reuse && key != null ? keptAnswer(key, owner) : null;
  if (k && (state.key !== key || state.owner !== owner || state.id !== k.id)) {
    setState({ key, owner, data: k.data as T, error: null, id: k.id });
  }
  useEffect(() => {
    if (key == null) return;
    if (reuse && keptAnswer(key, owner)) return;
    const ctl = new AbortController();
    run(ctl.signal).then(
      (data) => {
        if (ctl.signal.aborted) return;
        const id = reuse ? keep(key, owner, data) : 0;
        setState({ key, owner, data, error: null, id });
      },
      (error: Error) => {
        if (!ctl.signal.aborted)
          setState({ key, owner, data: null, error, id: 0 });
      },
    );
    return () => ctl.abort();
  }, [key, owner, reuse]);
  const mine = key != null && state.key === key;
  const kept = key != null && owner != null && state.owner === owner;
  return {
    data: mine || kept ? state.data : null,
    error: mine ? state.error : null,
    loading: key != null && !mine,
  };
}

// The width of an element, followed on resize. jsdom has no layout and no
// ResizeObserver: there the fallback stands.
export function useWidth(
  ref: RefObject<HTMLElement | null>,
  fallback: number,
): number {
  const [w, setW] = useState(fallback);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      const cw = Math.round(entries[0]?.contentRect.width ?? 0);
      if (cw > 0) setW(cw);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return w;
}

// Pages after the first, appended by "Load more" or "Load earlier"; they
// belong to one query (key) and are dropped when it changes. Only the
// latest request of the current query lands: an answer to an older one,
// or to a query since left, is thrown away.
export function useMore<T>(key: string) {
  const [more, setMore] = useState<{ key: string; items: T[]; next: string }>({
    key: "",
    items: [],
    next: "",
  });
  // The query whose next page is loading.
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<{ key: string; e: Error } | null>(null);
  // Forget the pages when the query changes, also on a way back to it.
  const [seen, setSeen] = useState(key);
  if (seen !== key) {
    setSeen(key);
    setMore({ key: "", items: [], next: "" });
    setBusy(null);
    setError(null);
  }
  const seq = useRef(0);
  useEffect(() => {
    seq.current++;
  }, [key]);
  const load = (fetchPage: () => Promise<{ items: T[]; next: string }>) => {
    const id = ++seq.current;
    setBusy(key);
    setError(null);
    fetchPage().then(
      (p) => {
        if (id !== seq.current) return;
        setMore((m) => ({
          key,
          items: [...(m.key === key ? m.items : []), ...p.items],
          next: p.next,
        }));
        setBusy(null);
      },
      (e: Error) => {
        if (id !== seq.current) return;
        setError({ key, e });
        setBusy(null);
      },
    );
  };
  const mine = more.key === key;
  return {
    items: mine ? more.items : [],
    // null: nothing loaded beyond the first page, its own next stands.
    next: mine ? more.next : null,
    busy: busy === key,
    error: error?.key === key ? error.e : null,
    load,
  };
}

// A value that follows its input after a pause, for search boxes.
export function useDebounced<T>(v: T, ms: number): T {
  const [d, setD] = useState(v);
  useEffect(() => {
    const t = setTimeout(() => setD(v), ms);
    return () => clearTimeout(t);
  }, [v, ms]);
  return d;
}
