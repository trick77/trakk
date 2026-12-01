// The abusers list as the instance holds it: read only. What is listed (or,
// in shadow mode, would be), what expired, who fetched it and the host's
// own addresses, which it never holds.

import { type ReactNode, useState } from "react";
import {
  api,
  type AbuserFetch,
  type AbuserRow,
  type Abusers,
  type SelfAddr,
} from "./api";
import { SEP, networkKind, num, when } from "./format";
import { useApi } from "./hooks";
import { scopeKey } from "./lists";
import {
  CardHead,
  Empty,
  ErrorBox,
  mono,
  Panel,
  SectionHead,
  Skeleton,
} from "./ui";

// Expired rows shown before "Show all".
const EXPIRED_SHOWN = 5;
// Probe paths are request text: a long list is clipped, the title holds it.
const PROBES_CLIP = 80;

// Labels for the backend's words; an unknown one shows as it came.
const RULE: Record<string, string> = {
  prober: "Prober",
  scraper: "Scraper",
};
const LEVEL: Record<string, string> = {
  addr: "address",
  announced: "announced prefix",
};
const SOURCE: Record<string, string> = {
  dns: "DNS",
  iface: "interface",
  lookup: "lookup",
  fetcher: "fetcher",
};
const label = (m: Record<string, string>, k: string) =>
  Object.hasOwn(m, k) ? m[k] : k;

function Small({ children }: { children: ReactNode }) {
  return <span className="block text-[12px] text-muted">{children}</span>;
}

// A banner over the tables: notice or warning, in the ochre the dashboard
// marks the new and the pending with.
function Banner({ warn, children }: { warn?: boolean; children: ReactNode }) {
  return (
    <div
      role="status"
      className={`mb-3 rounded-ui border border-ochre/40 bg-ochre-wash px-4 py-3 text-[13.5px] ${warn ? "text-ochre" : "text-ink-dim"}`}
    >
      {children}
    </div>
  );
}

function Time({ at }: { at: string | null | undefined }) {
  return (
    <span className="font-mono text-[12.5px] whitespace-nowrap">
      {when(at)}
    </span>
  );
}

// The network as the backend names it ("AS64500 Name", its number in it), its
// kind beneath.
function Network({
  asn,
  network,
  kind,
}: {
  asn: number;
  network: string;
  kind?: string;
}) {
  return (
    <>
      {network || (asn ? `AS${asn}` : "") || (
        <span className="text-muted">unknown</span>
      )}
      {kind && <Small>{networkKind(kind)}</Small>}
    </>
  );
}

function Evidence({ r }: { r: AbuserRow }) {
  const probes = r.probes ?? [];
  const all = probes.join(", ");
  const clipped =
    all.length > PROBES_CLIP ? `${all.slice(0, PROBES_CLIP - 1)}…` : all;
  return (
    <>
      <span className="whitespace-nowrap">
        {num(r.requests)} {r.requests === 1 ? "request" : "requests"}
        {SEP}
        {num(r.keys)} {r.keys === 1 ? "key" : "keys"}
      </span>
      {clipped && (
        <span
          className="block font-mono text-[12px] wrap-anywhere text-muted"
          title={all}
        >
          {clipped}
        </span>
      )}
    </>
  );
}

function Listed({ rows }: { rows: AbuserRow[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="t">
        <thead>
          <tr>
            <th>Prefix</th>
            <th>Network</th>
            <th>Rule</th>
            <th>Level</th>
            <th>Evidence</th>
            <th className="n">Strike</th>
            <th>Decided</th>
            <th>Until</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.prefix} className={r.never ? "text-muted" : ""}>
              <td className="min-w-[140px]">
                {mono(r.prefix)}
                {r.never && <Small>never listed (own/protected)</Small>}
              </td>
              <td className="min-w-[120px]">
                <Network asn={r.asn} network={r.network} kind={r.kind} />
              </td>
              <td>{label(RULE, r.rule)}</td>
              <td className="text-[12.5px] whitespace-nowrap text-ink-dim">
                {label(LEVEL, r.level)}
              </td>
              <td className="min-w-[180px]">
                <Evidence r={r} />
              </td>
              <td className="n">{num(r.strikes)}</td>
              <td>
                <Time at={r.decided_at} />
              </td>
              <td>
                {r.served_at == null ? (
                  <span className="text-[12.5px] whitespace-nowrap text-muted">
                    starts at first fetch
                  </span>
                ) : (
                  <Time at={r.until_at} />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Expired({ rows }: { rows: AbuserRow[] }) {
  const [all, setAll] = useState(false);
  const shown = all ? rows : rows.slice(0, EXPIRED_SHOWN);
  return (
    <>
      <div className="overflow-x-auto">
        <table className="t">
          <thead>
            <tr>
              <th>Prefix</th>
              <th>Network</th>
              <th>Rule</th>
              <th>Evidence</th>
              <th className="n">Strike</th>
              <th>Expired</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => (
              <tr key={`${r.prefix}|${r.expired_at ?? ""}`}>
                <td className="min-w-[140px]">{mono(r.prefix)}</td>
                <td className="min-w-[120px]">
                  <Network asn={r.asn} network={r.network} kind={r.kind} />
                </td>
                <td>{label(RULE, r.rule)}</td>
                <td className="min-w-[180px]">
                  <Evidence r={r} />
                </td>
                <td className="n">{num(r.strikes)}</td>
                <td>
                  <Time at={r.expired_at} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {shown.length < rows.length && (
        <button
          type="button"
          className="link mt-2 ml-2.5"
          onClick={() => setAll(true)}
        >
          Show all {num(rows.length)} →
        </button>
      )}
    </>
  );
}

function Fetchers({ rows }: { rows: AbuserFetch[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="t">
        <thead>
          <tr>
            <th>Address</th>
            <th>First</th>
            <th>Last</th>
            <th className="n">Fetches</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr key={f.addr}>
              <td className="min-w-[140px]">{mono(f.addr)}</td>
              <td>
                <Time at={f.first_at} />
              </td>
              <td>
                <Time at={f.last_at} />
              </td>
              <td className="n">{num(f.fetches)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Own({ rows }: { rows: SelfAddr[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="t">
        <thead>
          <tr>
            <th>Address</th>
            <th>Found by</th>
            <th>Network</th>
            <th>Prefix</th>
            <th>Seen</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.addr}>
              <td className="min-w-[140px]">{mono(a.addr)}</td>
              <td className="text-[12.5px] whitespace-nowrap text-ink-dim">
                {label(SOURCE, a.source)}
              </td>
              <td className="min-w-[120px]">
                <Network asn={a.asn} network={a.network} />
              </td>
              <td className="min-w-[120px]">
                {a.prefix ? mono(a.prefix) : "–"}
              </td>
              <td>
                <Time at={a.seen_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// A card of the page: its table once loaded, the empty line without rows.
function Card({
  title,
  right,
  data,
  empty,
  children,
}: {
  title: string;
  right?: ReactNode;
  data: Abusers | null;
  empty: string;
  children: (d: Abusers) => ReactNode | null;
}) {
  const body = data && children(data);
  return (
    <Panel label={title} className="card mt-3">
      <CardHead title={title} right={right} />
      {!data ? <Skeleton h={120} /> : (body ?? <Empty>{empty}</Empty>)}
    </Panel>
  );
}

const count = (n: number, one: string, many: string) =>
  `${num(n)} ${n === 1 ? one : many}`;

export function AbusersPage() {
  const page = useApi<Abusers>(scopeKey("abusers"), (s) => api.abusers(s));
  const d = page.data;
  return (
    <>
      <SectionHead
        id="abusers"
        title="Abusers"
        lead="Networks the rules picked out from every site's traffic, and who fetches the list. Read only."
      />
      {page.error ? (
        <ErrorBox error={page.error} />
      ) : d && !d.enabled ? (
        <Panel label="Listed" className="card mt-3">
          <CardHead title="Listed" />
          <Empty>
            The abusers list is off: nothing is decided or served. Set{" "}
            {mono("BACKEND_ABUSERS_KEY_SHA256", false)} to the hash{" "}
            {mono("-new-abusers-key", false)} prints to turn it on.
          </Empty>
        </Panel>
      ) : (
        <>
          {d && !d.enforce && (
            <Banner>
              Shadow mode: nothing is served yet.{" "}
              <span className="font-mono text-[12.5px]">
                BACKEND_ABUSERS_ENFORCE=true
              </span>{" "}
              serves this list.
            </Banner>
          )}
          {d?.no_self && (
            <Banner warn>
              No public address of this host is known: the list is served empty.
            </Banner>
          )}
          <Card
            title="Listed"
            data={d}
            right={
              d && (
                <span>
                  {count(d.listed.length, "prefix", "prefixes")}
                  {!d.enforce && " it would hold"}
                </span>
              )
            }
            empty="No network is listed."
          >
            {(x) => (x.listed.length ? <Listed rows={x.listed} /> : null)}
          </Card>
          <Card
            title="Expired"
            data={d}
            right={<span>latest first</span>}
            empty="No listing has expired yet."
          >
            {(x) => (x.expired.length ? <Expired rows={x.expired} /> : null)}
          </Card>
          <Card
            title="Fetchers"
            data={d}
            right={<span>who fetched the list</span>}
            empty="Nobody has fetched the list yet."
          >
            {(x) => (x.fetches.length ? <Fetchers rows={x.fetches} /> : null)}
          </Card>
          <Card
            title="Own addresses"
            data={d}
            right={<span>never listed</span>}
            empty="No address of this host is known."
          >
            {(x) => (x.self.length ? <Own rows={x.self} /> : null)}
          </Card>
        </>
      )}
    </>
  );
}
