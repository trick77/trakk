import type { ListRow } from "./api";
import { ms, num, pct } from "./format";
import { type Col, TopList, changeCol } from "./lists";
import { mono, SectionHead, useDash } from "./ui";

// A site's calls: server requests but 404s and refusals without a route, per endpoint (route and
// operation), account and reason to fail. On pages that count every class: an
// API's callers are programs, and a website's failure is one whoever called.

const failed: Col = {
  head: "Failed",
  num: true,
  cell: (r) => (
    <span className={r.failed ? "text-ochre" : ""}>{pct(r.failed)}</span>
  ),
};
const keyed = (head: string): Col => ({
  head,
  cell: (r: ListRow) => mono(r.label),
});
const calls: Col = { head: "Calls", num: true, cell: (r) => num(r.value) };
const addresses: Col = {
  head: "Addresses",
  num: true,
  cell: (r) => num(r.second),
};

function EndpointsPanel() {
  const { openLog } = useDash();
  return (
    <TopList
      id="endpoints-panel"
      title="Endpoints"
      sources={["server"]}
      tabs={[{ key: "endpoints", label: "Endpoints", dim: "endpoints" }]}
      cols={[
        keyed("Endpoint"),
        calls,
        addresses,
        failed,
        { head: "Median", num: true, cell: (r) => ms(r.p50) },
        { head: "95th", num: true, cell: (r) => ms(r.p95) },
        changeCol,
      ]}
      onRow={(r) => openLog({ endpoint: r.key })}
      empty="No calls in this range."
    />
  );
}

function FailuresPanel() {
  const { openLog } = useDash();
  return (
    <TopList
      id="failures-panel"
      title="Failures"
      sources={["server"]}
      tabs={[{ key: "failures", label: "Failures", dim: "failures" }]}
      cols={[
        keyed("Reason"),
        { ...calls, head: "Count" },
        addresses,
        changeCol,
      ]}
      onRow={(r) => openLog({ failure: r.key })}
      empty="No call failed in this range."
    />
  );
}

// A website's server, beside its pages: its endpoints and why their calls
// fail (a sign-in answered 200 is told by its reason alone).
export function Endpoints() {
  return (
    <>
      <EndpointsPanel />
      <div className="mt-3">
        <FailuresPanel />
      </div>
    </>
  );
}

// An API's own page.
export function ApiSection() {
  const { openLog } = useDash();
  return (
    <>
      <SectionHead
        id="content"
        title="API"
        lead="What is called, by which accounts, how long it takes and why it fails. Every class of client; 404s and refusals without a route are no calls."
        sources={["server"]}
      />
      <EndpointsPanel />
      <div className="mt-3 grid grid-cols-1 gap-3 min-[1000px]:grid-cols-2">
        <TopList
          id="accounts-panel"
          title="Accounts"
          sources={["server"]}
          tabs={[{ key: "accounts", label: "Accounts", dim: "accounts" }]}
          cols={[keyed("Account"), calls, addresses, failed, changeCol]}
          onRow={(r) => openLog({ account: r.key, calls: "1" })}
          empty="No call of an account in this range."
        />
        <FailuresPanel />
      </div>
      <div className="mt-3">
        <TopList
          id="agents-panel"
          title="Clients"
          sources={["server"]}
          tabs={[{ key: "agents", label: "Clients", dim: "agents" }]}
          cols={[keyed("Client"), calls, addresses, failed, changeCol]}
          empty="No calls in this range."
        />
      </div>
    </>
  );
}
