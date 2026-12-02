import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Addresses, Errors, Prefixes, ladder, widePrefix } from "./AbusersPage";
import type { Abusers } from "./api";
import { SEP, num, when } from "./format";
import { fixtureFetch } from "./fixtures";

describe("abusers fetchers", () => {
  it("names each fetcher's key and a dash for the own addresses", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    render(<Addresses d={d} />);
    const rows = screen.getAllByRole("row").slice(1);
    const cells = (addr: string) => {
      const row = rows.find((r) => within(r).queryByText(addr));
      expect(row).toBeDefined();
      return within(row!)
        .getAllByRole("cell")
        .map((c) => c.textContent);
    };
    screen.getByRole("columnheader", { name: "Key" });
    expect(cells("192.0.2.10").slice(1, 3)).toEqual(["Fetcher", "3f9a1c07"]);
    expect(cells("198.51.100.40").slice(1, 3)).toEqual(["Fetcher", "b84e52d1"]);
    expect(cells("2001:db8::1")[2]).toBe("–");
  });

  it("names a site's address by its domain and counts it apart", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const { rerender } = render(<Addresses d={d} />);
    const row = screen
      .getAllByRole("row")
      .find((r) => within(r).queryByText("192.0.2.80"))!;
    const cells = within(row).getAllByRole("cell");
    expect(cells[1].textContent).toBe(`Site${SEP}lens.example.com`);
    expect(cells[2].textContent).toBe("–");
    screen.getByText(/^This host · DNS$/);
    const head = () => screen.getByText(/own address/).textContent;
    expect(head()).toBe(`2 own addresses${SEP}2 fetchers${SEP}1 site address`);

    // Two sites' addresses; none: the part is gone.
    const site = d.self.find((a) => a.host)!;
    const more = { ...site, addr: "192.0.2.81", host: "x.example" };
    rerender(<Addresses d={{ ...d, self: [...d.self, more] }} />);
    expect(head()).toBe(
      `2 own addresses${SEP}2 fetchers${SEP}2 site addresses`,
    );
    rerender(<Addresses d={{ ...d, self: d.self.filter((a) => !a.host) }} />);
    expect(head()).toBe(`2 own addresses${SEP}2 fetchers`);
  });

  it("neither counts a fetcher's own row nor shows it twice", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const own = d.self.find((a) => !a.host)!;
    const fetcher = { ...own, addr: "192.0.2.10", source: "fetcher" };
    render(<Addresses d={{ ...d, self: [...d.self, fetcher] }} />);
    expect(screen.getByText(/own address/).textContent).toBe(
      `2 own addresses${SEP}2 fetchers${SEP}1 site address`,
    );
    const rows = screen
      .getAllByRole("row")
      .filter((r) => within(r).queryByText("192.0.2.10"));
    expect(rows).toHaveLength(1);
    expect(within(rows[0]).getAllByRole("cell")[1].textContent).toBe("Fetcher");
  });
});

describe("abusers evidence", () => {
  it("shows the 429s and the 404s a prefix was listed for, none without", async () => {
    const d = (await (
      await fixtureFetch()("/api/dash/abusers")
    ).json()) as Abusers;
    const row = (prefix: string) => d.listed.find((r) => r.prefix === prefix)!;
    const { container, rerender } = render(
      <Errors r={row("2001:db8:4f2a::/48")} />,
    );
    expect(container.textContent).toBe(`${num(1340)}× 429`);
    rerender(<Errors r={row("2001:db8:ff00:1::/64")} />);
    expect(container.textContent).toBe("870× 404");
    rerender(
      <Errors r={{ ...row("198.51.100.23/32"), too_many: 5, not_found: 9 }} />,
    );
    expect(container.textContent).toBe(`5× 429${SEP}9× 404`);
    rerender(<Errors r={row("198.51.100.23/32")} />);
    expect(container.textContent).toBe("");
  });
});

describe("abusers ladder", () => {
  it("tells a single address from a wider prefix", () => {
    expect(widePrefix("198.51.100.23/32")).toBe(false);
    expect(widePrefix("198.51.100.0/24")).toBe(true);
    expect(widePrefix("2001:db8:1:2::/64")).toBe(false);
    expect(widePrefix("2001:db8:1:2::1/128")).toBe(false);
    expect(widePrefix("2001:db8:4f2a::/48")).toBe(true);
    expect(widePrefix("198.51.100.23")).toBe(false);
  });

  it("starts a single address at 3 days and a wider prefix a step lower", () => {
    expect(ladder("198.51.100.23/32", 1)).toEqual({
      days: [3, 14, 60, 180],
      step: 0,
    });
    expect(ladder("198.51.100.23/32", 2).step).toBe(1);
    expect(ladder("2001:db8:4f2a::/48", 1)).toEqual({
      days: [1, 3, 14, 60, 180],
      step: 0,
    });
    expect(ladder("2001:db8:4f2a::/48", 3).step).toBe(2);
  });

  it("stays on the last step past the ladder's end and never before its first", () => {
    expect(ladder("198.51.100.23/32", 9).step).toBe(3);
    expect(ladder("203.0.113.0/24", 9).step).toBe(4);
    expect(ladder("203.0.113.0/24", 0).step).toBe(0);
  });
});

describe("abusers sort", () => {
  const load = async () =>
    (await (await fixtureFetch()("/api/dash/abusers")).json()) as Abusers;
  // The prefixes as the table shows them, top to bottom.
  const order = () =>
    screen
      .getAllByRole("button", { expanded: false })
      .map((b) => b.textContent?.replace(/^[▸▾]/, ""));
  const sortBy = (name: string) =>
    fireEvent.click(
      within(screen.getByRole("group", { name: "Sort" })).getByRole("button", {
        name,
      }),
    );

  it("orders the listed rows by last seen, requests and strikes", async () => {
    const d = await load();
    render(<Prefixes d={d} now={Date.now()} />);
    const a = "198.51.100.23/32";
    const b = "2001:db8:4f2a::/48";
    const c = "2001:db8:ff00:1::/64";
    expect(order()).toEqual([a, b, c]);
    sortBy("Last seen");
    expect(order()).toEqual([b, a, c]);
    sortBy("Most requests");
    expect(order()).toEqual([b, c, a]);
    sortBy("Most strikes");
    expect(order()).toEqual([c, a, b]);
    sortBy("Prefix");
    expect(order()).toEqual([a, b, c]);
  });

  it("shows each row's last seen, a dash when unknown", async () => {
    const d = await load();
    render(<Prefixes d={d} now={Date.now()} />);
    screen.getByRole("columnheader", { name: "Last seen" });
    const seen = (prefix: string) => {
      const row = screen
        .getAllByRole("row")
        .find((r) => within(r).queryByText(prefix))!;
      const head = screen
        .getAllByRole("columnheader")
        .findIndex((h) => h.textContent === "Last seen");
      return within(row).getAllByRole("cell")[head].textContent;
    };
    const r = d.listed.find((x) => x.prefix === "198.51.100.23/32")!;
    expect(seen("198.51.100.23/32")).toBe(when(r.last_seen_at));
    expect(seen("2001:db8:ff00:1::/64")).toBe("–");
  });

  it("names the server's order Ended under the expired filter", async () => {
    const d = await load();
    render(<Prefixes d={d} now={Date.now()} />);
    const sort = screen.getByRole("group", { name: "Sort" });
    within(sort).getByRole("button", { name: "Prefix" });
    fireEvent.click(
      within(screen.getByRole("group", { name: "Show" })).getByRole("button", {
        name: /^Expired/,
      }),
    );
    within(sort).getByRole("button", { name: "Ended" });
    expect(within(sort).queryByRole("button", { name: "Prefix" })).toBeNull();
  });

  it("cuts the expired rows after sorting", async () => {
    const d = await load();
    const e = d.expired[0];
    // Seven expired rows, the server's order by end; requests grow down the
    // list, so the busiest two sit below the cut until sorted.
    const expired = Array.from({ length: 7 }, (_, i) => ({
      ...e,
      prefix: `203.0.113.${i}/32`,
      requests: 100 + i,
    }));
    render(<Prefixes d={{ ...d, expired }} now={Date.now()} />);
    fireEvent.click(
      within(screen.getByRole("group", { name: "Show" })).getByRole("button", {
        name: /^Expired/,
      }),
    );
    expect(order()).toEqual([0, 1, 2, 3, 4].map((i) => `203.0.113.${i}/32`));
    sortBy("Most requests");
    expect(order()).toEqual([6, 5, 4, 3, 2].map((i) => `203.0.113.${i}/32`));
    fireEvent.click(screen.getByRole("button", { name: /^Show all 7/ }));
    expect(order()).toEqual(
      [6, 5, 4, 3, 2, 1, 0].map((i) => `203.0.113.${i}/32`),
    );
  });
});
