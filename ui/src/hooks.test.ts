import { renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { KEPT_MS, forgetKept, useApi } from "./hooks";

describe("useApi's kept answers", () => {
  it("shows a newer kept answer over its own older one, and asks for none", async () => {
    let now = 0;
    forgetKept(() => now);
    let answer = "first";
    let asked = 0;
    const load = () => {
      asked++;
      return Promise.resolve(answer);
    };
    const x = renderHook(() => useApi("k", load, "site", true));
    await waitFor(() => expect(x.result.current.data).toBe("first"));
    // Past its age: another panel on the same key asks again.
    now = KEPT_MS + 1;
    answer = "second";
    const y = renderHook(() => useApi("k", load, "site", true));
    await waitFor(() => expect(y.result.current.data).toBe("second"));
    expect(asked).toBe(2);
    // The first panel, rendered again, shows the newer answer.
    x.rerender();
    expect(x.result.current).toEqual({
      data: "second",
      error: null,
      loading: false,
    });
    // A third panel takes it at once, unasked.
    const z = renderHook(() => useApi("k", load, "site", true));
    expect(z.result.current.data).toBe("second");
    expect(z.result.current.loading).toBe(false);
    expect(asked).toBe(2);
  });

  it("asks again once the kept answer is past its age", async () => {
    let now = 0;
    forgetKept(() => now);
    let asked = 0;
    const load = () => Promise.resolve(++asked);
    const a = renderHook(({ key }) => useApi(key, load, "site", true), {
      initialProps: { key: "a" },
    });
    await waitFor(() => expect(a.result.current.data).toBe(1));
    a.rerender({ key: "b" });
    await waitFor(() => expect(a.result.current.data).toBe(2));
    // Back within the age: no request.
    a.rerender({ key: "a" });
    expect(a.result.current).toEqual({ data: 1, error: null, loading: false });
    a.rerender({ key: "b" });
    // Back past it: asked anew, the old answer kept on screen meanwhile.
    now = KEPT_MS;
    a.rerender({ key: "a" });
    expect(a.result.current.loading).toBe(true);
    await waitFor(() => expect(a.result.current.data).toBe(3));
  });
});
