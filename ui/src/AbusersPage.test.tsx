import { describe, expect, it } from "vitest";
import { ladder, widePrefix } from "./AbusersPage";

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
