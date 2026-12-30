import { describe, expect, it } from "vitest";

import {
  canonicalizeIPv6Cidr,
  classifyIPv6,
  classifyIPv6Cidr,
  parsePublicIPv6,
  parsePublicIPv6Cidr,
} from "../src/ipv6.js";

describe("parsePublicIPv6", () => {
  it.each([
    ["2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"],
    ["2606:4700:4700:0000:0000:0000:0000:1111", "2606:4700:4700::1111"],
    ["2a00:1450:4001:081b:0000:0000:0000:200e", "2a00:1450:4001:81b::200e"],
  ])("canonicalizes %s to %s", (input, canonical) => {
    expect(parsePublicIPv6(input)).toEqual({ ok: true, address: canonical });
  });

  it.each([
    "::1",
    "fe80::1",
    "fc00::1",
    "ff02::1",
    "2001:db8::1",
    "2001::1",
    "100:0:0:1::1",
    "2001:1::1",
    "2001:1::2",
    "2001:1::3",
    "::ffff:8.8.8.8",
    "::ffff:192.0.2.1",
    "fe80::1%eth0",
    "fe80::1%25eth0",
    "2001:4860::1%en0",
    "2001:4860::1::2",
    "2001:::1",
    "",
  ])("rejects reserved, zone-scoped, embedded, or invalid %s", (input) => {
    expect(parsePublicIPv6(input).ok).toBe(false);
  });

  it("uses the leftmost longest zero run required by RFC 5952", () => {
    expect(parsePublicIPv6("2001:4860:0:0:1:0:0:1")).toEqual({
      ok: true,
      address: "2001:4860::1:0:0:1",
    });
  });

  it.each([
    ["::", "unspecified"],
    ["::1", "loopback"],
    ["fc00::1", "unique_local"],
    ["fe80::1", "link_local"],
    ["ff02::1", "multicast"],
    ["2001:db8::1", "documentation"],
    ["3fff::1", "documentation"],
    ["64:ff9b::1", "special_use"],
    ["100::1", "special_use"],
    ["100:0:0:1::1", "special_use"],
    ["2001:1::1", "special_use"],
    ["2001:1::2", "special_use"],
    ["2001:1::3", "special_use"],
    ["2001:2::1", "special_use"],
    ["2002::1", "special_use"],
    ["2620:4f:8000::1", "special_use"],
    ["5f00::1", "special_use"],
  ] as const)("classifies %s as %s", (input, networkClass) => {
    expect(classifyIPv6(input)).toMatchObject({ ok: true, networkClass });
  });
});

describe("parsePublicIPv6Cidr", () => {
  it("canonicalizes IPv6 host bits to the declared network", () => {
    expect(parsePublicIPv6Cidr("2606:4700:4700::1111/48")).toEqual({
      ok: true,
      cidr: "2606:4700:4700::/48",
    });
    expect(canonicalizeIPv6Cidr("2001:0db8::1234/32")).toBe("2001:db8::/32");
  });

  it("keeps unique-local CIDRs non-public and rejects malformed prefixes", () => {
    expect(classifyIPv6Cidr("fd00::1234/8")).toMatchObject({
      ok: true,
      cidr: "fd00::/8",
      networkClass: "unique_local",
    });
    expect(parsePublicIPv6Cidr("fd00::1234/8")).toEqual({ ok: false, reason: "reserved" });
    expect(parsePublicIPv6Cidr("2606:4700::/129")).toEqual({ ok: false, reason: "invalid" });
  });

  it("rejects public-starting CIDRs that overlap reserved blocks", () => {
    for (const value of ["2000::/15", "2600::/10", "2001:c00::/22"]) {
      expect(parsePublicIPv6Cidr(value)).toEqual({ ok: false, reason: "reserved" });
    }
  });
});
