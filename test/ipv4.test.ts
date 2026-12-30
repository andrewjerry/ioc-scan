import { describe, expect, it } from "vitest";

import {
  canonicalizeIPv4Cidr,
  classifyIPv4,
  classifyIPv4Cidr,
  formatIPv4FromBigInt,
  parseIPv4ToBigInt,
  parsePublicIPv4,
  parsePublicIPv4Cidr,
} from "../src/ipv4.js";

describe("parsePublicIPv4", () => {
  it("accepts and canonicalizes ordinary public addresses", () => {
    expect(parsePublicIPv4("8.8.8.8")).toEqual({ ok: true, address: "8.8.8.8" });
    expect(parsePublicIPv4("  1.1.1.1  ")).toEqual({ ok: true, address: "1.1.1.1" });
  });

  it.each([
    "not-an-ip",
    "1.2.3",
    "1.2.3.4.5",
    "1.2.3.256",
    "01.2.3.4",
    "1.2.3.04",
    "1.2.3.-4",
    "0x7f000001",
    "2130706433",
    "127.1",
    "",
  ])("rejects invalid or non-canonical input %s", (input) => {
    expect(parsePublicIPv4(input)).toEqual({ ok: false, reason: "invalid" });
  });

  it.each([
    ["10.0.0.1", "private-use"],
    ["172.16.5.1", "private-use"],
    ["192.168.1.1", "private-use"],
    ["127.0.0.1", "loopback"],
    ["169.254.1.1", "link-local"],
    ["100.64.0.1", "CGNAT/shared address space"],
    ["192.0.2.1", "documentation TEST-NET-1"],
    ["198.51.100.1", "documentation TEST-NET-2"],
    ["203.0.113.1", "documentation TEST-NET-3"],
    ["198.18.0.1", "benchmarking"],
    ["224.0.0.1", "multicast"],
    ["255.255.255.255", "reserved/broadcast"],
    ["0.0.0.0", "this network"],
    ["192.31.196.1", "AS112-v4"],
    ["192.52.193.1", "AMT"],
    ["192.175.48.1", "Direct Delegation AS112"],
  ])("rejects reserved address %s (%s)", (input) => {
    expect(parsePublicIPv4(input)).toEqual({ ok: false, reason: "reserved" });
  });

  it.each([
    ["10.0.0.1", "private"],
    ["100.64.0.1", "cgnat"],
    ["127.0.0.1", "loopback"],
    ["169.254.1.1", "link_local"],
    ["192.0.2.1", "documentation"],
    ["192.31.196.1", "special_use"],
    ["192.52.193.1", "special_use"],
    ["192.175.48.1", "special_use"],
    ["224.0.0.1", "multicast"],
  ] as const)("classifies %s as %s", (input, networkClass) => {
    expect(classifyIPv4(input)).toMatchObject({ ok: true, networkClass });
  });

  it("round-trips BigInt conversions accurately", () => {
    const value = parseIPv4ToBigInt("198.51.100.42");
    expect(value).not.toBeNull();
    if (value !== null) {
      expect(formatIPv4FromBigInt(value)).toBe("198.51.100.42");
    }
  });
});

describe("parsePublicIPv4Cidr", () => {
  it("canonicalizes host bits to the network address", () => {
    expect(parsePublicIPv4Cidr("104.16.5.5/12")).toEqual({
      ok: true,
      cidr: "104.16.0.0/12",
    });
    expect(canonicalizeIPv4Cidr("192.0.2.42/24")).toBe("192.0.2.0/24");
  });

  it("classifies private networks and rejects invalid prefixes", () => {
    expect(classifyIPv4Cidr("10.1.2.3/8")).toMatchObject({
      ok: true,
      cidr: "10.0.0.0/8",
      networkClass: "private",
    });
    expect(parsePublicIPv4Cidr("10.1.2.3/8")).toEqual({ ok: false, reason: "reserved" });
    expect(parsePublicIPv4Cidr("104.16.5.5/33")).toEqual({ ok: false, reason: "invalid" });
  });

  it("rejects public-starting CIDRs that overlap reserved blocks", () => {
    for (const value of ["8.0.0.0/6", "203.0.0.0/16", "128.0.0.0/1"]) {
      expect(parsePublicIPv4Cidr(value)).toEqual({ ok: false, reason: "reserved" });
    }
  });
});
