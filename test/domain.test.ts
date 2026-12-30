import { describe, expect, it } from "vitest";

import {
  classifyDomain,
  extractPublicDomains,
  MAX_DOMAIN_LENGTH,
  parsePublicDomain,
} from "../src/domain.js";

describe("classifyDomain and parsePublicDomain", () => {
  it("accepts and canonicalizes valid public domains", () => {
    expect(parsePublicDomain("Malicious-C2.ORG.")).toEqual({
      ok: true,
      domain: "malicious-c2.org",
      registrableDomain: "malicious-c2.org",
      publicSuffix: "org",
    });
    expect(parsePublicDomain("sub.domain.co.uk")).toEqual({
      ok: true,
      domain: "sub.domain.co.uk",
      registrableDomain: "domain.co.uk",
      publicSuffix: "co.uk",
    });
    expect(parsePublicDomain("bücher.de")).toEqual({
      ok: true,
      domain: "xn--bcher-kva.de",
      registrableDomain: "xn--bcher-kva.de",
      publicSuffix: "de",
    });
    expect(parsePublicDomain("github.io")).toEqual({
      ok: true,
      domain: "github.io",
      registrableDomain: "github.io",
      publicSuffix: "io",
    });
  });

  it("accepts defanged domains when allowDefanged is enabled and rejects them otherwise", () => {
    expect(parsePublicDomain("evil[.]org")).toEqual({ ok: false, reason: "invalid" });
    expect(parsePublicDomain("evil[.]org", { allowDefanged: true })).toEqual({
      ok: true,
      domain: "evil.org",
      registrableDomain: "evil.org",
      publicSuffix: "org",
    });
    expect(parsePublicDomain("sub(.)evil[dot]org", { allowDefanged: true })).toEqual({
      ok: true,
      domain: "sub.evil.org",
      registrableDomain: "evil.org",
      publicSuffix: "org",
    });
  });

  it.each([
    ["localhost.local", "local"],
    ["dc01.corp.local", "local"],
    ["corp.domain.internal", "local"],
    ["router.home.arpa", "local"],
    ["printer.lan", "local"],
    ["nas.home", "local"],
    ["ad.corp", "local"],
    ["host.localdomain", "local"],
    ["portal.intranet", "local"],
    ["db.private", "local"],
    ["c2.node.invalid", "reserved"],
    ["preview.test", "reserved"],
    ["hidden.onion", "reserved"],
    ["service.alt", "reserved"],
    ["host.example", "documentation"],
    ["example.com", "documentation"],
    ["sub.example.org", "documentation"],
    ["example.net", "documentation"],
    ["evil.example.com", "documentation"],
  ] as const)("rejects non-public domain %s as %s", (input, reason) => {
    expect(parsePublicDomain(input)).toEqual({ ok: false, reason });
  });

  it("preserves private-suffix classification when requested", () => {
    expect(classifyDomain("alice.github.io", { allowPrivateSuffixes: true })).toMatchObject({
      ok: true,
      domain: "alice.github.io",
      domainClass: "public",
    });
    expect(classifyDomain("github.io", { allowPrivateSuffixes: true })).toEqual({
      ok: false,
      reason: "invalid",
    });
  });

  it.each([
    "com",
    "co.uk",
    "a.ck",
    "foo.unknownsuffix",
    "corp.dc0001",
    "104.16.5.5",
    "[2001:4860::8888]",
    "*.evil.org",
    "_dmarc.evil.org",
    "-bad.evil.org",
    "bad-.evil.org",
    "evil.org:443",
    "https://evil.org",
    "evil..org",
    `${"a".repeat(64)}.org`,
    `${"a.".repeat(126)}org`,
  ])("rejects invalid domain %s", (input) => {
    expect(parsePublicDomain(input)).toEqual({ ok: false, reason: "invalid" });
  });

  it("accepts a domain at the exact 253-character RFC limit", () => {
    const label61 = "a".repeat(61);
    const domain253 = `${label61}.${label61}.${label61}.${"b".repeat(63)}.com`;
    expect(domain253.length).toBe(MAX_DOMAIN_LENGTH);
    expect(parsePublicDomain(domain253).ok).toBe(true);
  });
});

describe("extractPublicDomains", () => {
  it("suppresses filename-TLD false positives while keeping defanged and subdomain forms", () => {
    const text = [
      "Beacon to c2[.]evil-infra[.]org and fallback cdn.evil-infra.org.",
      "Ignore user@evil.org, /etc/hosts.allow, C:\\temp\\drop.com, obj.map(x).",
      "Ignore report.zip, main.py, archive.mov, README.md, deploy.sh, main.rs, libfoo.so.",
      "But match defanged drop[.]zip and subdomain cdn.drop.zip.",
    ].join(" ");

    const result = extractPublicDomains(text);
    expect(result.truncated).toBe(false);
    expect(result.matches.map((m) => m.domain)).toEqual([
      "c2.evil-infra.org",
      "cdn.evil-infra.org",
      "drop.zip",
      "cdn.drop.zip",
    ]);
    expect(result.matches[0]?.defanged).toBe(true);
    expect(result.matches[1]?.defanged).toBe(false);
  });

  it("respects excludedSpans and maxMatches truncation semantics", () => {
    const text = "Visit https://evil.org/a and bare other.org";
    const excluded = extractPublicDomains(text, {
      excludedSpans: [{ start: 6, end: 24 }],
    });
    expect(excluded.matches.map((m) => m.domain)).toEqual(["other.org"]);

    const exact = extractPublicDomains("a.org b.org", { maxMatches: 2 });
    expect(exact.truncated).toBe(false);
    expect(exact.matches).toHaveLength(2);

    const over = extractPublicDomains("a.org b.org c.org", { maxMatches: 2 });
    expect(over.truncated).toBe(true);
    expect(over.matches).toHaveLength(2);
  });
});
