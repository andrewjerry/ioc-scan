import { describe, expect, it } from "vitest";

import { extractPublicUrls, MAX_CANONICAL_URL_LENGTH, parsePublicUrl } from "../src/url.js";

describe("parsePublicUrl", () => {
  it("canonicalizes valid HTTP/HTTPS URLs with domain, IPv4, and IPv6 hosts", () => {
    expect(parsePublicUrl("HTTPS://Evil.ORG:443/a/../b?x=1")).toEqual({
      ok: true,
      url: "https://evil.org/b?x=1",
      scheme: "https",
      host: "evil.org",
      hostKind: "domain",
    });
    expect(parsePublicUrl("http://104.16.5.5:80")).toEqual({
      ok: true,
      url: "http://104.16.5.5/",
      scheme: "http",
      host: "104.16.5.5",
      hostKind: "ipv4",
    });
    expect(parsePublicUrl("https://[2001:4860:4860:0:0:0:0:8888]:8443/dns")).toEqual({
      ok: true,
      url: "https://[2001:4860:4860::8888]:8443/dns",
      scheme: "https",
      host: "2001:4860:4860::8888",
      hostKind: "ipv6",
    });
  });

  it("supports defanged URLs only when allowDefanged is true", () => {
    expect(parsePublicUrl("hxxps://evil[.]org/drop[.]exe").ok).toBe(false);
    expect(
      parsePublicUrl("hxxps[://]sub[.]evil[.]org[:]8443/drop[.]exe", { allowDefanged: true }),
    ).toEqual({
      ok: true,
      url: "https://sub.evil.org:8443/drop.exe",
      scheme: "https",
      host: "sub.evil.org",
      hostKind: "domain",
    });
    expect(
      parsePublicUrl("hXXp[:]//8[.]8[.]8[.]8[:]8080/gate.php", { allowDefanged: true }),
    ).toEqual({
      ok: true,
      url: "http://8.8.8.8:8080/gate.php",
      scheme: "http",
      host: "8.8.8.8",
      hostKind: "ipv4",
    });
    // Documentation domain stays rejected even when defanged.
    expect(parsePublicUrl("hxxps://evil[.]example[.]com", { allowDefanged: true })).toEqual({
      ok: false,
      reason: "non_public_host",
    });
  });

  it("rejects fragments on strict parse but strips them when stripFragment is true", () => {
    expect(parsePublicUrl("https://evil.org/login#victim@example.com")).toEqual({
      ok: false,
      reason: "fragment_disallowed",
    });
    expect(
      parsePublicUrl("https://evil.org/login#victim@example.com", { stripFragment: true }),
    ).toEqual({
      ok: true,
      url: "https://evil.org/login",
      scheme: "https",
      host: "evil.org",
      hostKind: "domain",
    });
  });

  it.each([
    ["ftp://evil.org/file", "unsupported_scheme"],
    ["javascript:alert(1)", "unsupported_scheme"],
    ["data:text/plain,hello", "unsupported_scheme"],
    ["file:///etc/passwd", "unsupported_scheme"],
    ["//evil.org/path", "invalid"],
    [`https://${"user"}:${"pass"}@example.com/path`, "credentials_disallowed"],
    ["https://user@evil.org/path", "credentials_disallowed"],
    ["https://@evil.org/path", "credentials_disallowed"],
    ["https://trusted.org@evil.org/phish", "credentials_disallowed"],
    ["https://evil.org\\@trusted.org/path", "credentials_disallowed"],
    ["http://localhost/admin", "non_public_host"],
    ["http://127.0.0.1/admin", "non_public_host"],
    ["http://10.0.0.1/admin", "non_public_host"],
    ["http://169.254.169.254/latest/meta-data/", "non_public_host"],
    ["http://[::1]/admin", "non_public_host"],
    ["http://[fe80::1%25eth0]/admin", "invalid"],
    ["http://203.0.113.42/test", "non_public_host"],
    ["http://intranet.local/api", "non_public_host"],
    ["http://corp.domain.internal/api", "non_public_host"],
    ["https://login.example.com/auth", "non_public_host"],
    ["https://drop.host.example/payload.sh", "non_public_host"],
    ["http://127.1/admin", "invalid"],
    ["http://0x7f000001/admin", "invalid"],
    ["http://2130706433/admin", "invalid"],
    ["http://8.8.8/dns", "invalid"],
    ["http://010.1.1.1/a", "invalid"],
    ["http://0177.0.0.1/admin", "invalid"],
    [`https://evil.org/${"a".repeat(MAX_CANONICAL_URL_LENGTH)}`, "too_long"],
  ] as const)("rejects %s with %s", (input, reason) => {
    expect(parsePublicUrl(input)).toEqual({ ok: false, reason });
  });
});

describe("extractPublicUrls", () => {
  it("extracts plain and defanged URLs with balanced punctuation and Markdown trimming", () => {
    const text = [
      "See [report](https://en.wikipedia.org/wiki/Foo_(bar)).",
      "Beacon: hxxps[://]evil[.]org/login#victim@example.com,",
      'and "<https://8.8.8.8:8443/dns>";',
      "ignore myhttp://evil.org/a",
    ].join(" ");

    const result = extractPublicUrls(text);
    expect(result.truncated).toBe(false);
    expect(result.matches.map((m) => m.url)).toEqual([
      "https://en.wikipedia.org/wiki/Foo_(bar)",
      "https://evil.org/login",
      "https://8.8.8.8:8443/dns",
    ]);
    expect(result.matches[0]?.defanged).toBe(false);
    expect(result.matches[1]?.defanged).toBe(true);
  });

  it("enforces maxMatches truncation semantics", () => {
    const exact = extractPublicUrls("https://a.org/1 https://b.org/2", { maxMatches: 2 });
    expect(exact.truncated).toBe(false);
    expect(exact.matches).toHaveLength(2);

    const over = extractPublicUrls("https://a.org/1 https://b.org/2 https://c.org/3", {
      maxMatches: 2,
    });
    expect(over.truncated).toBe(true);
    expect(over.matches).toHaveLength(2);
  });
});
