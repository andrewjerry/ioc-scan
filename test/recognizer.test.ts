import { describe, expect, it, vi } from "vitest";

import { RECOGNIZER_REGISTRY, recognizeText } from "../src/recognizer.js";

describe("recognizer registry", () => {
  it("reports parser attempts and rejections by IP syntax without leaking values", () => {
    const run = recognizeText(
      "999.1.1.1 8.8.8.8 300[.]1[.]1[.]1 1[.]1[.]1[.]1 2001:4860::8888 2001:::1",
    );
    expect(run.diagnostics).toEqual([
      {
        recognizerId: "public_ipv4",
        syntax: "plain",
        candidates: 2,
        rejected: 1,
      },
      {
        recognizerId: "public_ipv4",
        syntax: "defanged",
        candidates: 2,
        rejected: 1,
      },
      {
        recognizerId: "public_ipv6",
        syntax: "plain",
        candidates: 2,
        rejected: 1,
      },
    ]);
    expect(recognizeText("Chrome/120.0.0.0").diagnostics).toEqual([]);
  });

  it("publishes versioned, bounded metadata for pure observable recognizers", () => {
    expect(RECOGNIZER_REGISTRY).toEqual([
      {
        id: "public_ipv4",
        version: 2,
        kind: "ipv4",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
      {
        id: "public_ipv6",
        version: 1,
        kind: "ipv6",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
      {
        id: "cve_identifier",
        version: 1,
        kind: "cve",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
      {
        id: "mitre_attack_id",
        version: 1,
        kind: "attack_id",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
      {
        id: "public_url",
        version: 1,
        kind: "url",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
      {
        id: "public_domain",
        version: 1,
        kind: "domain",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
      {
        id: "aws_account_id",
        version: 1,
        kind: "aws_account_id",
        maxInputChars: 8_192,
        maxMatches: 128,
      },
    ]);
  });

  it("rejects product and labelled browser versions while retaining real IPs", () => {
    const input =
      'Chrome/120.0.0.0 Firefox/126.0.0.0 Chrome 120.0.0.0 Edge 120.0.0.0 "Chrome/120.0.0.0" ' +
      "120.0.0.0 http://104.16.5.5/path https://example.test/8.8.8.8 1.1.1.1";
    const ips = recognizeText(input).observables.filter((item) => item.id === "public_ipv4");
    expect(ips.map((item) => item.value)).toEqual([
      "120.0.0.0",
      "104.16.5.5",
      "8.8.8.8",
      "1.1.1.1",
    ]);
    expect(ips[0]?.evidence).toHaveLength(1);
  });

  it.each(["Chrome Mobile 153.0.0.0", "Chrome Webview 30.0.0.0", "Yandex Browser 26.8.7.40"])(
    "rejects browser version label %s",
    (label) => {
      expect(recognizeText(label).observables).toEqual([]);
    },
  );

  it("recognizes canonical public IPv6 text without network egress", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const run = recognizeText("2606:4700:4700:0:0:0:0:1111 then 2606:4700:4700::1111 and ::1");
    expect(run.observables).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: "public_ipv6",
          kind: "ipv6",
          value: "2606:4700:4700::1111",
          networkClass: "public",
          evidence: expect.arrayContaining([
            expect.objectContaining({ text: "2606:4700:4700:0:0:0:0:1111" }),
            expect.objectContaining({ text: "2606:4700:4700::1111" }),
          ]),
        }),
      ]),
    );
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it.each([
    '>>> [Convert]::FromBase64String("H4sIAAAAAAAA")',
    "[IO.Compression.CompressionMode]::Decompress($stream)",
    "fe80::1%eth0",
    "fe80::1%25eth0",
  ])("rejects IPv6-shaped namespace or zone-scoped syntax: %s", (input) => {
    expect(recognizeText(input).observables.filter((item) => item.id === "public_ipv6")).toEqual(
      [],
    );
  });

  it("canonicalizes bounded case-insensitive CVE identifiers", () => {
    const run = recognizeText("cve-2026-12345 then CVE-2026-12345");
    expect(run.observables).toEqual([
      {
        id: "cve_identifier",
        kind: "cve",
        value: "CVE-2026-12345",
        evidence: [
          { start: 0, end: 14, text: "cve-2026-12345" },
          { start: 20, end: 34, text: "CVE-2026-12345" },
        ],
      },
    ]);
  });

  it.each([
    "CVE-2026-123",
    "CVE-2026-12345678901234567",
    "XCVE-2026-12345",
    "CVE-2026-12345suffix",
    "CVE-2026-12345-extra",
    "CVE-26-12345",
    "CVE-2026-12O45",
    "CVE-1998-1234",
    "CVE-2024-0000",
  ])("rejects malformed or embedded CVE text: %s", (input) => {
    expect(recognizeText(input).observables.filter((item) => item.id === "cve_identifier")).toEqual(
      [],
    );
  });

  it("canonicalizes bounded ATT&CK technique and sub-technique identifiers", () => {
    const run = recognizeText("t1059 then T1059.001 and t1059.001");
    expect(run.observables).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: "mitre_attack_id",
          kind: "attack_id",
          value: "T1059",
        }),
        expect.objectContaining({
          id: "mitre_attack_id",
          kind: "attack_id",
          value: "T1059.001",
          evidence: [
            expect.objectContaining({ text: "T1059.001" }),
            expect.objectContaining({ text: "t1059.001" }),
          ],
        }),
      ]),
    );
  });

  it("deduplicates canonical values while retaining every occurrence span", () => {
    const run = recognizeText("104[.]28[.]152[.]0 then 104.28.152.0");
    expect(run.observables).toHaveLength(1);
    expect(run.observables[0]).toMatchObject({
      value: "104.28.152.0",
      networkClass: "public",
    });
    expect(run.observables[0]?.evidence.map(({ text }) => text)).toEqual([
      "104[.]28[.]152[.]0",
      "104.28.152.0",
    ]);
  });

  it("classifies valid special-use IPv4 addresses without dropping them", () => {
    expect(recognizeText("10.0.0.1").observables).toEqual([
      expect.objectContaining({ value: "10.0.0.1", networkClass: "private" }),
    ]);
  });

  it("skips recognizers on oversized input and reports inputLimited", () => {
    const run = recognizeText(`${"9".repeat(8_193)}104.28.152.0`);
    expect(run).toEqual({
      observables: [],
      diagnostics: [],
      inputLimited: [
        "public_ipv4",
        "public_ipv6",
        "cve_identifier",
        "mitre_attack_id",
        "public_url",
        "public_domain",
        "aws_account_id",
      ],
      truncated: [],
    });
  });

  it("caps occurrences deterministically at maxMatches", () => {
    const input = Array.from({ length: 129 }, (_, index) => `8.8.8.${index % 10}`).join(" ");
    const first = recognizeText(input);
    const second = recognizeText(input);
    expect(first).toEqual(second);
    expect(first.truncated).toEqual(["public_ipv4"]);
    expect(first.observables.reduce((count, item) => count + item.evidence.length, 0)).toBe(128);

    const exact = Array.from({ length: 128 }, (_, index) => `8.8.8.${index % 10}`).join(" ");
    expect(recognizeText(exact).truncated).toEqual([]);
  });

  it("suppresses nested domain matches inside URLs and supports kind filtering", () => {
    const run = recognizeText("Beacon hxxps://evil[.]org/login.php and bare other[.]org");
    expect(run.observables.map((item) => [item.id, item.value])).toEqual([
      ["public_url", "https://evil.org/login.php"],
      ["public_domain", "other.org"],
    ]);

    const ipv4Only = recognizeText("Beacon hxxps://evil[.]org/login.php and 8.8.8.8", {
      kinds: ["ipv4"],
    });
    expect(ipv4Only.observables.map((item) => [item.id, item.value])).toEqual([
      ["public_ipv4", "8.8.8.8"],
    ]);
  });

  it("suppresses filename-TLD collisions in full text recognition", () => {
    const run = recognizeText("Check report.zip, main.py, and archive.mov before triage.");
    expect(run.observables).toEqual([]);
  });

  it("recognizes 12-digit AWS account IDs in ARNs and AWS log cues only", () => {
    const run = recognizeText(
      [
        "arn:aws:iam::012345678901:root",
        "arn:aws-us-gov:sts::123456789012:assumed-role/Admin",
        '"recipientAccountId": "234567890123"',
        "aws_account_id=345678901234",
        "AWS Account ID: 456789012345",
        "aws:PrincipalAccount: 567890123456",
        '"AWS": "678901234567"',
        "bare 999999999999",
        "timestamp: 202612101234",
        "epoch 1733875200000",
        "phone: 123456789012",
        "order_id: 123456789012",
        'orderId="123456789012"',
        "accountId: 12345678901",
        "accountId: 1234567890123",
      ].join(" "),
    );
    expect(run.observables.map((item) => [item.id, item.value])).toEqual([
      ["aws_account_id", "012345678901"],
      ["aws_account_id", "123456789012"],
      ["aws_account_id", "234567890123"],
      ["aws_account_id", "345678901234"],
      ["aws_account_id", "456789012345"],
      ["aws_account_id", "567890123456"],
      ["aws_account_id", "678901234567"],
    ]);
    expect(run.observables[0]?.evidence[0]?.text).toBe("012345678901");
  });

  it("rejects OID chains, semver/package IPv4s, bare ::, and WWNs", () => {
    expect(
      recognizeText("1.3.6.1.4.1.9.9.42 1.2.3.4-rc1 1.2.3.4+build.5 pkg@1.2.3.4 version 1.2.3.4")
        .observables,
    ).toEqual([]);
    expect(recognizeText("Use :: operator and 50:06:0e:80:10:23:45:67").observables).toEqual([]);
    expect(recognizeText("::/0").observables[0]).toMatchObject({ id: "public_ipv6" });
  });
});
