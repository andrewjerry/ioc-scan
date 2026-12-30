import { describe, expect, it } from "vitest";

import { hasDefangedSyntax, refangDots, refangUrl } from "../src/defang.js";

describe("refangDots", () => {
  it("refangs mixed separators independently and is idempotent", () => {
    const separators = [".", "[.]", "(.)", "[dot]", "[DoT]", "\\."];
    const expected = "198.51.100.10";
    for (const first of separators) {
      for (const second of separators) {
        for (const third of separators) {
          const input = `198${first}51${second}100${third}10`;
          const refanged = refangDots(input);
          expect(refanged, input).toBe(expected);
          expect(refangDots(refanged), input).toBe(refanged);
        }
      }
    }
  });

  it("leaves defanged protocol prefixes untouched", () => {
    expect(refangDots("hxxp://198[.]51[.]100[.]10/path")).toBe("hxxp://198.51.100.10/path");
  });

  it("does not touch comma- or space-separated octets", () => {
    expect(refangDots("198,51,100,10")).toBe("198,51,100,10");
    expect(refangDots("198 . 51 . 100 . 10")).toBe("198 . 51 . 100 . 10");
  });
});

describe("refangUrl and hasDefangedSyntax", () => {
  it.each([
    ["hxxp://evil[.]org/path", "http://evil.org/path"],
    ["hxxps://evil[.]example[.]com/drop", "https://evil.example.com/drop"],
    ["hXXps[://]sub[.]evil[.]org/drop[.]exe", "https://sub.evil.org/drop.exe"],
    ["http[s]://evil[dot]org/a", "https://evil.org/a"],
    ["hxxp(s)(://)8[.]8[.]8[.]8[:]8080/gate.php", "https://8.8.8.8:8080/gate.php"],
    ["https[:]//evil[.]org/a?q=1[.]2", "https://evil.org/a?q=1.2"],
    ["https://[2001:4860::8888]:8443/dns", "https://[2001:4860::8888]:8443/dns"],
  ])("refangs %s to %s idempotently", (input, expected) => {
    const refanged = refangUrl(input);
    expect(refanged).toBe(expected);
    expect(refangUrl(refanged)).toBe(expected);
  });

  it("detects defanged syntax without false positives on plain URLs", () => {
    expect(hasDefangedSyntax("https://evil.org/a")).toBe(false);
    expect(hasDefangedSyntax("evil.org")).toBe(false);
    expect(hasDefangedSyntax("hxxp://evil.org/a")).toBe(true);
    expect(hasDefangedSyntax("hxxps://evil[.]example[.]com")).toBe(true);
    expect(hasDefangedSyntax("evil[.]org")).toBe(true);
    expect(hasDefangedSyntax("https://evil.org[:]8443/a")).toBe(true);
  });
});
