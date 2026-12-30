// @vitest-environment jsdom
import { describe, expect, it } from "vitest";

import { scanDom } from "../src/dom.js";

describe("scanDom", () => {
  it("extracts observables from visible text nodes and skips default ignored tags", () => {
    document.body.innerHTML = `
      <main>
        <p>Seen indicator 8.8.8.8 and CVE-2026-12345</p>
        <script>const x = "1.1.1.1";</script>
        <style>.ip::after { content: "9.9.9.9"; }</style>
        <code>4.2.2.1</code>
        <textarea>4.2.2.2</textarea>
        <input value="4.2.2.3" />
        <div contenteditable="true">4.2.2.4</div>
        <div hidden>4.2.2.5</div>
        <div style="display:none">4.2.2.6</div>
      </main>
    `;

    const result = scanDom(document.body);
    expect(result.truncated).toBe(false);
    expect([...result.matches.keys()].sort()).toEqual(["8.8.8.8", "CVE-2026-12345"]);
    const ipMatch = result.matches.get("8.8.8.8")?.[0];
    expect(ipMatch?.kind).toBe("ipv4");
    expect(ipMatch?.networkClass).toBe("public");
    expect(ipMatch?.range.toString()).toBe("8.8.8.8");
  });

  it("supports configurable ignoreSelectors and ignoreAttributes", () => {
    document.body.innerHTML = `
      <article>
        <p>Keep 8.8.8.8</p>
        <div class="skip-me">Ignore 1.1.1.1</div>
        <div data-ignore-ioc>Ignore 9.9.9.9</div>
      </article>
    `;

    const result = scanDom(document.body, {
      ignoreSelectors: [".skip-me"],
      ignoreAttributes: ["data-ignore-ioc"],
    });
    expect([...result.matches.keys()]).toEqual(["8.8.8.8"]);
  });

  it("canonicalizes CIDR suffixes and rejects invalid prefix lengths", () => {
    document.body.innerHTML = `
      <p>Range 104.16.5.5/12 and invalid 8.8.8.8/33</p>
    `;

    const result = scanDom(document.body);
    expect([...result.matches.keys()]).toEqual(["104.16.0.0/12"]);
    expect(result.matches.get("104.16.0.0/12")?.[0]).toMatchObject({
      kind: "cidr",
      networkClass: "public",
      text: "104.16.5.5/12",
    });
  });

  it("enforces maxTextNodes truncation", () => {
    document.body.innerHTML = `
      <p>8.8.8.8</p>
      <p>1.1.1.1</p>
      <p>9.9.9.9</p>
    `;

    const result = scanDom(document.body, { maxTextNodes: 1 });
    expect(result.truncated).toBe(true);
  });

  it("supports filtering by kinds and scans open shadow roots", () => {
    const host = document.createElement("div");
    const shadow = host.attachShadow({ mode: "open" });
    shadow.innerHTML = "<p>Shadow T1059.001 and 8.8.8.8</p>";
    document.body.innerHTML = "";
    document.body.appendChild(host);

    const result = scanDom(document.body, { kinds: ["attack_id"] });
    expect([...result.matches.keys()]).toEqual(["T1059.001"]);
  });
});
