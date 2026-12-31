# ioc-scan

[![CI](https://github.com/andrewjerry/ioc-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/ioc-scan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/ioc-scan)](https://github.com/andrewjerry/ioc-scan/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

TypeScript ESM library for strict, bounded extraction and canonicalization of security observables (IPv4/IPv6, CIDRs, domains, URLs, CVEs, ATT&CK IDs, and AWS account IDs). Uses a single runtime dependency (`tldts`, MIT) for the IANA Public Suffix List.

Try it in the browser with the [live playground](https://andrewjerry.github.io/ioc-scan/) (text scanner and live DOM scanner, running locally in the tab).

## Quickstart

```bash
npm install ioc-scan
```

```js
import { recognizeText } from "ioc-scan";

const result = recognizeText(
  "Beacon observed at hxxps[://]c2[.]evil-infra[.]org/gate.php from 198[.]51[.]100[.]25 and 104.16.5.5 referencing T1059.001 and CVE-2026-12345. Ignore report.zip, main.py, and archive.mov."
);

for (const obs of result.observables) {
  console.log(`${obs.kind}: ${obs.value}${obs.networkClass ? ` (${obs.networkClass})` : ""}`);
}
```

Output:

```text
ipv4: 198.51.100.25 (documentation)
ipv4: 104.16.5.5 (public)
cve: CVE-2026-12345
attack_id: T1059.001
url: https://c2.evil-infra.org/gate.php
```

Subpath exports are available for targeted imports: `ioc-scan/ipv4`, `ioc-scan/ipv6`, `ioc-scan/domain`, `ioc-scan/url`, `ioc-scan/defang`, and `ioc-scan/dom` (browser text-node scanner with configurable `ignoreSelectors` and `ignoreAttributes`).

## What It Extracts

- Parses, refangs, canonicalizes, and classifies IPv4/IPv6 addresses, CIDRs, domains, URLs, CVEs, MITRE ATT&CK external IDs, and context-qualified 12-digit AWS account IDs.
- Suppresses common false positives including filename-TLD collisions (`report.zip`, `main.py`, `archive.mov`), browser version strings, embedded-credential URLs, and shorthand/octal IPv4 literals.
- Enforces fixed input-length and match-count bounds per recognizer and ships an optional DOM text-node scanner (`ioc-scan/dom`) that skips `<script>`, `<style>`, `<code>`, `<input>`, `<textarea>`, `[contenteditable]`, and caller-configured selectors/attributes.

Everything runs locally with no DNS resolution, WHOIS/RDAP lookups, HTTP calls, or catalog verification against external CVE/ATT&CK/AWS datasets. Custom caller-supplied regexes and plugin recognizers are out of scope.

## Design Notes

- **Bounded linear scanners:** Each recognizer runs against a fixed `maxInputChars` (8,192) and `maxMatches` (128) ceiling, reporting `inputLimited` and `truncated` explicitly rather than hanging on hostile input.
- **No silent coercion:** Non-canonical or ambiguous forms (octal/shorthand IPv4 URLs, embedded credentials, IPv6 zone scopes, IPv4-mapped IPv6 literals, and malformed CIDR prefixes) are rejected instead of normalized into a different indicator.
- **Pure observable output:** Recognizers return immutable `ObservableMatch` records containing canonical `value`, `kind`, optional `networkClass`, and exact character-offset `evidence` spans; downstream policy decisions stay in the caller.

## Related

- [`dfir-parsekit`](https://github.com/andrewjerry/dfir-parsekit): strict DFIR timestamp math, conservative Base64 recognition, and security-focused User-Agent parsing.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
