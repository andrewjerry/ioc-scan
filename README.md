# ioc-scan

Zero-dependency TypeScript IOC and security observable parser with strict RFC, IANA, and false-positive controls.

**Target format:** TypeScript ESM / npm package (Node, browser, Cloudflare Workers)

## Planned Capabilities

- Strict BigInt IPv4/IPv6 and CIDR parsers with IANA special-purpose classification
- Defang/refang handling for bracketed dots, escaped delimiters, and `hxxp` schemes
- Public-suffix-backed domain extraction suppressing filename-TLD collisions
- WHATWG public URL extractor rejecting shorthand/octal IPv4 and embedded credentials
- Optional bounded DOM text-node scanner subpath for browser environments

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
