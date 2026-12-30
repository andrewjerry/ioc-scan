import { parse } from "tldts";

import { refangDots } from "./defang.js";

export const MAX_DOMAIN_LENGTH = 253;
const MAX_DEFANGED_DOMAIN_CANDIDATE_LENGTH = 512;
const MAX_DOMAIN_LABEL_LENGTH = 63;

export type DomainClass = "public" | "local" | "documentation" | "reserved";
export type DomainRejectReason = "invalid" | "local" | "documentation" | "reserved";

export type DomainClassification =
  | {
      readonly ok: true;
      readonly domain: string;
      readonly registrableDomain: string;
      readonly publicSuffix: string;
      readonly domainClass: DomainClass;
    }
  | { readonly ok: false; readonly reason: "invalid" };

export type PublicDomainResult =
  | {
      readonly ok: true;
      readonly domain: string;
      readonly registrableDomain: string;
      readonly publicSuffix: string;
    }
  | { readonly ok: false; readonly reason: DomainRejectReason };

export interface ClassifyDomainOptions {
  readonly allowPrivateSuffixes?: boolean;
}

export interface DomainTextSpan {
  readonly start: number;
  readonly end: number;
}

export interface DomainMatch {
  readonly domain: string;
  readonly registrableDomain: string;
  readonly publicSuffix: string;
  readonly start: number;
  readonly end: number;
  readonly text: string;
  readonly defanged: boolean;
}

const LOCAL_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "arpa",
  "lan",
  "home",
  "corp",
  "localdomain",
  "intranet",
  "private",
]);

const RESERVED_TLDS = new Set(["invalid", "test", "onion", "alt"]);
const DOCUMENTATION_TLDS = new Set(["example"]);
const DOCUMENTATION_SECOND_LEVEL_DOMAINS = new Set(["example.com", "example.net", "example.org"]);

/**
 * Real ICANN TLDs that frequently collide with plain 2-label filenames in
 * analyst logs and prose. Defanged forms (`drop[.]zip`), subdomains
 * (`cdn.drop.zip`), and URL hosts (`https://drop.zip/a`) are still matched.
 */
const AMBIGUOUS_PLAIN_FILENAME_TLDS = new Set([
  "zip",
  "mov",
  "py",
  "sh",
  "md",
  "rs",
  "so",
  "pl",
  "pm",
  "ps",
  "as",
  "ms",
]);

const LDH_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const DOMAIN_LABEL_CHAR = /^[A-Za-z0-9-]$/;
const DOMAIN_BOUNDARY_CHAR = /^[A-Za-z0-9_-]$/;
const DEFAULT_MAX_MATCHES = 128;

function hasControlOrForbiddenChars(input: string): boolean {
  if (/[\s/@\\?#%*:[\]_]/u.test(input)) return true;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

function isDocumentationSecondLevel(host: string): boolean {
  for (const reserved of DOCUMENTATION_SECOND_LEVEL_DOMAINS) {
    if (host === reserved || host.endsWith(`.${reserved}`)) return true;
  }
  return false;
}

/**
 * Parses and classifies a domain name using the IANA Public Suffix List via `tldts`.
 * Rejects IP literals, bare public suffixes, unknown TLDs, and invalid labels.
 */
export function classifyDomain(
  input: string,
  options?: ClassifyDomainOptions,
): DomainClassification {
  const raw = input.trim();
  if (!raw || hasControlOrForbiddenChars(raw)) {
    return { ok: false, reason: "invalid" };
  }
  if (/^[\d.]+$/u.test(raw) || raw.startsWith(".") || raw.includes("..")) {
    return { ok: false, reason: "invalid" };
  }

  let host: string;
  try {
    const url = new URL(`http://${raw}/`);
    if (url.port) return { ok: false, reason: "invalid" };
    host = url.hostname.toLowerCase().replace(/\.$/u, "");
  } catch {
    return { ok: false, reason: "invalid" };
  }

  if (!host || host.length > MAX_DOMAIN_LENGTH) {
    return { ok: false, reason: "invalid" };
  }

  const labels = host.split(".");
  if (labels.length < 2) {
    return { ok: false, reason: "invalid" };
  }
  if (!labels.every((label) => LDH_LABEL.test(label))) {
    return { ok: false, reason: "invalid" };
  }

  const tld = labels[labels.length - 1] ?? "";
  if (/^\d+$/u.test(tld)) {
    return { ok: false, reason: "invalid" };
  }

  if (LOCAL_TLDS.has(tld)) {
    return {
      ok: true,
      domain: host,
      registrableDomain: labels.slice(-2).join("."),
      publicSuffix: tld,
      domainClass: "local",
    };
  }
  if (RESERVED_TLDS.has(tld)) {
    return {
      ok: true,
      domain: host,
      registrableDomain: labels.slice(-2).join("."),
      publicSuffix: tld,
      domainClass: "reserved",
    };
  }
  if (DOCUMENTATION_TLDS.has(tld)) {
    return {
      ok: true,
      domain: host,
      registrableDomain: labels.slice(-2).join("."),
      publicSuffix: tld,
      domainClass: "documentation",
    };
  }

  const allowPrivate = options?.allowPrivateSuffixes === true;
  const parsed = parse(host, { allowPrivateDomains: allowPrivate });
  const suffixAllowed = allowPrivate ? parsed.isIcann || parsed.isPrivate : parsed.isIcann === true;
  if (!parsed.domain || !parsed.publicSuffix || !suffixAllowed) {
    return { ok: false, reason: "invalid" };
  }

  if (isDocumentationSecondLevel(host)) {
    return {
      ok: true,
      domain: host,
      registrableDomain: parsed.domain,
      publicSuffix: parsed.publicSuffix,
      domainClass: "documentation",
    };
  }

  return {
    ok: true,
    domain: host,
    registrableDomain: parsed.domain,
    publicSuffix: parsed.publicSuffix,
    domainClass: "public",
  };
}

/**
 * Parses and canonicalizes a public domain name, rejecting local,
 * documentation, and reserved TLDs/domains.
 */
export function parsePublicDomain(
  input: string,
  options?: { readonly allowDefanged?: boolean },
): PublicDomainResult {
  const candidate = options?.allowDefanged ? refangDots(input) : input;
  const classified = classifyDomain(candidate, { allowPrivateSuffixes: false });
  if (!classified.ok) return classified;
  if (classified.domainClass !== "public") {
    return { ok: false, reason: classified.domainClass };
  }
  return {
    ok: true,
    domain: classified.domain,
    registrableDomain: classified.registrableDomain,
    publicSuffix: classified.publicSuffix,
  };
}

function readDomainLabel(input: string, start: number): number {
  let end = start;
  while (
    end < input.length &&
    DOMAIN_LABEL_CHAR.test(input[end] ?? "") &&
    end - start < MAX_DOMAIN_LABEL_LENGTH
  ) {
    end += 1;
  }
  return end;
}

function readDomainSeparator(input: string, start: number): number | null {
  const remaining = input.slice(start, start + 5);
  if (remaining.startsWith(".")) return start + 1;
  if (remaining.startsWith("\\.")) return start + 2;
  if (remaining.startsWith("[.]") || remaining.startsWith("(.)")) return start + 3;
  if (remaining.toLowerCase() === "[dot]") return start + 5;
  return null;
}

function overlapsExcludedSpan(
  start: number,
  end: number,
  excludedSpans: readonly DomainTextSpan[],
): boolean {
  return excludedSpans.some((span) => span.start < end && span.end > start);
}

function hasValidLeftBoundary(input: string, start: number): boolean {
  if (start === 0) return true;
  const prev = input[start - 1] ?? "";
  if (DOMAIN_BOUNDARY_CHAR.test(prev)) return false;
  if (prev === "@" || prev === "/" || prev === "\\" || prev === ":" || prev === ".") return false;
  return true;
}

function hasValidRightBoundary(input: string, end: number): boolean {
  if (end >= input.length) return true;
  const next = input[end] ?? "";
  if (DOMAIN_BOUNDARY_CHAR.test(next) || next === "(") return false;
  if (next === "." && DOMAIN_LABEL_CHAR.test(input[end + 1] ?? "")) return false;
  return true;
}

/**
 * Bounded linear scanner for plain and defanged public domains in text.
 */
export function extractPublicDomains(
  input: string,
  options?: {
    readonly maxMatches?: number;
    readonly excludedSpans?: readonly DomainTextSpan[];
  },
): { readonly matches: readonly DomainMatch[]; readonly truncated: boolean } {
  const maxMatches = options?.maxMatches ?? DEFAULT_MAX_MATCHES;
  const excludedSpans = options?.excludedSpans ?? [];
  const matches: DomainMatch[] = [];

  for (let start = 0; start < input.length; start += 1) {
    const ch = input[start] ?? "";
    if (!/[A-Za-z0-9]/.test(ch)) continue;
    if (!hasValidLeftBoundary(input, start)) continue;

    let cursor = start;
    let labelCount = 0;
    let lastValidEnd: number | null = null;

    while (cursor < input.length && cursor - start <= MAX_DEFANGED_DOMAIN_CANDIDATE_LENGTH) {
      const labelEnd = readDomainLabel(input, cursor);
      if (labelEnd === cursor) break;
      labelCount += 1;
      cursor = labelEnd;
      if (labelCount >= 2) {
        lastValidEnd = cursor;
      }
      const sepEnd = readDomainSeparator(input, cursor);
      if (sepEnd === null) break;
      cursor = sepEnd;
    }

    if (lastValidEnd === null) continue;
    if (!hasValidRightBoundary(input, lastValidEnd)) continue;
    if (overlapsExcludedSpan(start, lastValidEnd, excludedSpans)) continue;

    const text = input.slice(start, lastValidEnd);
    const defanged = text !== refangDots(text);
    const parsed = parsePublicDomain(text, { allowDefanged: true });
    if (!parsed.ok) continue;

    if (
      !defanged &&
      parsed.domain.split(".").length === 2 &&
      AMBIGUOUS_PLAIN_FILENAME_TLDS.has(parsed.publicSuffix)
    ) {
      continue;
    }

    if (matches.length === maxMatches) {
      return { matches, truncated: true };
    }

    matches.push({
      domain: parsed.domain,
      registrableDomain: parsed.registrableDomain,
      publicSuffix: parsed.publicSuffix,
      start,
      end: lastValidEnd,
      text,
      defanged,
    });
    start = lastValidEnd - 1;
  }

  return { matches, truncated: false };
}
