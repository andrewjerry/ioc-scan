import { DEFANGED_URL_SCHEME_SOURCE, hasDefangedSyntax, refangUrl } from "./defang.js";
import { parsePublicDomain } from "./domain.js";
import { parsePublicIPv4 } from "./ipv4.js";
import { parsePublicIPv6 } from "./ipv6.js";

export const MAX_CANONICAL_URL_LENGTH = 2_048;
const MAX_RAW_URL_SCAN_LENGTH = MAX_CANONICAL_URL_LENGTH + 256;
const DEFAULT_MAX_MATCHES = 128;

export type UrlHostKind = "domain" | "ipv4" | "ipv6";

export type UrlRejectReason =
  | "invalid"
  | "unsupported_scheme"
  | "credentials_disallowed"
  | "non_public_host"
  | "fragment_disallowed"
  | "too_long";

export type PublicUrlResult =
  | {
      readonly ok: true;
      readonly url: string;
      readonly scheme: "http" | "https";
      readonly host: string;
      readonly hostKind: UrlHostKind;
    }
  | { readonly ok: false; readonly reason: UrlRejectReason };

export interface ParsePublicUrlOptions {
  readonly allowDefanged?: boolean;
  readonly stripFragment?: boolean;
}

export interface UrlMatch {
  readonly url: string;
  readonly scheme: "http" | "https";
  readonly host: string;
  readonly hostKind: UrlHostKind;
  readonly start: number;
  readonly end: number;
  readonly text: string;
  readonly defanged: boolean;
}

const STRICT_HTTP_SCHEME = /^https?:\/\//iu;
const DEFANGED_HTTP_SCHEME = new RegExp(`^${DEFANGED_URL_SCHEME_SOURCE}`, "iu");
const ANY_SCHEME = /^[a-z][a-z0-9+.-]*:/iu;
const URL_TRIGGER = new RegExp(DEFANGED_URL_SCHEME_SOURCE, "giu");
const LEFT_BOUNDARY_FORBIDDEN = /^[A-Za-z0-9_.-]$/u;
const SHORTHAND_OR_NUMERIC_IPV4 = /^(?:0x[0-9a-f]+|\d+(?:\.\d+){0,2}|0\d+(?:\.\d+){3})$/iu;

function hasControlOrWhitespace(input: string): boolean {
  if (/\s/u.test(input)) return true;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

function extractRawAuthority(refangedUrl: string): string | null {
  const afterScheme = refangedUrl.slice(refangedUrl.indexOf("://") + 3);
  let authorityEnd = afterScheme.length;
  for (let i = 0; i < afterScheme.length; i += 1) {
    const ch = afterScheme[i];
    if (ch === "/" || ch === "?" || ch === "#") {
      authorityEnd = i;
      break;
    }
  }
  return afterScheme.slice(0, authorityEnd);
}

function extractRawHost(rawAuthority: string): string {
  if (rawAuthority.startsWith("[")) {
    const closeIdx = rawAuthority.indexOf("]");
    return closeIdx === -1 ? rawAuthority : rawAuthority.slice(0, closeIdx + 1);
  }
  const colonIdx = rawAuthority.indexOf(":");
  return colonIdx === -1 ? rawAuthority : rawAuthority.slice(0, colonIdx);
}

/**
 * Parses and canonicalizes an HTTP/HTTPS URL, rejecting embedded credentials,
 * non-public/local/reserved/documentation hosts, shorthand/octal IPv4 hosts,
 * and (by default) URL fragments.
 */
export function parsePublicUrl(input: string, options?: ParsePublicUrlOptions): PublicUrlResult {
  if (!input || hasControlOrWhitespace(input)) {
    return { ok: false, reason: "invalid" };
  }
  if (!options?.allowDefanged && input.length > MAX_CANONICAL_URL_LENGTH) {
    return { ok: false, reason: "too_long" };
  }

  let candidate: string;
  if (options?.allowDefanged) {
    if (!DEFANGED_HTTP_SCHEME.test(input)) {
      return ANY_SCHEME.test(input)
        ? { ok: false, reason: "unsupported_scheme" }
        : { ok: false, reason: "invalid" };
    }
    candidate = refangUrl(input);
  } else {
    if (!STRICT_HTTP_SCHEME.test(input)) {
      return ANY_SCHEME.test(input)
        ? { ok: false, reason: "unsupported_scheme" }
        : { ok: false, reason: "invalid" };
    }
    candidate = input;
  }

  const rawAuthority = extractRawAuthority(candidate);
  if (!rawAuthority) return { ok: false, reason: "invalid" };
  if (rawAuthority.includes("@")) {
    return { ok: false, reason: "credentials_disallowed" };
  }
  if (rawAuthority.includes("\\")) {
    return { ok: false, reason: "invalid" };
  }

  const rawHost = extractRawHost(rawAuthority).toLowerCase();
  if (SHORTHAND_OR_NUMERIC_IPV4.test(rawHost)) {
    return { ok: false, reason: "invalid" };
  }

  const hashIndex = candidate.indexOf("#");
  if (hashIndex !== -1) {
    if (options?.stripFragment) {
      candidate = candidate.slice(0, hashIndex);
    } else {
      return { ok: false, reason: "fragment_disallowed" };
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, reason: "invalid" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: "unsupported_scheme" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "credentials_disallowed" };
  }
  if (parsed.hash !== "") {
    return { ok: false, reason: "fragment_disallowed" };
  }

  let host: string;
  let hostKind: UrlHostKind;

  if (parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")) {
    const ipv6 = parsePublicIPv6(parsed.hostname.slice(1, -1));
    if (!ipv6.ok) {
      return { ok: false, reason: ipv6.reason === "reserved" ? "non_public_host" : "invalid" };
    }
    host = ipv6.address;
    hostKind = "ipv6";
  } else if (/^[\d.]+$/u.test(parsed.hostname)) {
    if (rawHost !== parsed.hostname) {
      return { ok: false, reason: "invalid" };
    }
    const ipv4 = parsePublicIPv4(parsed.hostname);
    if (!ipv4.ok) {
      return { ok: false, reason: ipv4.reason === "reserved" ? "non_public_host" : "invalid" };
    }
    host = ipv4.address;
    hostKind = "ipv4";
  } else if (parsed.hostname === "localhost") {
    return { ok: false, reason: "non_public_host" };
  } else {
    const domain = parsePublicDomain(parsed.hostname);
    if (!domain.ok) {
      return { ok: false, reason: domain.reason === "invalid" ? "invalid" : "non_public_host" };
    }
    host = domain.domain;
    hostKind = "domain";
  }

  if (parsed.href.length > MAX_CANONICAL_URL_LENGTH) {
    return { ok: false, reason: "too_long" };
  }

  return {
    ok: true,
    url: parsed.href,
    scheme: parsed.protocol === "https:" ? "https" : "http",
    host,
    hostKind,
  };
}

function countChars(text: string, openChar: string, closeChar: string): number {
  let balance = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === openChar) balance += 1;
    else if (text[i] === closeChar) balance -= 1;
  }
  return balance;
}

function trimTrailingUrlPunctuation(candidate: string): string {
  let end = candidate.length;
  while (end > 0) {
    const ch = candidate[end - 1];
    if (ch === "." || ch === "," || ch === ";" || ch === ":" || ch === "!" || ch === "?") {
      end -= 1;
      continue;
    }
    if (ch === ")" && countChars(candidate.slice(0, end), "(", ")") < 0) {
      end -= 1;
      continue;
    }
    if (ch === "]" && countChars(candidate.slice(0, end), "[", "]") < 0) {
      end -= 1;
      continue;
    }
    if (ch === "}" && countChars(candidate.slice(0, end), "{", "}") < 0) {
      end -= 1;
      continue;
    }
    break;
  }
  return candidate.slice(0, end);
}

/**
 * Bounded linear scanner for plain and defanged HTTP/HTTPS URLs in text.
 */
export function extractPublicUrls(
  input: string,
  options?: { readonly maxMatches?: number },
): { readonly matches: readonly UrlMatch[]; readonly truncated: boolean } {
  const maxMatches = options?.maxMatches ?? DEFAULT_MAX_MATCHES;
  const matches: UrlMatch[] = [];
  let minStart = 0;

  for (const trigger of input.matchAll(URL_TRIGGER)) {
    const start = trigger.index ?? 0;
    if (start < minStart) continue;
    if (start > 0 && LEFT_BOUNDARY_FORBIDDEN.test(input[start - 1] ?? "")) continue;

    let cursor = start + trigger[0].length;
    const limit = Math.min(input.length, start + MAX_RAW_URL_SCAN_LENGTH);
    while (cursor < limit) {
      const ch = input[cursor] ?? "";
      const code = ch.charCodeAt(0);
      if (
        code <= 32 ||
        code === 127 ||
        ch === "<" ||
        ch === ">" ||
        ch === '"' ||
        ch === "'" ||
        ch === "`"
      ) {
        break;
      }
      cursor += 1;
    }

    const trimmed = trimTrailingUrlPunctuation(input.slice(start, cursor));
    if (!trimmed) continue;

    const parsed = parsePublicUrl(trimmed, { allowDefanged: true, stripFragment: true });
    if (!parsed.ok) continue;

    if (matches.length === maxMatches) {
      return { matches, truncated: true };
    }

    const end = start + trimmed.length;
    matches.push({
      url: parsed.url,
      scheme: parsed.scheme,
      host: parsed.host,
      hostKind: parsed.hostKind,
      start,
      end,
      text: trimmed,
      defanged: hasDefangedSyntax(trimmed),
    });
    minStart = end;
  }

  return { matches, truncated: false };
}
