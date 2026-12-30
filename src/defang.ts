/**
 * Defanging conventions used in CTI writeups so indicators are not
 * live-clickable or auto-parsed. Shared across IPv4, domain, and URL
 * scanners so every entry point canonicalizes defanged text consistently.
 *
 * Space- and comma-separated separators (`104 . 28 . 152 . 0`,
 * `104,28,152,0`) are deliberately excluded because they collide with
 * ordinary prose and numeric lists far more often than bracketed,
 * parenthesized, or escaped forms.
 */
// Includes plain `.` so callers can match mixed defanged/plain forms
// (e.g. `104[.]28.152(.)0`) with a single alternation.
export const DEFANGED_DOT_SOURCE = String.raw`(?:\[\.\]|\(\.\)|\[dot\]|\\\.|\.)`;

const DEFANGED_DOT = new RegExp(DEFANGED_DOT_SOURCE, "gi");
const DEFANGED_DOT_ONLY = /(?:\[\.\]|\(\.\)|\[dot\]|\\.)/iu;
const DEFANGED_PORT_COLON = /(?:\[:\]|\(:\))(?=\d{1,5}$)/u;
const DEFANGED_PATH_DOT = /(?:\[\.\]|\(\.\)|\[dot\])/gi;

/**
 * Matches plain and defanged HTTP/HTTPS scheme + delimiter prefixes
 * (e.g. `https://`, `hxxp://`, `hxxps[://]`, `http[s][:]//`, `hxxp[:]//`).
 */
export const DEFANGED_URL_SCHEME_SOURCE = String.raw`h(?:tt|xx)p(?:\[s\]|\(s\)|s)?(?:\[:\/\/\]|\[:\]\/\/|\(:\/\/\)|\(:\)\/\/|\[:\/\]|:\/\/)`;

const LEADING_DEFANGED_URL_SCHEME = new RegExp(`^(${DEFANGED_URL_SCHEME_SOURCE})`, "iu");
const DEFANGED_URL_SYNTAX =
  /(?:hxxps?(?:\[s\]|\(s\))?|http(?:\[s\]|\(s\))|\[:\/\/\]|\[:\]\/\/|\(:\/\/\)|\(:\)\/\/|\[:\/\]|\[:\]\d{1,5}|\(:\)\d{1,5})/iu;

/**
 * Collapses supported defanged dot forms in `text` back to `.`, leaving
 * everything else (including defanged protocol prefixes like `hxxp[://]`)
 * untouched.
 */
export function refangDots(text: string): string {
  return text.replace(DEFANGED_DOT, ".");
}

/**
 * Reports whether `text` contains any supported defanged dot, scheme,
 * delimiter, or port syntax.
 */
export function hasDefangedSyntax(text: string): boolean {
  return DEFANGED_DOT_ONLY.test(text) || DEFANGED_URL_SYNTAX.test(text);
}

/**
 * Refangs an HTTP/HTTPS URL candidate (scheme, delimiter, authority dots/port,
 * and path/query dots) into a form suitable for WHATWG `URL` parsing.
 * Idempotent for already-refanged URLs.
 */
export function refangUrl(text: string): string {
  const schemeMatch = LEADING_DEFANGED_URL_SCHEME.exec(text);
  if (!schemeMatch?.[1]) return refangDots(text);

  const rawScheme = schemeMatch[1].toLowerCase();
  const isHttps =
    rawScheme.startsWith("https") ||
    rawScheme.startsWith("hxxps") ||
    rawScheme.startsWith("http[s]") ||
    rawScheme.startsWith("http(s)") ||
    rawScheme.startsWith("hxxp[s]") ||
    rawScheme.startsWith("hxxp(s)");
  const scheme = isHttps ? "https://" : "http://";

  const rest = text.slice(schemeMatch[1].length);
  let authorityEnd = rest.length;
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest[i];
    if (ch === "/" || ch === "?" || ch === "#") {
      authorityEnd = i;
      break;
    }
  }

  const rawAuthority = rest.slice(0, authorityEnd);
  const rawSuffix = rest.slice(authorityEnd);
  const authority = refangDots(rawAuthority).replace(DEFANGED_PORT_COLON, ":");

  const queryOrHashIndex = rawSuffix.search(/[?#]/u);
  const rawPath = queryOrHashIndex === -1 ? rawSuffix : rawSuffix.slice(0, queryOrHashIndex);
  const rawQueryAndHash = queryOrHashIndex === -1 ? "" : rawSuffix.slice(queryOrHashIndex);
  const path = refangDots(rawPath);
  const queryAndHash = rawQueryAndHash.replace(DEFANGED_PATH_DOT, ".");

  return `${scheme}${authority}${path}${queryAndHash}`;
}
