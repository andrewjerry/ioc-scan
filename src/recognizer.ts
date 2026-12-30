import { ATTACK_ID_FAMILIES, parseAttackId } from "./attackId.js";
import { parseAwsAccountId } from "./awsAccountId.js";
import { refangDots } from "./defang.js";
import { type DomainTextSpan, extractPublicDomains } from "./domain.js";
import { classifyIPv4, type IPv4NetworkClass } from "./ipv4.js";
import { classifyIPv6, type IPv6NetworkClass } from "./ipv6.js";
import { extractPublicUrls } from "./url.js";

export type RecognizerId =
  | "public_ipv4"
  | "public_ipv6"
  | "cve_identifier"
  | "mitre_attack_id"
  | "aws_account_id"
  | "public_url"
  | "public_domain";

export type ObservableKind =
  "ipv4" | "ipv6" | "cve" | "attack_id" | "aws_account_id" | "url" | "domain";

export interface TextSpan {
  readonly start: number;
  readonly end: number;
}

export interface ObservableEvidence extends TextSpan {
  readonly text: string;
}

export interface ObservableMatch {
  readonly id: RecognizerId;
  readonly kind: ObservableKind;
  readonly value: string;
  readonly networkClass?: IPv4NetworkClass | IPv6NetworkClass;
  readonly evidence: readonly ObservableEvidence[];
}

export interface RecognizerMetadata {
  readonly id: RecognizerId;
  readonly version: 1 | 2;
  readonly kind: ObservableKind;
  readonly maxInputChars: number;
  readonly maxMatches: number;
}

export interface RecognizeTextOptions {
  readonly recognizerIds?: readonly RecognizerId[];
  readonly kinds?: readonly ObservableKind[];
}

interface RecognizeContext {
  readonly excludedSpans: readonly DomainTextSpan[];
}

interface RecognizerDefinition extends RecognizerMetadata {
  readonly recognize: (
    input: string,
    maxMatches: number,
    context: RecognizeContext,
  ) => RecognizerMatches;
}

/** Parser attempt counts per scan call; never includes raw values. */
export interface RecognitionDiagnostic {
  readonly recognizerId: "public_ipv4" | "public_ipv6";
  readonly syntax: "plain" | "defanged";
  readonly candidates: number;
  readonly rejected: number;
}

interface RecognizerMatches {
  readonly diagnostics?: readonly RecognitionDiagnostic[];
  readonly observables: readonly ObservableMatch[];
  readonly truncated: boolean;
}

export interface RecognitionRun {
  readonly observables: readonly ObservableMatch[];
  readonly diagnostics: readonly RecognitionDiagnostic[];
  /** Recognizers skipped because input exceeded `maxInputChars`. */
  readonly inputLimited: readonly RecognizerId[];
  /** Recognizers that stopped after hitting `maxMatches`. */
  readonly truncated: readonly RecognizerId[];
}

const ASCII_WORD = /^[A-Za-z0-9_]$/;
const IDENTIFIER_BOUNDARY = /^[A-Za-z0-9_-]$/;
const CVE_PREFIX_LENGTH = 4;
const CVE_YEAR_LENGTH = 4;
const CVE_MIN_SEQUENCE_LENGTH = 4;
const CVE_MAX_SEQUENCE_LENGTH = 16;

function isWordCharacter(value: string | undefined): boolean {
  return value !== undefined && ASCII_WORD.test(value);
}

function isIdentifierCharacter(value: string | undefined): boolean {
  return value !== undefined && IDENTIFIER_BOUNDARY.test(value);
}

function readDigits(input: string, start: number): number {
  let end = start;
  while (end < input.length && /\d/.test(input[end] ?? "") && end - start < 3) {
    end += 1;
  }
  return end;
}

function readSeparator(input: string, start: number): number | null {
  const remaining = input.slice(start);
  if (remaining.startsWith(".")) return start + 1;
  if (remaining.startsWith("\\.")) return start + 2;
  if (remaining.startsWith("[.]") || remaining.startsWith("(.)")) return start + 3;
  if (remaining.slice(0, 5).toLowerCase() === "[dot]") return start + 5;
  return null;
}

function readIPv4Candidate(input: string, start: number): number | null {
  if (start > 0 && isWordCharacter(input[start - 1])) return null;
  if (start > 0 && input[start - 1] === "@") return null;
  if (start >= 2 && input[start - 1] === "." && /\d/.test(input[start - 2] ?? "")) return null;
  // Product/version and browser-column labels are not address syntax.
  const prefix = input.slice(Math.max(0, start - 80), start);
  if (
    /(?:^|[\s;(["'=,{])[A-Za-z][A-Za-z0-9._-]*\/$/u.test(prefix) ||
    /\b(?:Chrome(?: Mobile(?: iOS)?| Webview)?|Chromium|Firefox(?: Mobile)?|(?:Microsoft )?Edge|(?:Mobile )?Safari|Opera(?: Mobile| Mini)?|Samsung Internet|Internet Explorer|Silk|Yandex Browser|Vivaldi|Huawei Browser(?: Mobile)?)\s+$/iu.test(
      prefix,
    ) ||
    /\b(?:version|ver\.?|release|build)\s*[:=#]?\s*$/iu.test(prefix)
  ) {
    return null;
  }

  let cursor = start;
  for (let segment = 0; segment < 4; segment += 1) {
    const end = readDigits(input, cursor);
    if (end === cursor) return null;
    cursor = end;
    if (segment < 3) {
      const separatorEnd = readSeparator(input, cursor);
      if (separatorEnd === null) return null;
      cursor = separatorEnd;
    }
  }

  if (isWordCharacter(input[cursor])) return null;
  if (input[cursor] === "." && /\d/.test(input[cursor + 1] ?? "")) return null;
  if (/^(?:-[A-Za-z]|\+[A-Za-z0-9])/.test(input.slice(cursor))) return null;
  return cursor;
}

function recognizePublicIPv4(input: string, maxMatches: number): RecognizerMatches {
  const byAddress = new Map<string, ObservableMatch>();
  let occurrences = 0;
  const plain = {
    recognizerId: "public_ipv4",
    syntax: "plain",
    candidates: 0,
    rejected: 0,
  } satisfies RecognitionDiagnostic;
  const defanged = {
    recognizerId: "public_ipv4",
    syntax: "defanged",
    candidates: 0,
    rejected: 0,
  } satisfies RecognitionDiagnostic;
  const diagnostics = [plain, defanged];

  for (let start = 0; start < input.length; start += 1) {
    if (!/\d/.test(input[start] ?? "")) continue;
    const end = readIPv4Candidate(input, start);
    if (end === null) continue;
    const text = input.slice(start, end);
    const diagnostic = /[[(\\]/u.test(text) ? defanged : plain;
    diagnostic.candidates += 1;
    const parsed = classifyIPv4(refangDots(text));
    if (!parsed.ok) {
      diagnostic.rejected += 1;
      continue;
    }
    if (occurrences === maxMatches) {
      return {
        observables: [...byAddress.values()],
        diagnostics,
        truncated: true,
      };
    }

    const evidence: ObservableEvidence = { start, end, text };
    const prior = byAddress.get(parsed.address);
    if (prior) {
      byAddress.set(parsed.address, {
        ...prior,
        evidence: [...prior.evidence, evidence],
      });
    } else {
      byAddress.set(parsed.address, {
        id: "public_ipv4",
        kind: "ipv4",
        value: parsed.address,
        networkClass: parsed.networkClass,
        evidence: [evidence],
      });
    }
    occurrences += 1;
    start = end - 1;
  }

  return {
    observables: [...byAddress.values()],
    diagnostics,
    truncated: false,
  };
}

/**
 * Accepts colon-delimited IPv6 tokens that canonicalize cleanly. Defanged,
 * IPv4-embedded, and zone-scoped forms are intentionally skipped to avoid
 * false positives in ambient prose and configuration snippets.
 */
function recognizePublicIPv6(input: string, maxMatches: number): RecognizerMatches {
  const byAddress = new Map<string, ObservableMatch>();
  let occurrences = 0;
  const diagnostic = {
    recognizerId: "public_ipv6",
    syntax: "plain",
    candidates: 0,
    rejected: 0,
  } satisfies RecognitionDiagnostic;
  const diagnostics = [diagnostic];
  const candidate = /(?<![0-9a-z:_])[0-9a-f:]{2,39}(?![0-9a-z:_%])/giu;
  for (const match of input.matchAll(candidate)) {
    const text = match[0];
    const start = match.index ?? 0;
    if (!text.includes(":")) continue;
    if (text === "::" && !/^\/0(?![0-9A-Za-z_])/.test(input.slice(start + text.length))) continue;
    if (/^(?:[0-9a-f]{2}:){7}[0-9a-f]{2}$/iu.test(text)) continue;
    diagnostic.candidates += 1;
    const parsed = classifyIPv6(text);
    if (!parsed.ok) {
      diagnostic.rejected += 1;
      continue;
    }
    if (occurrences === maxMatches) {
      return {
        observables: [...byAddress.values()],
        diagnostics,
        truncated: true,
      };
    }
    const evidence: ObservableEvidence = {
      start,
      end: start + text.length,
      text,
    };
    const prior = byAddress.get(parsed.address);
    byAddress.set(
      parsed.address,
      prior
        ? { ...prior, evidence: [...prior.evidence, evidence] }
        : {
            id: "public_ipv6",
            kind: "ipv6",
            value: parsed.address,
            networkClass: parsed.networkClass,
            evidence: [evidence],
          },
    );
    occurrences += 1;
  }
  return {
    observables: [...byAddress.values()],
    diagnostics,
    truncated: false,
  };
}

/**
 * Matches syntactic CVE identifiers using bounded scanning so hostile digit
 * runs stop after a fixed length. Does not assert catalog membership.
 */
function recognizeCveIdentifier(input: string, maxMatches: number): RecognizerMatches {
  const byIdentifier = new Map<string, ObservableMatch>();
  let occurrences = 0;

  for (let start = 0; start < input.length; start += 1) {
    if (
      input.slice(start, start + CVE_PREFIX_LENGTH).toLowerCase() !== "cve-" ||
      isIdentifierCharacter(input[start - 1])
    ) {
      continue;
    }

    let cursor = start + CVE_PREFIX_LENGTH;
    const yearStart = cursor;
    while (
      cursor < input.length &&
      /\d/.test(input[cursor] ?? "") &&
      cursor - yearStart < CVE_YEAR_LENGTH
    ) {
      cursor += 1;
    }
    if (
      cursor - yearStart !== CVE_YEAR_LENGTH ||
      input[cursor] !== "-" ||
      !/\d/.test(input[cursor + 1] ?? "")
    ) {
      continue;
    }

    const year = input.slice(yearStart, cursor);
    cursor += 1;
    const sequenceStart = cursor;
    while (
      cursor < input.length &&
      /\d/.test(input[cursor] ?? "") &&
      cursor - sequenceStart < CVE_MAX_SEQUENCE_LENGTH
    ) {
      cursor += 1;
    }
    const sequenceLength = cursor - sequenceStart;
    if (
      sequenceLength < CVE_MIN_SEQUENCE_LENGTH ||
      /\d/.test(input[cursor] ?? "") ||
      isIdentifierCharacter(input[cursor])
    ) {
      continue;
    }

    const sequence = input.slice(sequenceStart, cursor);
    const yearNum = Number(year);
    if (yearNum < 1999 || yearNum > 2099 || /^0+$/u.test(sequence)) {
      continue;
    }
    const value = `CVE-${year}-${sequence}`;
    if (occurrences === maxMatches) {
      return { observables: [...byIdentifier.values()], truncated: true };
    }

    const evidence: ObservableEvidence = {
      start,
      end: cursor,
      text: input.slice(start, cursor),
    };
    const prior = byIdentifier.get(value);
    if (prior) {
      byIdentifier.set(value, {
        ...prior,
        evidence: [...prior.evidence, evidence],
      });
    } else {
      byIdentifier.set(value, {
        id: "cve_identifier",
        kind: "cve",
        value,
        evidence: [evidence],
      });
    }
    occurrences += 1;
    start = cursor - 1;
  }

  return { observables: [...byIdentifier.values()], truncated: false };
}

function recognizeAttackId(input: string, maxMatches: number): RecognizerMatches {
  const byIdentifier = new Map<string, ObservableMatch>();
  const prefixes = ATTACK_ID_FAMILIES.map((f) => f.prefix)
    .sort((a, b) => b.length - a.length)
    .join("|");
  const pattern = new RegExp(
    `(?<![A-Za-z0-9_.-])(?:${prefixes})\\d{4}(?:\\.\\d{3})?(?![A-Za-z0-9_.-])`,
    "giu",
  );
  let occurrences = 0;
  for (const match of input.matchAll(pattern)) {
    const parsed = parseAttackId(match[0]);
    if (!parsed || match.index === undefined) continue;
    if (occurrences === maxMatches) {
      return { observables: [...byIdentifier.values()], truncated: true };
    }
    const evidence: ObservableEvidence = {
      start: match.index,
      end: match.index + match[0].length,
      text: match[0],
    };
    const prior = byIdentifier.get(parsed.id);
    byIdentifier.set(
      parsed.id,
      prior
        ? { ...prior, evidence: [...prior.evidence, evidence] }
        : {
            id: "mitre_attack_id",
            kind: "attack_id",
            value: parsed.id,
            evidence: [evidence],
          },
    );
    occurrences += 1;
  }
  return { observables: [...byIdentifier.values()], truncated: false };
}

function recognizePublicUrl(input: string, maxMatches: number): RecognizerMatches {
  const byUrl = new Map<string, ObservableMatch>();
  const extracted = extractPublicUrls(input, { maxMatches });
  for (const match of extracted.matches) {
    const evidence: ObservableEvidence = {
      start: match.start,
      end: match.end,
      text: match.text,
    };
    const prior = byUrl.get(match.url);
    byUrl.set(
      match.url,
      prior
        ? { ...prior, evidence: [...prior.evidence, evidence] }
        : {
            id: "public_url",
            kind: "url",
            value: match.url,
            evidence: [evidence],
          },
    );
  }
  return { observables: [...byUrl.values()], truncated: extracted.truncated };
}

function recognizePublicDomain(
  input: string,
  maxMatches: number,
  context: RecognizeContext,
): RecognizerMatches {
  const byDomain = new Map<string, ObservableMatch>();
  const extracted = extractPublicDomains(input, {
    maxMatches,
    excludedSpans: context.excludedSpans,
  });
  for (const match of extracted.matches) {
    const evidence: ObservableEvidence = {
      start: match.start,
      end: match.end,
      text: match.text,
    };
    const prior = byDomain.get(match.domain);
    byDomain.set(
      match.domain,
      prior
        ? { ...prior, evidence: [...prior.evidence, evidence] }
        : {
            id: "public_domain",
            kind: "domain",
            value: match.domain,
            evidence: [evidence],
          },
    );
  }
  return { observables: [...byDomain.values()], truncated: extracted.truncated };
}

/**
 * Matches 12-digit AWS account IDs only inside explicit ARN segments or
 * AWS log/field cues so generic 12-digit numbers (timestamps, phone numbers,
 * order IDs) are ignored.
 */
function recognizeAwsAccountId(input: string, maxMatches: number): RecognizerMatches {
  const byAccount = new Map<string, ObservableMatch>();
  const seenSpans = new Set<string>();
  const rawMatches: Array<{ readonly start: number; readonly end: number; readonly id: string }> =
    [];

  const arnPattern =
    /(?<![A-Za-z0-9_.-])arn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:(\d{12})(?=:|$)/gu;
  for (const match of input.matchAll(arnPattern)) {
    const rawId = match[1];
    const id = parseAwsAccountId(rawId);
    if (!rawId || !id || match.index === undefined) continue;
    const start = match.index + match[0].length - rawId.length;
    const end = start + rawId.length;
    const spanKey = `${start}:${end}`;
    if (seenSpans.has(spanKey)) continue;
    seenSpans.add(spanKey);
    rawMatches.push({ start, end, id });
  }

  const fieldPattern =
    /(?<![A-Za-z0-9_.-])(?:awsAccountId|aws_account_id|aws_account|awsAccount|recipientAccountId|recipient_account_id|accountId|account_id|ownerId|payerAccountId|masterAccountId|linkedAccountId|sourceAccount|source_account|aws:PrincipalAccount|aws:SourceAccount|aws:ResourceAccount|AWS::AccountId|AWS Account(?: ID)?|Account ID|"AWS")\s*["']?\s*[:=]\s*["']?(?<![0-9A-Za-z_-])(\d{12})(?![0-9A-Za-z_-])/giu;
  for (const match of input.matchAll(fieldPattern)) {
    const rawId = match[1];
    const id = parseAwsAccountId(rawId);
    if (!rawId || !id || match.index === undefined) continue;
    const start = match.index + match[0].length - rawId.length;
    const end = start + rawId.length;
    const spanKey = `${start}:${end}`;
    if (seenSpans.has(spanKey)) continue;
    seenSpans.add(spanKey);
    rawMatches.push({ start, end, id });
  }

  rawMatches.sort((a, b) => a.start - b.start);
  let occurrences = 0;
  for (const item of rawMatches) {
    if (occurrences === maxMatches) {
      return { observables: [...byAccount.values()], truncated: true };
    }
    const evidence: ObservableEvidence = {
      start: item.start,
      end: item.end,
      text: item.id,
    };
    const prior = byAccount.get(item.id);
    byAccount.set(
      item.id,
      prior
        ? { ...prior, evidence: [...prior.evidence, evidence] }
        : {
            id: "aws_account_id",
            kind: "aws_account_id",
            value: item.id,
            evidence: [evidence],
          },
    );
    occurrences += 1;
  }
  return { observables: [...byAccount.values()], truncated: false };
}

const RECOGNIZER_DEFINITIONS: readonly RecognizerDefinition[] = [
  {
    id: "public_ipv4",
    version: 2,
    kind: "ipv4",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizePublicIPv4,
  },
  {
    id: "public_ipv6",
    version: 1,
    kind: "ipv6",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizePublicIPv6,
  },
  {
    id: "cve_identifier",
    version: 1,
    kind: "cve",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizeCveIdentifier,
  },
  {
    id: "mitre_attack_id",
    version: 1,
    kind: "attack_id",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizeAttackId,
  },
  {
    id: "public_url",
    version: 1,
    kind: "url",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizePublicUrl,
  },
  {
    id: "public_domain",
    version: 1,
    kind: "domain",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizePublicDomain,
  },
  {
    id: "aws_account_id",
    version: 1,
    kind: "aws_account_id",
    maxInputChars: 8_192,
    maxMatches: 128,
    recognize: recognizeAwsAccountId,
  },
];

export const RECOGNIZER_REGISTRY: readonly RecognizerMetadata[] = RECOGNIZER_DEFINITIONS.map(
  ({ recognize: _recognize, ...metadata }) => metadata,
);

/**
 * Runs registered bounded recognizers against `input`. Suppresses domain
 * matches whose spans fall inside already-matched public URLs.
 */
export function recognizeText(input: string, options?: RecognizeTextOptions): RecognitionRun {
  const observables: ObservableMatch[] = [];
  const diagnostics: RecognitionDiagnostic[] = [];
  const inputLimited: RecognizerId[] = [];
  const truncated: RecognizerId[] = [];
  const excludedSpans: DomainTextSpan[] = [];
  const allowedIds = options?.recognizerIds ? new Set(options.recognizerIds) : null;
  const allowedKinds = options?.kinds ? new Set(options.kinds) : null;

  for (const recognizer of RECOGNIZER_DEFINITIONS) {
    if (allowedIds && !allowedIds.has(recognizer.id)) continue;
    if (allowedKinds && !allowedKinds.has(recognizer.kind)) continue;
    if (input.length > recognizer.maxInputChars) {
      inputLimited.push(recognizer.id);
      continue;
    }
    const recognized = recognizer.recognize(input, recognizer.maxMatches, { excludedSpans });
    if (recognized.truncated) {
      truncated.push(recognizer.id);
    }
    if (recognizer.id === "public_url") {
      for (const item of recognized.observables) {
        for (const ev of item.evidence) {
          excludedSpans.push({ start: ev.start, end: ev.end });
        }
      }
    }
    observables.push(...recognized.observables);
    diagnostics.push(...(recognized.diagnostics ?? []).filter((value) => value.candidates > 0));
  }

  return { observables, diagnostics, inputLimited, truncated };
}
