import { classifyIPv4Cidr, type IPv4NetworkClass } from "./ipv4.js";
import { classifyIPv6Cidr, type IPv6NetworkClass } from "./ipv6.js";
import {
  type ObservableKind,
  RECOGNIZER_REGISTRY,
  type RecognizerId,
  recognizeText,
} from "./recognizer.js";

const DEFAULT_SKIP_TAGS = new Set([
  "SCRIPT",
  "STYLE",
  "NOSCRIPT",
  "CODE",
  "INPUT",
  "TEXTAREA",
  "TITLE",
  "SVG",
  "OPTION",
]);

const REFERENCE_MARKER =
  /(?:section|sec\.?|subsection|clause|paragraph|chapter|article|§)\s*[:#-]?\s*$/i;
const REFERENCE_COLUMN =
  /rfc|references?|citations?|standard|specification|version|build|oid|control|requirement/i;

const DEFAULT_MAX_TEXT_NODES = 20_000;
const MAX_RECOGNIZER_INPUT_CHARS = Math.min(
  ...RECOGNIZER_REGISTRY.map(({ maxInputChars }) => maxInputChars),
);
const MAX_RECOGNIZER_CHUNK_CHARS = Math.floor(MAX_RECOGNIZER_INPUT_CHARS / 2);

const TEXT_NODE_TYPE = 3;
const ELEMENT_NODE_TYPE = 1;

export interface DomObservableMatch {
  readonly kind: ObservableKind | "cidr";
  readonly value: string;
  readonly range: Range;
  readonly text: string;
  readonly networkClass?: IPv4NetworkClass | IPv6NetworkClass;
}

export interface DomScanResult {
  readonly matches: ReadonlyMap<string, readonly DomObservableMatch[]>;
  readonly truncated: boolean;
  readonly candidateCount: number;
  readonly rejectedCandidates: readonly string[];
}

export interface ScanDomOptions {
  /** Maximum number of text nodes visited per scan pass (default: 20,000). */
  readonly maxTextNodes?: number;
  /** CSS selectors whose matching elements (and subtrees) are skipped. */
  readonly ignoreSelectors?: readonly string[];
  /** Attribute names whose presence causes an element (and subtree) to be skipped. */
  readonly ignoreAttributes?: readonly string[];
  /** Limit scanning to specific recognizer IDs. */
  readonly recognizerIds?: readonly RecognizerId[];
  /** Limit scanning to specific observable kinds. */
  readonly kinds?: readonly ObservableKind[];
}

function isSafeTextChunkBoundary(value: string | undefined): boolean {
  return value !== undefined && /[\s,;()[\]{}"']/u.test(value);
}

function lastSafeTextChunkBoundary(input: string, start: number, end: number): number | null {
  for (let index = end; index > start; index -= 1) {
    if (isSafeTextChunkBoundary(input[index - 1])) return index;
  }
  return null;
}

function nextSafeTextChunkBoundary(input: string, start: number): number | null {
  for (let index = start; index < input.length; index += 1) {
    if (isSafeTextChunkBoundary(input[index])) return index + 1;
  }
  return null;
}

interface TextChunk {
  readonly text: string;
  readonly offset: number;
}

interface TextChunkStep {
  readonly chunk?: TextChunk;
  readonly nextOffset: number;
}

function nextTextChunk(input: string, offset: number): TextChunkStep {
  const remaining = input.length - offset;
  if (remaining <= MAX_RECOGNIZER_CHUNK_CHARS) {
    return {
      chunk: { text: input.slice(offset), offset },
      nextOffset: input.length,
    };
  }

  const limit = offset + MAX_RECOGNIZER_CHUNK_CHARS;
  const boundary = lastSafeTextChunkBoundary(input, offset, limit);
  if (boundary !== null && boundary > offset) {
    return {
      chunk: { text: input.slice(offset, boundary), offset },
      nextOffset: boundary,
    };
  }

  const nextBoundary = nextSafeTextChunkBoundary(input, limit);
  return {
    nextOffset: nextBoundary ?? input.length,
  };
}

function isHiddenElement(element: Element): boolean {
  if (element.hasAttribute("hidden")) return true;
  if (typeof globalThis.getComputedStyle === "function") {
    const style = globalThis.getComputedStyle(element);
    if (style.display === "none" || style.visibility === "hidden") return true;
  }
  return false;
}

function isEditableElement(element: Element): boolean {
  const contentEditable = element.getAttribute("contenteditable");
  return contentEditable !== null && contentEditable !== "false";
}

function isSkippableElement(element: Element, options: ScanDomOptions): boolean {
  if (DEFAULT_SKIP_TAGS.has(element.tagName.toUpperCase())) return true;
  if (isHiddenElement(element) || isEditableElement(element)) return true;

  if (options.ignoreAttributes) {
    for (const attr of options.ignoreAttributes) {
      if (element.hasAttribute(attr)) return true;
    }
  }

  if (options.ignoreSelectors) {
    for (const selector of options.ignoreSelectors) {
      if (element.matches(selector)) return true;
    }
  }

  return false;
}

function isReferenceLikeIPv4(textNode: Text, start: number): boolean {
  const previous = textNode.previousSibling ?? textNode.parentNode?.previousSibling;
  const context = `${previous?.textContent ?? ""}${textNode.data.slice(Math.max(0, start - 96), start)}`;
  if (
    /(?:^|[\s;(["'=,{])[A-Za-z][A-Za-z0-9._-]*\/$/u.test(context) ||
    /(?:Mozilla|AppleWebKit|Chrome|Chromium|Safari|Firefox|FxiOS|CriOS|Edg|EdgA|EdgiOS|OPR|SamsungBrowser|Version)\/$/iu.test(
      context,
    ) ||
    /\b(?:Chrome(?: Mobile(?: iOS)?| Webview)?|Chromium|Firefox(?: Mobile)?|Microsoft Edge|(?:Mobile )?Safari|Opera(?: Mobile| Mini)?|Samsung Internet|Internet Explorer|Silk|Yandex Browser|Vivaldi|Huawei Browser(?: Mobile)?|version|ver\.?|release|build)\s*[:=#]?\s*$/iu.test(
      context,
    )
  ) {
    return true;
  }
  if (REFERENCE_MARKER.test(context)) return true;
  const cell = textNode.parentElement?.closest("td,th") as HTMLTableCellElement | null;
  const table = cell?.closest("table") as HTMLTableElement | null;
  const headerText = table?.rows[0]?.cells[cell?.cellIndex ?? -1]?.textContent ?? "";
  return REFERENCE_COLUMN.test(headerText);
}

/**
 * URL paths like `https://104.16.5.5/24` are not CIDR tokens; the preceding
 * `//` disambiguates them.
 */
function cidrPrefixText(
  text: string,
  start: number,
  end: number,
): { readonly prefixText: string; readonly end: number } | null {
  if (text.slice(0, start).endsWith("//")) return null;
  const match = /^\/(\d{1,3})(?![0-9A-Za-z_])/u.exec(text.slice(end));
  return match === null ? null : { prefixText: match[1] ?? "", end: end + match[0].length };
}

function* textNodesUnder(node: Node, options: ScanDomOptions): Generator<Text> {
  for (const child of Array.from(node.childNodes)) {
    if (child.nodeType === TEXT_NODE_TYPE) {
      yield child as Text;
      continue;
    }
    if (child.nodeType !== ELEMENT_NODE_TYPE) continue;
    const element = child as Element;
    if (isSkippableElement(element, options)) continue;
    yield* textNodesUnder(element, options);
    if (element.shadowRoot) {
      yield* textNodesUnder(element.shadowRoot, options);
    }
  }
}

/**
 * Walks visible text nodes under `root`, descending into open shadow roots
 * while skipping `<script>`, `<style>`, `<noscript>`, `<code>`, `<input>`,
 * `<textarea>`, `[contenteditable]`, hidden elements, and any caller-supplied
 * `ignoreSelectors` or `ignoreAttributes`.
 */
export function scanDom(root: Node, options: ScanDomOptions = {}): DomScanResult {
  const maxTextNodes = options.maxTextNodes ?? DEFAULT_MAX_TEXT_NODES;
  const doc = root.ownerDocument ?? (root as Document);
  const matches = new Map<string, DomObservableMatch[]>();
  const candidateTokens: string[] = [];
  const acceptedCandidateTexts = new Set<string>();
  let truncated = false;
  let visited = 0;

  for (const textNode of textNodesUnder(root, options)) {
    if (visited >= maxTextNodes) {
      truncated = true;
      break;
    }

    const text = textNode.textContent ?? "";
    let offset = 0;
    while (offset < text.length) {
      const step = nextTextChunk(text, offset);
      offset = step.nextOffset;
      if (!step.chunk) {
        truncated = true;
        continue;
      }

      const chunk = step.chunk;
      const ipv4Candidates = chunk.text.match(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/gu);
      const ipv6Candidates = chunk.text.match(/(?<![0-9a-z:_])[0-9a-f:]{2,39}(?![0-9a-z:_])/giu);
      candidateTokens.push(
        ...(ipv4Candidates ?? []),
        ...(ipv6Candidates?.filter((value) => value.split(":").length > 2) ?? []),
      );

      const run = recognizeText(chunk.text, {
        recognizerIds: options.recognizerIds,
        kinds: options.kinds,
      });
      if (run.inputLimited.length > 0 || run.truncated.length > 0) {
        truncated = true;
      }

      for (const observable of run.observables) {
        for (const evidence of observable.evidence) {
          const evidenceStart = chunk.offset + evidence.start;
          const evidenceEnd = chunk.offset + evidence.end;
          const currentText = textNode.data;
          if (
            evidenceStart < 0 ||
            evidenceEnd > currentText.length ||
            currentText.slice(evidenceStart, evidenceEnd) !== evidence.text
          ) {
            continue;
          }
          if (observable.kind === "ipv4" && isReferenceLikeIPv4(textNode, evidenceStart)) {
            continue;
          }
          acceptedCandidateTexts.add(evidence.text);

          const cidrSuffix =
            observable.kind === "ipv4" || observable.kind === "ipv6"
              ? cidrPrefixText(text, evidenceStart, evidenceEnd)
              : null;
          const cidrClassification =
            cidrSuffix === null
              ? null
              : observable.kind === "ipv6"
                ? classifyIPv6Cidr(`${observable.value}/${cidrSuffix.prefixText}`)
                : classifyIPv4Cidr(`${observable.value}/${cidrSuffix.prefixText}`);
          // Reject malformed CIDR tokens (e.g. `104.16.5.5/33`) rather than
          // silently degrading them into host addresses.
          if (cidrSuffix !== null && (cidrClassification === null || !cidrClassification.ok)) {
            continue;
          }

          const occurrenceEnd = cidrSuffix?.end ?? evidenceEnd;
          if (occurrenceEnd > currentText.length) continue;

          const range = doc.createRange();
          range.setStart(textNode, evidenceStart);
          range.setEnd(textNode, occurrenceEnd);

          const cidr = cidrClassification?.ok ? cidrClassification : null;
          const canonicalValue = cidr?.cidr ?? observable.value;
          const networkClass = cidr?.networkClass ?? observable.networkClass;
          const match: DomObservableMatch = {
            kind: cidr !== null ? "cidr" : observable.kind,
            value: canonicalValue,
            range,
            text: currentText.slice(evidenceStart, occurrenceEnd),
            ...(networkClass !== undefined ? { networkClass } : {}),
          };

          const existing = matches.get(canonicalValue);
          if (existing) {
            existing.push(match);
          } else {
            matches.set(canonicalValue, [match]);
          }
        }
      }
    }

    visited += 1;
  }

  return {
    matches,
    truncated,
    candidateCount: candidateTokens.length,
    rejectedCandidates: [
      ...new Set(candidateTokens.filter((token) => !acceptedCandidateTexts.has(token))),
    ].slice(0, 8),
  };
}
