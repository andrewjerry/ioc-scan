import { scanDom } from "./lib/dom.js";
import { RECOGNIZER_REGISTRY, recognizeText } from "./lib/index.js";

const byId = (id) => document.getElementById(id);
const input = byId("text-input");
const backdrop = byId("text-highlight");
const testValue = byId("test-value");
const fixture = byId("dom-fixture");
const table = byId("observables");
const tabs = document.querySelectorAll('[role="tab"]');
const presets = document.querySelectorAll("[data-preset]");
const contexts = document.querySelectorAll("[data-context]");
const limit = Math.min(...RECOGNIZER_REGISTRY.map((entry) => entry.maxInputChars));
const format = new Intl.NumberFormat("en-US");
const labels = {
  ipv4: "IPv4",
  ipv6: "IPv6",
  domain: "Domain",
  url: "URL",
  attack_id: "ATT&CK",
  cve: "CVE",
  aws_account_id: "AWS ID",
  cidr: "CIDR",
  hash: "Hash",
};

const samples = {
  mixed: {
    text: [
      "Source    198[.]51[.]100[.]25",
      "URL       hxxps://relay-lab[.]net",
      "DNS       cdn.relay-lab.net",
      "ATT&CK    T1059.001",
      "CVE       CVE-2026-12345",
      "accountId=123456789012",
      "",
      "Files     report.zip, main.py",
      "Browser   Chrome/120.0.0.1",
    ].join("\n"),
    note: "The filenames and Chrome version don’t match.",
  },
  defanged: {
    text: [
      "hxxps[://]c2[.]relay-lab[.]net/a",
      "hxxp(://)cdn(.)relay-lab[dot]net/beacon",
      "cdn[.]relay-lab[.]net",
      "",
      "203[.]0[.]113[.]40",
      "203.0.113.40",
      "2001:db8::1",
    ].join("\n"),
    note: "Both IPv4 spans share one canonical value. Select either span to find it in the text.",
  },
  traps: {
    text: [
      "Files     report.zip, main.py, archive.mov",
      "Browser   Chrome/120.0.0.1",
      "Octal     0177.0.0.1",
      "Invalid   999.1.2.3",
      "Ticket    123456789012",
      "",
      "Host      report[.]zip",
      "Source    120.0.0.1",
      "accountId=123456789012",
    ].join("\n"),
    note: "Compare report.zip with report[.]zip. The brackets signal a domain. The account number also needs an AWS field or ARN.",
  },
  hashes: {
    text: [
      "MD5",
      "d41d8cd98f00b204e9800998ecf8427e",
      "SHA-1",
      "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      "SHA-256",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ].join("\n"),
    note: "These are digests of an empty file. Remove a digit to test the length check.",
  },
};

const contextNotes = {
  p: "Move the value into code to see the scanner skip it.",
  code: "The scanner skips text inside <code>, even when it contains a valid address.",
  input: "The scanner skips form fields. Their values stay out of the results.",
  version: "The Version heading tells the scanner to skip IPv4 matches in this column.",
};

let context = "p";
let values = [];
let copyTimer;
const markers = new WeakMap();

function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

// Sweep the portfolio demo's ellipse motif across the drawing.
const rosette = document.querySelector(".rosette");
const coil = byId("coil");
for (let i = 0; i <= 48; i++) {
  const t = i / 48;
  const ring = document.createElementNS("http://www.w3.org/2000/svg", "ellipse");
  ring.setAttribute("rx", "36");
  ring.setAttribute("ry", "82");
  ring.setAttribute("transform", `translate(${74 + 392 * t} 96) rotate(${180 * t - 22})`);
  coil.append(ring);
  if (i < 15) {
    const petal = ring.cloneNode();
    petal.setAttribute("rx", "21");
    petal.setAttribute("ry", "49");
    petal.setAttribute("transform", `translate(56 56) rotate(${i * 12})`);
    rosette.append(petal);
  }
}

// Keep inferred digests separate from the library's recognizers and their diagnostics.
function hashCandidates(text) {
  const matches = new Map();
  const sizes = { 32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512" };
  for (const match of text.matchAll(/\b[a-f0-9]{32,128}\b/gi)) {
    const raw = match[0];
    if (!sizes[raw.length]) continue;
    const value = raw.toLowerCase();
    if (!matches.has(value)) {
      matches.set(value, {
        kind: "hash",
        value,
        hint: `Possible ${sizes[raw.length]}`,
        evidence: [],
      });
    }
    matches
      .get(value)
      .evidence.push({ start: match.index, end: match.index + raw.length, text: raw });
  }
  return [...matches.values()];
}

function syncScroll() {
  backdrop.scrollTop = input.scrollTop;
  backdrop.scrollLeft = input.scrollLeft;
}

// Mirror only the backgrounds. The native textarea owns editing, selection and wrapping.
function paintText(text, rows) {
  backdrop.replaceChildren();
  if (!rows.length) return;
  const spans = rows.flatMap((row) => row.evidence).sort((a, b) => a.start - b.start);
  let cursor = 0;
  for (const span of spans) {
    if (span.end <= cursor) {
      markers.set(span, backdrop.lastElementChild);
      continue;
    }
    if (span.start > cursor) backdrop.append(text.slice(cursor, span.start));
    backdrop.append(element("mark", text.slice(Math.max(span.start, cursor), span.end)));
    markers.set(span, backdrop.lastElementChild);
    cursor = span.end;
  }
  backdrop.append(text.slice(cursor), "\u200b");
  syncScroll();
}

function inspect(span) {
  if (span.range) {
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(span.range);
    span.range.startContainer.parentElement.scrollIntoView({ block: "nearest" });
    return;
  }
  input.focus({ preventScroll: true });
  input.setSelectionRange(span.start, span.end);
  // Scroll to the corresponding line even when the selection is outside the editor.
  const marker = markers.get(span);
  if (marker) input.scrollTop = marker.offsetTop - input.clientHeight / 3;
  input.scrollIntoView({ block: "nearest" });
}

async function copy(text) {
  const status = byId("copy-status");
  clearTimeout(copyTimer);
  try {
    await navigator.clipboard.writeText(text);
    status.textContent = text.includes("\n") ? "Copied all values" : "Copied value";
  } catch {
    status.textContent = "Clipboard unavailable. Select the value and copy it manually.";
  }
  copyTimer = setTimeout(() => status.replaceChildren(), 3000);
}

function resultRow(row) {
  const tr = document.createElement("tr");
  const type = element("td", labels[row.kind]);
  const value = element("td", row.value);
  if (row.networkClass || row.hint) value.append(element("small", row.networkClass ?? row.hint));

  const spans = document.createElement("td");
  for (const span of row.evidence) {
    const button = element("button", `[${span.start}, ${span.end})`);
    button.title = span.text;
    button.setAttribute("aria-label", `${button.textContent} Select ${span.text}`);
    button.addEventListener("click", () => inspect(span));
    spans.append(button);
  }

  const action = document.createElement("td");
  const button = document.createElement("button");
  button.setAttribute("aria-label", `Copy ${row.value}`);
  button.title = "Copy value";
  button.append(byId("copy-all").querySelector("svg").cloneNode(true));
  button.addEventListener("click", () => copy(row.value));
  action.append(button);
  tr.append(type, value, spans, action);
  return tr;
}

function render(rows, warning, diagnostics) {
  values = rows.map((row) => row.value);
  byId("count").textContent = rows.length;
  byId("scan-status").textContent =
    `${rows.length} ${rows.length === 1 ? "observable" : "observables"}`;
  byId("copy-all").disabled = !rows.length;
  byId("copy-status").replaceChildren();
  byId("warning").hidden = !warning;
  byId("warning").textContent = warning;
  byId("empty").hidden = rows.length > 0 || !!warning;
  byId("empty").textContent =
    input.value || !byId("panel-dom").hidden
      ? "No matches. Try a different sample or edit the source."
      : "Paste text or choose a sample to start scanning.";
  byId("span-note").hidden = !rows.length;
  byId("hash-note").hidden = !rows.some((row) => row.kind === "hash");
  table.tBodies[0].replaceChildren(...rows.map(resultRow));
  byId("diagnostics").replaceChildren(...diagnostics.map((line) => element("p", line)));
}

function scanText() {
  const text = input.value;
  const run = recognizeText(text);
  const hashes = text.length <= limit ? hashCandidates(text) : [];
  const rows = [...run.observables, ...hashes].sort(
    (a, b) => a.evidence[0].start - b.evidence[0].start,
  );
  const sample = Object.values(samples).find((item) => item.text === text);
  for (const preset of presets) {
    const active = samples[preset.dataset.preset] === sample;
    preset.setAttribute("aria-pressed", String(active));
  }
  byId("example-note").textContent = sample?.note ?? "";
  byId("length").textContent = `${format.format(text.length)} / ${format.format(limit)}`;
  byId("clear").disabled = !text;
  byId("api").textContent = "recognizeText()";
  byId("span-note").textContent =
    "Select a span to find the original text. Offsets start at 0 and exclude the end.";
  paintText(text, rows);

  const diagnostics = run.diagnostics.map(
    (d) => `${d.recognizerId} (${d.syntax}) · ${d.candidates} candidates · ${d.rejected} rejected`,
  );
  diagnostics.push(
    `Input limit exceeded: ${run.inputLimited.join(", ") || "none"}`,
    `Match limit reached: ${run.truncated.join(", ") || "none"}`,
  );
  let warning = "";
  if (run.inputLimited.length)
    warning = `Shorten the input to ${format.format(limit)} UTF-16 units or fewer to scan it.`;
  if (run.truncated.length)
    warning = `Partial results. Match limit reached for ${run.truncated.join(", ")}.`;
  render(rows, warning, diagnostics);
}

function scanPage() {
  for (const button of contexts)
    button.setAttribute("aria-pressed", String(context === button.dataset.context));
  const tooLong = testValue.value.length > limit;
  const test = tooLong ? "" : testValue.value;
  const target = byId("test-node");
  target.replaceChildren();
  byId("version").textContent = context === "version" ? test : "120.0.0.1";
  if (context === "input") {
    const field = document.createElement("input");
    field.setAttribute("aria-label", "Sample form field");
    field.readOnly = true;
    field.value = test;
    target.append(field);
  } else if (context !== "version") {
    target.append(element(context === "code" ? "code" : "p", test));
  }
  byId("context-note").textContent = contextNotes[context];
  byId("api").textContent = "scanDom()";
  byId("span-note").textContent =
    "Select a span to find the original text. Offsets start at 0 in each text node and exclude the end.";

  const run = scanDom(fixture);
  const rows = [];
  const ranges = [];
  for (const matches of run.matches.values()) {
    const { kind, value, networkClass } = matches[0];
    const evidence = matches.map(({ range, text }) => {
      ranges.push(range);
      return { range, text, start: range.startOffset, end: range.endOffset };
    });
    rows.push({ kind, value, networkClass, evidence });
  }
  rows.sort((a, b) =>
    a.evidence[0].range.compareBoundaryPoints(Range.START_TO_START, b.evidence[0].range),
  );
  if (CSS.highlights) CSS.highlights.set("matches", new Highlight(...ranges));
  let warning = run.truncated ? "Partial results. The DOM scan reached a limit." : "";
  if (tooLong)
    warning = `Test value omitted. Shorten it to ${format.format(limit)} UTF-16 units or fewer.`;
  render(rows, warning, [
    `IP candidates: ${run.candidateCount}`,
    `Rejected candidates: ${run.rejectedCandidates.join(", ") || "none"}`,
    `Truncated: ${run.truncated}`,
  ]);
}

function activate(tab) {
  for (const button of tabs) {
    const active = button === tab;
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
    byId(button.getAttribute("aria-controls")).hidden = !active;
  }
  if (tab === byId("tab-text")) scanText();
  else scanPage();
}

for (const tab of tabs) {
  tab.addEventListener("click", () => {
    history.replaceState(null, "", tab === tabs[1] ? "#dom" : "#text");
    activate(tab);
  });
  tab.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    let next = tab === tabs[0] ? tabs[1] : tabs[0];
    if (event.key === "Home") next = tabs[0];
    if (event.key === "End") next = tabs[1];
    next.focus();
    next.click();
  });
}

for (const preset of presets) {
  preset.addEventListener("click", () => {
    input.value = samples[preset.dataset.preset].text;
    input.scrollTop = 0;
    scanText();
  });
}
input.addEventListener("input", scanText);
input.addEventListener("scroll", syncScroll);
byId("clear").addEventListener("click", () => {
  input.value = "";
  input.focus();
  scanText();
});
for (const button of contexts) {
  button.addEventListener("click", () => {
    context = button.dataset.context;
    scanPage();
  });
}
testValue.addEventListener("input", scanPage);
byId("reset").addEventListener("click", () => {
  testValue.value = testValue.defaultValue;
  context = "p";
  scanPage();
});
byId("copy-all").addEventListener("click", () => copy(values.join("\n")));

function restoreMode() {
  activate(location.hash === "#dom" ? tabs[1] : tabs[0]);
}

input.value = samples.mixed.text;
window.addEventListener("hashchange", () => {
  if (["#dom", "#text", ""].includes(location.hash)) restoreMode();
});
restoreMode();
