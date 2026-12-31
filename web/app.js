import { scanDom } from "./lib/dom.js";
import { recognizeText } from "./lib/index.js";

const authUrlTrap = ["http://", "user", ":", "pass", "@evil.example"].join("");

const PRESETS = {
  mixed: [
    "Beacon observed at hxxps[://]c2[.]evil-infra[.]org/gate.php from 198[.]51[.]100[.]25",
    "and 104.16.5.5 referencing T1059.001, CVE-2026-12345, and arn:aws:iam::123456789012:role/audit.",
    "",
    `False-positive traps: report.zip, main.py, archive.mov, Chrome/120.0.0.1, 0177.0.0.1, ${authUrlTrap}, and 104.16.5.5/33.`,
  ].join("\n"),
  traps: [
    "Filename collisions: report.zip, main.py, archive.mov.",
    "Browser version: Chrome/120.0.0.1 and Firefox 128.0.0.1.",
    "Non-canonical IPv4: 0177.0.0.1 and 999.1.2.3.",
    `Embedded credentials URL: ${authUrlTrap}`,
    "Invalid CIDR suffix (rejected by scanDom): 104.16.5.5/33.",
  ].join("\n"),
  defanged: [
    "Primary C2: hxxps[://]c2[.]evil-infra[.]org/gate.php",
    "Fallback: hxxp(://)relay(.)example-c2[dot]net/beacon",
    "Egress nodes: 198[.]51[.]100[.]25, 203(.)0(.)113(.)40, 104[dot]16[dot]5[dot]5",
    "Tracked under T1059.001 and CVE-2026-12345.",
  ].join("\n"),
};

const tabText = document.getElementById("tab-text");
const tabDom = document.getElementById("tab-dom");
const panelText = document.getElementById("panel-text");
const panelDom = document.getElementById("panel-dom");

const textInput = document.getElementById("text-input");
const textHighlight = document.getElementById("text-highlight");
const textObservables = document.getElementById("text-observables");
const textEmpty = document.getElementById("text-empty");
const textDiagnostics = document.getElementById("text-diagnostics");

const domFixture = document.getElementById("dom-fixture");
const rescanDomButton = document.getElementById("rescan-dom");
const domMatches = document.getElementById("dom-matches");
const domEmpty = document.getElementById("dom-empty");
const domDiagnostics = document.getElementById("dom-diagnostics");

let domLoaded = false;

function clearNode(node) {
  node.replaceChildren();
}

function createCell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

function createDiagItem(label, value) {
  const item = document.createElement("div");
  item.className = "diag-item";

  const labelEl = document.createElement("div");
  labelEl.className = "diag-label";
  labelEl.textContent = label;

  const valueEl = document.createElement("div");
  valueEl.className = "diag-value";
  valueEl.textContent = value;

  item.append(labelEl, valueEl);
  return item;
}

function collectNonOverlappingSpans(observables, inputLength) {
  const raw = [];
  for (const obs of observables) {
    for (const ev of obs.evidence) {
      if (ev.start < 0 || ev.end > inputLength || ev.start >= ev.end) continue;
      raw.push({
        start: ev.start,
        end: ev.end,
        kind: obs.kind,
        value: obs.value,
      });
    }
  }

  raw.sort((a, b) => a.start - b.start || b.end - a.end);

  const selected = [];
  let cursor = 0;
  for (const span of raw) {
    if (span.start < cursor) continue;
    selected.push(span);
    cursor = span.end;
  }
  return selected;
}

function renderHighlightedText(input, observables) {
  clearNode(textHighlight);
  const spans = collectNonOverlappingSpans(observables, input.length);
  const fragment = document.createDocumentFragment();
  let cursor = 0;

  for (const span of spans) {
    if (span.start > cursor) {
      fragment.append(document.createTextNode(input.slice(cursor, span.start)));
    }
    const mark = document.createElement("mark");
    mark.className = "ioc-mark";
    mark.title = `${span.kind}: ${span.value}`;
    mark.textContent = input.slice(span.start, span.end);
    fragment.append(mark);
    cursor = span.end;
  }

  if (cursor < input.length) {
    fragment.append(document.createTextNode(input.slice(cursor)));
  }

  if (input.length === 0) {
    fragment.append(document.createTextNode("Enter text above to scan."));
  }

  textHighlight.append(fragment);
}

function renderTextObservables(observables) {
  clearNode(textObservables);
  textEmpty.hidden = observables.length > 0;

  const fragment = document.createDocumentFragment();
  for (const obs of observables) {
    const tr = document.createElement("tr");
    const spans = obs.evidence.map((ev) => `${ev.start}..${ev.end}`).join(", ");
    tr.append(
      createCell(obs.kind),
      createCell(obs.value),
      createCell(obs.networkClass ?? "-"),
      createCell(spans),
    );
    fragment.append(tr);
  }
  textObservables.append(fragment);
}

function renderTextDiagnostics(run) {
  clearNode(textDiagnostics);
  const fragment = document.createDocumentFragment();

  for (const diag of run.diagnostics) {
    fragment.append(
      createDiagItem(
        `${diag.recognizerId} (${diag.syntax})`,
        `candidates: ${diag.candidates}, rejected: ${diag.rejected}`,
      ),
    );
  }

  fragment.append(
    createDiagItem(
      "inputLimited",
      run.inputLimited.length > 0 ? run.inputLimited.join(", ") : "[]",
    ),
    createDiagItem("truncated", run.truncated.length > 0 ? run.truncated.join(", ") : "[]"),
  );

  textDiagnostics.append(fragment);
}

function runTextScan() {
  const input = textInput.value;
  const run = recognizeText(input);
  renderHighlightedText(input, run.observables);
  renderTextObservables(run.observables);
  renderTextDiagnostics(run);
}

function runDomScan() {
  const result = scanDom(domFixture);
  clearNode(domMatches);

  const rows = [];
  for (const list of result.matches.values()) {
    for (const match of list) {
      rows.push(match);
    }
  }

  domEmpty.hidden = rows.length > 0;
  const fragment = document.createDocumentFragment();
  for (const match of rows) {
    const tr = document.createElement("tr");
    tr.append(
      createCell(match.kind),
      createCell(match.value),
      createCell(match.text),
      createCell(match.networkClass ?? "-"),
    );
    fragment.append(tr);
  }
  domMatches.append(fragment);

  clearNode(domDiagnostics);
  domDiagnostics.append(
    createDiagItem("candidateCount", String(result.candidateCount)),
    createDiagItem(
      "rejectedCandidates",
      result.rejectedCandidates.length > 0 ? result.rejectedCandidates.join(", ") : "[]",
    ),
    createDiagItem("truncated", String(result.truncated)),
  );
  domLoaded = true;
}

function activateTab(mode) {
  const isText = mode === "text";
  tabText.setAttribute("aria-selected", String(isText));
  tabText.tabIndex = isText ? 0 : -1;
  panelText.hidden = !isText;

  tabDom.setAttribute("aria-selected", String(!isText));
  tabDom.tabIndex = isText ? -1 : 0;
  panelDom.hidden = isText;

  if (!isText && !domLoaded) {
    runDomScan();
  }
}

tabText.addEventListener("click", () => activateTab("text"));
tabDom.addEventListener("click", () => activateTab("dom"));

textInput.addEventListener("input", runTextScan);

for (const button of document.querySelectorAll("[data-preset]")) {
  button.addEventListener("click", () => {
    const presetKey = button.getAttribute("data-preset");
    if (presetKey && presetKey in PRESETS) {
      textInput.value = PRESETS[presetKey];
      runTextScan();
    }
  });
}

rescanDomButton.addEventListener("click", runDomScan);

textInput.value = PRESETS.mixed;
runTextScan();
