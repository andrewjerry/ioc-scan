import { recognizeText } from "../dist/index.js";

const sample = [
  "Beacon observed at hxxps[://]c2[.]evil-infra[.]org/gate.php",
  "from 198[.]51[.]100[.]25 and 104.16.5.5",
  "referencing T1059.001 and CVE-2026-12345.",
  "Ignore report.zip, main.py, and archive.mov.",
].join(" ");

const result = recognizeText(sample);

for (const obs of result.observables) {
  const extra = obs.networkClass ? ` (${obs.networkClass})` : "";
  console.log(`${obs.kind}: ${obs.value}${extra}`);
}
