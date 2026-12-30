import { describe, expect, it } from "vitest";

import { parseAttackId } from "../src/attackId.js";
import { recognizeText } from "../src/recognizer.js";

describe("ATT&CK external IDs", () => {
  it("finds every supported family in text with canonical deduplication", () => {
    const ids = [
      "TA0001",
      "T1059",
      "T1059.001",
      "M1031",
      "DET0001",
      "C0022",
      "G0082",
      "S0039",
      "A0011",
      "AN0001",
      "DC0119",
    ];
    const found = recognizeText(`${ids.join(" ")} t1059`).observables.filter(
      (item) => item.kind === "attack_id",
    );
    expect(found.map((item) => item.value)).toEqual(ids);
    expect(found.find((item) => item.value === "T1059")?.evidence).toHaveLength(2);
  });

  it.each(["xDET0001", "DC01190", "AN0001.001", "TA0001-suffix", "A0011_name", "G0082suffix"])(
    "does not match partial identifiers: %s",
    (value) => {
      expect(recognizeText(value).observables.filter((item) => item.kind === "attack_id")).toEqual(
        [],
      );
    },
  );

  it.each([
    ["TA0001", "tactic"],
    ["T1059", "technique"],
    ["T1059.001", "subtechnique"],
    ["M1031", "mitigation"],
    ["DET0001", "detection_strategy"],
    ["C0022", "campaign"],
    ["G0082", "group"],
    ["S0039", "software"],
    ["A0011", "asset"],
    ["AN0001", "analytic"],
    ["DC0119", "data_component"],
  ])("parses %s as %s", (id, kind) => {
    expect(parseAttackId(id)).toEqual({ id, kind });
    expect(parseAttackId(id.toLowerCase())).toEqual({ id, kind });
  });

  it.each([
    "T1059.01",
    "T1059.0010",
    "TA0001.001",
    "AN0001.001",
    "DS0001",
    "T10590",
    "1059",
    "prefixT1059",
    "T1059 suffix",
    "T1059\u0000",
    "Ｔ1059",
    "attack-pattern--1234",
    null,
    {},
    1059,
  ])("rejects incomplete or unsupported value %s", (value) => {
    expect(parseAttackId(value)).toBeNull();
  });
});
