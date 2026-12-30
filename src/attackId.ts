/** MITRE ATT&CK external-ID syntax families. Syntax does not assert catalog membership. */
export const ATTACK_ID_FAMILIES = [
  {
    prefix: "TA",
    kind: "tactic",
    label: "Tactic",
    stixTypes: ["x-mitre-tactic"],
  },
  {
    prefix: "T",
    kind: "technique",
    label: "Technique",
    stixTypes: ["attack-pattern"],
  },
  {
    prefix: "M",
    kind: "mitigation",
    label: "Mitigation",
    stixTypes: ["course-of-action"],
  },
  {
    prefix: "DET",
    kind: "detection_strategy",
    label: "Detection strategy",
    stixTypes: ["x-mitre-detection-strategy"],
  },
  { prefix: "C", kind: "campaign", label: "Campaign", stixTypes: ["campaign"] },
  { prefix: "G", kind: "group", label: "Group", stixTypes: ["intrusion-set"] },
  {
    prefix: "S",
    kind: "software",
    label: "Software",
    stixTypes: ["malware", "tool"],
  },
  { prefix: "A", kind: "asset", label: "Asset", stixTypes: ["x-mitre-asset"] },
  {
    prefix: "AN",
    kind: "analytic",
    label: "Analytic",
    stixTypes: ["x-mitre-analytic"],
  },
  {
    prefix: "DC",
    kind: "data_component",
    label: "Data component",
    stixTypes: ["x-mitre-data-component"],
  },
] as const;

export type AttackObjectKind = (typeof ATTACK_ID_FAMILIES)[number]["kind"] | "subtechnique";

export interface AttackId {
  readonly id: string;
  readonly kind: AttackObjectKind;
}

/** Parses a complete ATT&CK external ID, never a numeric fragment or STIX UUID. */
export function parseAttackId(value: unknown): AttackId | null {
  if (typeof value !== "string" || value.length > 12) return null;
  const match = /^([A-Za-z]{1,3})(\d{4})(?:\.(\d{3}))?$/u.exec(value.trim());
  if (!match) return null;
  const prefix = match[1]?.toUpperCase();
  const family = ATTACK_ID_FAMILIES.find((entry) => entry.prefix === prefix);
  if (!family || (match[3] !== undefined && family.kind !== "technique")) return null;
  return {
    id: `${family.prefix}${match[2]}${match[3] === undefined ? "" : `.${match[3]}`}`,
    kind: match[3] === undefined ? family.kind : "subtechnique",
  };
}
