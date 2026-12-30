export type PublicIPv6RejectReason = "invalid" | "reserved";

export type PublicIPv6Result =
  | { readonly ok: true; readonly address: string }
  | { readonly ok: false; readonly reason: PublicIPv6RejectReason };

export type IPv6NetworkClass =
  | "public"
  | "unique_local"
  | "link_local"
  | "loopback"
  | "multicast"
  | "documentation"
  | "unspecified"
  | "special_use";

export type IPv6Classification =
  | {
      readonly ok: true;
      readonly address: string;
      readonly networkClass: IPv6NetworkClass;
    }
  | { readonly ok: false; readonly reason: "invalid" };

export type IPv6CidrClassification =
  | {
      readonly ok: true;
      readonly cidr: string;
      readonly networkClass: IPv6NetworkClass;
    }
  | { readonly ok: false; readonly reason: "invalid" };

export type PublicIPv6CidrResult =
  | { readonly ok: true; readonly cidr: string }
  | { readonly ok: false; readonly reason: PublicIPv6RejectReason };

export interface ParseIPv6Options {
  readonly allowIPv4Embedded?: boolean;
}

const IPV4_TAIL_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u;

function ipv4TailToGroups(segment: string): readonly [number, number] | null {
  const match = IPV4_TAIL_PATTERN.exec(segment);
  if (!match) return null;
  const octetStrings = match.slice(1, 5);
  if (octetStrings.some((s) => s.length > 1 && s[0] === "0")) return null;
  const octets = octetStrings.map(Number);
  if (octets.some((octet) => octet > 255)) return null;
  const [a, b, c, d] = octets as [number, number, number, number];
  return [(a << 8) | b, (c << 8) | d];
}

function parseHexSide(side: string, allowIPv4Tail: boolean): readonly number[] | null {
  if (side === "") return [];
  const parts = side.split(":");
  const groups: number[] = [];
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index] ?? "";
    if (allowIPv4Tail && index === parts.length - 1 && part.includes(".")) {
      const tail = ipv4TailToGroups(part);
      if (tail === null) return null;
      groups.push(tail[0], tail[1]);
      continue;
    }
    if (!/^[0-9a-f]{1,4}$/u.test(part)) return null;
    groups.push(Number.parseInt(part, 16));
  }
  return groups;
}

/** Parses a strict IPv6 literal into eight 16-bit group numbers. */
export function parseIPv6Groups(
  input: string,
  options?: ParseIPv6Options,
): readonly number[] | null {
  const value = input.trim();
  if (value === "" || value.includes("%") || value.includes(":::")) {
    return null;
  }
  const allowIPv4Embedded = options?.allowIPv4Embedded === true;
  if (!allowIPv4Embedded && value.includes(".")) return null;

  const halves = value.toLowerCase().split("::");
  if (halves.length > 2) return null;

  if (halves.length === 1) {
    const groups = parseHexSide(halves[0] ?? "", allowIPv4Embedded);
    return groups?.length === 8 ? groups : null;
  }

  const left = parseHexSide(halves[0] ?? "", false);
  const right = parseHexSide(halves[1] ?? "", allowIPv4Embedded);
  if (left === null || right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array.from({ length: missing }, () => 0), ...right];
}

/** Formats eight 16-bit groups per RFC 5952 canonical text. */
export function formatIPv6Groups(groups: readonly number[]): string {
  let bestStart = -1;
  let bestLength = 0;
  for (let start = 0; start < groups.length; ) {
    if (groups[start] !== 0) {
      start += 1;
      continue;
    }
    let end = start;
    while (end < groups.length && groups[end] === 0) end += 1;
    const length = end - start;
    if (length > bestLength && length >= 2) {
      bestStart = start;
      bestLength = length;
    }
    start = end;
  }
  if (bestStart < 0) return groups.map((group) => group.toString(16)).join(":");
  const left = groups
    .slice(0, bestStart)
    .map((group) => group.toString(16))
    .join(":");
  const right = groups
    .slice(bestStart + bestLength)
    .map((group) => group.toString(16))
    .join(":");
  return `${left}::${right}`;
}

/** Converts eight 16-bit groups into an unsigned 128-bit BigInt. */
export function ipv6GroupsToBigInt(groups: readonly number[]): bigint {
  return groups.reduce((value, group) => (value << 16n) + BigInt(group), 0n);
}

/** Converts an unsigned 128-bit BigInt into eight 16-bit groups. */
export function ipv6BigIntToGroups(value: bigint): readonly number[] {
  return Array.from({ length: 8 }, (_, index) =>
    Number((value >> BigInt((7 - index) * 16)) & 0xffffn),
  );
}

/** Parses an IPv6 literal into an unsigned 128-bit BigInt. */
export function parseIPv6ToBigInt(input: string, options?: ParseIPv6Options): bigint | null {
  const groups = parseIPv6Groups(input, options);
  return groups ? ipv6GroupsToBigInt(groups) : null;
}

/** Formats an unsigned 128-bit BigInt as RFC 5952 canonical IPv6 text. */
export function formatIPv6FromBigInt(value: bigint): string {
  return formatIPv6Groups(ipv6BigIntToGroups(value));
}

/** Parses a strict IPv6 CIDR into its address, prefix, and masked network BigInt. */
export function parseIPv6CidrToBigInt(
  input: string,
  options?: ParseIPv6Options,
): {
  readonly address: bigint;
  readonly prefix: number;
  readonly network: bigint;
} | null {
  const match = /^(.*)\/(\d{1,3})$/u.exec(input.trim());
  if (!match) return null;
  const groups = parseIPv6Groups(match[1] ?? "", options);
  const prefix = Number(match[2]);
  if (groups?.length !== 8 || prefix > 128) return null;
  const address = ipv6GroupsToBigInt(groups);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
  return { address, prefix, network: address & mask };
}

/** Validates and canonicalizes an IPv6 CIDR to its RFC 5952 network form. */
export function canonicalizeIPv6Cidr(input: string, options?: ParseIPv6Options): string | null {
  const parsed = parseIPv6CidrToBigInt(input, options);
  if (!parsed) return null;
  return `${formatIPv6FromBigInt(parsed.network)}/${parsed.prefix}`;
}

function inPrefix(value: bigint, network: bigint, prefixLength: number): boolean {
  const shift = BigInt(128 - prefixLength);
  return value >> shift === network >> shift;
}

const GLOBAL_UNICAST = 0x20000000000000000000000000000000n;
const DOCUMENTATION = 0x20010db8000000000000000000000000n;
const DOCUMENTATION_3FFF = 0x3fff0000000000000000000000000000n;
const SPECIAL_IETF = 0x20010000000000000000000000000000n;
const UNIQUE_LOCAL = 0xfc000000000000000000000000000000n;
const LINK_LOCAL = 0xfe800000000000000000000000000000n;
const MULTICAST = 0xff000000000000000000000000000000n;

const SPECIAL_USE_BLOCKS: readonly [bigint, number][] = [
  [0x00000000000000000000ffff00000000n, 96], // IPv4-mapped
  [0x0064ff9b000000000000000000000000n, 96], // IPv4-IPv6 translation
  [0x0064ff9b000100000000000000000000n, 48],
  [0x0100_0000_0000_0000_0000_0000_0000_0000n, 64], // discard-only
  [0x0100_0000_0000_0001_0000_0000_0000_0000n, 64], // dummy prefix (100:0:0:1::/64)
  [0x2001_0000_0000_0000_0000_0000_0000_0000n, 32], // TEREDO
  [0x2001_0001_0000_0000_0000_0000_0000_0001n, 128], // PCP anycast (2001:1::1)
  [0x2001_0001_0000_0000_0000_0000_0000_0002n, 128], // NAT traversal anycast (2001:1::2)
  [0x2001_0001_0000_0000_0000_0000_0000_0003n, 128], // DNS-SD anycast (2001:1::3)
  [0x20010002000000000000000000000000n, 48], // benchmarking
  [0x20010003000000000000000000000000n, 32], // AMT
  [0x20010004011200000000000000000000n, 48], // AS112-v6
  [0x20010010000000000000000000000000n, 28], // deprecated ORCHID
  [0x20010020000000000000000000000000n, 28], // ORCHIDv2
  [0x20010030000000000000000000000000n, 28], // DETs
  [0x20020000000000000000000000000000n, 16], // 6to4
  [0x2620004f800000000000000000000000n, 48], // AS112 direct delegation
  [0x3fff0000000000000000000000000000n, 20], // documentation
  [0x5f000000000000000000000000000000n, 16], // SRv6 SIDs
];

/** Parses every supported IPv6 literal and classifies local/special-use ranges. */
export function classifyIPv6(input: string): IPv6Classification {
  const groups = parseIPv6Groups(input);
  if (groups?.length !== 8) return { ok: false, reason: "invalid" };
  const value = ipv6GroupsToBigInt(groups);
  const address = formatIPv6Groups(groups);
  if (value === 0n) return { ok: true, address, networkClass: "unspecified" };
  if (value === 1n) return { ok: true, address, networkClass: "loopback" };
  if (inPrefix(value, UNIQUE_LOCAL, 7)) return { ok: true, address, networkClass: "unique_local" };
  if (inPrefix(value, LINK_LOCAL, 10)) return { ok: true, address, networkClass: "link_local" };
  if (inPrefix(value, MULTICAST, 8)) return { ok: true, address, networkClass: "multicast" };
  if (inPrefix(value, DOCUMENTATION, 32))
    return { ok: true, address, networkClass: "documentation" };
  if (inPrefix(value, DOCUMENTATION_3FFF, 20))
    return { ok: true, address, networkClass: "documentation" };
  if (
    SPECIAL_USE_BLOCKS.some(([network, prefixLength]) => inPrefix(value, network, prefixLength))
  ) {
    return { ok: true, address, networkClass: "special_use" };
  }
  if (!inPrefix(value, GLOBAL_UNICAST, 3) || inPrefix(value, SPECIAL_IETF, 23)) {
    return { ok: true, address, networkClass: "special_use" };
  }
  return { ok: true, address, networkClass: "public" };
}

/**
 * Parses public IPv6 literals using RFC 5952 canonical text. IPv4-embedded,
 * zone-scoped, local, multicast, documentation, and IETF special-purpose
 * ranges are rejected rather than coerced.
 */
export function parsePublicIPv6(input: string): PublicIPv6Result {
  const classified = classifyIPv6(input);
  if (!classified.ok) return classified;
  if (classified.networkClass !== "public") {
    return { ok: false, reason: "reserved" };
  }
  return { ok: true, address: classified.address };
}

/** Parses a strict IPv6 CIDR and canonicalizes host bits to its network. */
export function classifyIPv6Cidr(input: string): IPv6CidrClassification {
  const parsed = parseIPv6CidrToBigInt(input);
  if (!parsed) return { ok: false, reason: "invalid" };
  const canonical = formatIPv6FromBigInt(parsed.network);
  const networkClassification = classifyIPv6(canonical);
  if (!networkClassification.ok) return { ok: false, reason: "invalid" };
  return {
    ok: true,
    cidr: `${canonical}/${parsed.prefix}`,
    networkClass: networkClassification.networkClass,
  };
}

/** Rejects any CIDR that starts in public space but spans a reserved block. */
export function parsePublicIPv6Cidr(input: string): PublicIPv6CidrResult {
  const classified = classifyIPv6Cidr(input);
  if (!classified.ok) return classified;
  if (classified.networkClass !== "public") {
    return { ok: false, reason: "reserved" };
  }
  const [networkText = "", prefixText = ""] = classified.cidr.split("/");
  const value = parseIPv6ToBigInt(networkText);
  if (value === null) return { ok: false, reason: "invalid" };
  const prefixLength = Number(prefixText);
  const excluded: readonly [bigint, number][] = [
    [DOCUMENTATION, 32],
    [SPECIAL_IETF, 23],
    ...SPECIAL_USE_BLOCKS,
  ];
  if (
    prefixLength < 3 ||
    excluded.some(([network, prefix]) => inPrefix(value, network, Math.min(prefixLength, prefix)))
  ) {
    return { ok: false, reason: "reserved" };
  }
  return { ok: true, cidr: classified.cidr };
}
