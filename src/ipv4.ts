const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export type PublicIPv4RejectReason = "invalid" | "reserved";

export type PublicIPv4Result =
  | { readonly ok: true; readonly address: string }
  | { readonly ok: false; readonly reason: PublicIPv4RejectReason };

export type IPv4NetworkClass =
  | "public"
  | "private"
  | "cgnat"
  | "loopback"
  | "link_local"
  | "documentation"
  | "multicast"
  | "unspecified"
  | "benchmarking"
  | "special_use";

export type IPv4Classification =
  | {
      readonly ok: true;
      readonly address: string;
      readonly networkClass: IPv4NetworkClass;
    }
  | { readonly ok: false; readonly reason: "invalid" };

export type IPv4CidrClassification =
  | {
      readonly ok: true;
      readonly cidr: string;
      readonly networkClass: IPv4NetworkClass;
    }
  | { readonly ok: false; readonly reason: "invalid" };

export type PublicIPv4CidrResult =
  | { readonly ok: true; readonly cidr: string }
  | { readonly ok: false; readonly reason: PublicIPv4RejectReason };

interface ReservedBlock {
  readonly network: number;
  readonly mask: number;
  readonly networkClass: Exclude<IPv4NetworkClass, "public">;
}

function hasNoLeadingZero(segment: string): boolean {
  return segment.length === 1 || segment[0] !== "0";
}

function toBlock(cidr: string, networkClass: ReservedBlock["networkClass"]): ReservedBlock {
  const [address, prefixText] = cidr.split("/");
  const octets = (address ?? "").split(".").map(Number);
  const prefixLength = Number(prefixText);
  const [a, b, c, d] = octets as [number, number, number, number];
  const network = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const mask = prefixLength === 0 ? 0 : (0xffffffff << (32 - prefixLength)) >>> 0;
  return { network: (network & mask) >>> 0, mask, networkClass };
}

/**
 * IANA IPv4 special-purpose address registry entries excluded from public
 * observables: https://www.iana.org/assignments/iana-ipv4-special-registry/
 */
const RESERVED_BLOCKS: readonly ReservedBlock[] = [
  ["0.0.0.0/8", "unspecified"],
  ["10.0.0.0/8", "private"],
  ["100.64.0.0/10", "cgnat"],
  ["127.0.0.0/8", "loopback"],
  ["169.254.0.0/16", "link_local"],
  ["172.16.0.0/12", "private"],
  ["192.0.0.0/24", "special_use"],
  ["192.0.2.0/24", "documentation"],
  ["192.31.196.0/24", "special_use"],
  ["192.52.193.0/24", "special_use"],
  ["192.88.99.0/24", "special_use"],
  ["192.168.0.0/16", "private"],
  ["192.175.48.0/24", "special_use"],
  ["198.18.0.0/15", "benchmarking"],
  ["198.51.100.0/24", "documentation"],
  ["203.0.113.0/24", "documentation"],
  ["224.0.0.0/4", "multicast"],
  ["240.0.0.0/4", "special_use"],
].map(([cidr, networkClass]) =>
  toBlock(cidr ?? "0.0.0.0/0", networkClass as ReservedBlock["networkClass"]),
);

function specialClass(value: number): ReservedBlock["networkClass"] | null {
  return (
    RESERVED_BLOCKS.find((block) => (value & block.mask) >>> 0 === block.network)?.networkClass ??
    null
  );
}

function parseIPv4Octets(input: string): readonly [number, number, number, number] | null {
  const trimmed = input.trim();
  const match = IPV4_PATTERN.exec(trimmed);
  if (!match) return null;
  const octetStrings = match.slice(1) as [string, string, string, string];
  if (!octetStrings.every(hasNoLeadingZero)) return null;
  const octets = octetStrings.map(Number);
  if (octets.some((octet) => octet > 255)) return null;
  return octets as unknown as readonly [number, number, number, number];
}

/** Parses a strict dotted-quad IPv4 address into an unsigned 32-bit BigInt. */
export function parseIPv4ToBigInt(input: string): bigint | null {
  const octets = parseIPv4Octets(input);
  if (!octets) return null;
  const [a, b, c, d] = octets;
  return BigInt(((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

/** Formats an unsigned 32-bit BigInt as a dotted-quad IPv4 address. */
export function formatIPv4FromBigInt(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 255n)).join(".");
}

/** Parses a strict IPv4 CIDR into its address, prefix, and masked network BigInt. */
export function parseIPv4CidrToBigInt(input: string): {
  readonly address: bigint;
  readonly prefix: number;
  readonly network: bigint;
} | null {
  const match = /^(.*)\/(\d{1,2})$/u.exec(input.trim());
  if (!match) return null;
  const address = parseIPv4ToBigInt(match[1] ?? "");
  const prefix = Number(match[2]);
  if (address === null || prefix > 32) return null;
  const mask = prefix === 0 ? 0n : (0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn;
  return { address, prefix, network: address & mask };
}

/** Validates and canonicalizes an IPv4 CIDR string to its network address. */
export function canonicalizeIPv4Cidr(input: string): string | null {
  const parsed = parseIPv4CidrToBigInt(input);
  if (!parsed) return null;
  return `${formatIPv4FromBigInt(parsed.network)}/${parsed.prefix}`;
}

/** Parses every strict dotted-quad and deterministically classifies its network use. */
export function classifyIPv4(input: string): IPv4Classification {
  const octets = parseIPv4Octets(input);
  if (!octets) return { ok: false, reason: "invalid" };
  const [a, b, c, d] = octets;
  const value = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  return {
    ok: true,
    address: `${a}.${b}.${c}.${d}`,
    networkClass: specialClass(value) ?? "public",
  };
}

/**
 * Parses and canonicalizes a strict dotted-quad IPv4 address, rejecting
 * structurally invalid, non-canonical (leading-zero octets), and
 * IANA-reserved/private/internal addresses.
 */
export function parsePublicIPv4(input: string): PublicIPv4Result {
  const classified = classifyIPv4(input);
  if (!classified.ok) return classified;
  if (classified.networkClass !== "public") {
    return { ok: false, reason: "reserved" };
  }
  return { ok: true, address: classified.address };
}

/** Parses a strict IPv4 CIDR and canonicalizes host bits to its network. */
export function classifyIPv4Cidr(input: string): IPv4CidrClassification {
  const match = /^(.*)\/(\d{1,2})$/u.exec(input.trim());
  if (!match) return { ok: false, reason: "invalid" };
  const classified = classifyIPv4(match[1] ?? "");
  const prefixLength = Number(match[2]);
  if (!classified.ok || prefixLength > 32) return { ok: false, reason: "invalid" };
  const octets = classified.address.split(".").map(Number);
  const [a, b, c, d] = octets as [number, number, number, number];
  const value = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const mask = prefixLength === 0 ? 0 : (0xffffffff << (32 - prefixLength)) >>> 0;
  const network = value & mask;
  const canonical = [
    (network >>> 24) & 255,
    (network >>> 16) & 255,
    (network >>> 8) & 255,
    network & 255,
  ].join(".");
  const networkClassification = classifyIPv4(canonical);
  if (!networkClassification.ok) return { ok: false, reason: "invalid" };
  return {
    ok: true,
    cidr: `${canonical}/${prefixLength}`,
    networkClass: networkClassification.networkClass,
  };
}

/** Rejects any CIDR that starts in public space but spans a reserved block. */
export function parsePublicIPv4Cidr(input: string): PublicIPv4CidrResult {
  const classified = classifyIPv4Cidr(input);
  if (!classified.ok) return classified;
  if (classified.networkClass !== "public") {
    return { ok: false, reason: "reserved" };
  }
  const candidate = toBlock(classified.cidr, "special_use");
  const end = candidate.network + (0xffffffff - candidate.mask);
  if (
    RESERVED_BLOCKS.some(
      (block) =>
        candidate.network <= block.network + (0xffffffff - block.mask) && end >= block.network,
    )
  ) {
    return { ok: false, reason: "reserved" };
  }
  return { ok: true, cidr: classified.cidr };
}
