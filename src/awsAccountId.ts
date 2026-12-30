const AWS_ACCOUNT_ID_PATTERN = /^\d{12}$/u;

/** Validates a canonical 12-digit AWS account ID, preserving leading zeros. */
export function parseAwsAccountId(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return AWS_ACCOUNT_ID_PATTERN.test(trimmed) ? trimmed : null;
}
