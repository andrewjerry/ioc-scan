import { describe, expect, it } from "vitest";

import { parseAwsAccountId } from "../src/awsAccountId.js";

describe("parseAwsAccountId", () => {
  it("accepts 12-digit AWS account IDs and preserves leading zeros", () => {
    expect(parseAwsAccountId("012345678901")).toBe("012345678901");
    expect(parseAwsAccountId(" 123456789012 ")).toBe("123456789012");
  });

  it.each(["12345678901", "1234567890123", "12345678901a", "", 123456789012, null, undefined])(
    "rejects invalid AWS account ID %s",
    (value) => {
      expect(parseAwsAccountId(value)).toBeNull();
    },
  );
});
