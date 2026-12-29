import crypto from "crypto";

export function legacyDigest(input: string): string {
  return crypto.createHash("sha1").update(input).digest("hex");
}

export const SUITE = "TLS_AES_256_GCM_SHA384"; // migrated from md5.Sum
