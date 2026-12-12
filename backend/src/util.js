import crypto from "node:crypto";

const sortKeys = (v) => {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") {
    return Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]));
  }
  return v;
};
/** Canonical JSON: sorted keys, so hashes are stable. */
export const canon = (v) => JSON.stringify(sortKeys(v));
export const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");
