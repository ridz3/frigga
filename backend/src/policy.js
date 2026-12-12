// Deterministic policy loader with tamper detection (fails closed).
import fs from "node:fs";
import { POLICY_FILE } from "./config.js";
import { sha256 } from "./util.js";

export class PolicyTampered extends Error {}

const raw = fs.readFileSync(POLICY_FILE);
const STARTUP_SHA = sha256(raw);
const POLICY = JSON.parse(raw.toString("utf8"));

/** Re-hash the file on every call so edits are caught immediately. */
export function getPolicy() {
  if (sha256(fs.readFileSync(POLICY_FILE)) !== STARTUP_SHA) {
    throw new PolicyTampered("policy file changed after startup; all actions denied");
  }
  return POLICY;
}
export const policySha = () => STARTUP_SHA;
