/**
 * Public entry point for `@majikah/majik-slink`.
 *
 * Exposes the SLink model, public persistence/option types, SLink-specific
 * errors and input limits, plus selected low-level URL helpers. The broader
 * URL utility API is available from `@majikah/majik-slink/utils`.
 */

// ── Main class ────────────────────────────────────────────────────────────────
export { MajikSLink } from "./majik-slink.js";

// ── Types ─────────────────────────────────────────────────────────────────────
export type * from "./core/types.js";

// ── Errors ────────────────────────────────────────────────────────────────────
export * from "./core/errors.js";

// ── Constants ─────────────────────────────────────────────────────────────────
export * from "./core/constants.js";

// ── Low-level utilities (opt-in) ──────────────────────────────────────────────

export {
  parseUrlInfo,
  buildCanonical,
  detectSource,
  defaultVerificationMethod,
} from "./core/utils.js";
