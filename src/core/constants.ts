// ─── Constants ────────────────────────────────────────────────────────────────

/** Current MajikSLink JSON/model version. */
export const SLINK_VERSION = 2 as const;

/**
 * Version of the canonical signing protocol. Kept at v1 because the signed
 * canonical URL format is unchanged by the SLink storage/model redesign.
 */
export const CANONICAL_VERSION = 1 as const;
export const CANONICAL_PREFIX = "majik-slink-v1:" as const;
export const CODE_PREFIX = "majik-slink:" as const;
export const CODE_HEX_LENGTH = 32 as const; // chars from the 64-char SHA-256 hex digest
