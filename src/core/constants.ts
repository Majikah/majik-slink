// ─── Constants ────────────────────────────────────────────────────────────────

import { KeyId, type KeyId as MajikKeyId } from "@majikah/majik-key";

/** Current MajikSLink JSON/model version. */
export const SLINK_VERSION = 2 as const;

/**
 * Canonical signing protocol version retained for the pre-launch query-policy
 * semantics. No live SLinks exist, so the payload can be finalized without
 * migrating existing signatures; the externally agreed prefix remains v1.
 */
export const CANONICAL_VERSION = 1 as const;
export const CANONICAL_PREFIX = "majik-slink-v1:" as const;
export const CODE_PREFIX = "majik-slink:" as const;
export const CODE_HEX_LENGTH = 32 as const; // chars from the 64-char SHA-256 hex digest

/**
 * Fixed default SLink signing profile. This snapshot deliberately does not
 * follow future changes to Majik Signature's package-level default.
 */
export const DEFAULT_SLINK_SIGNATURE_ALGORITHMS: readonly MajikKeyId[] = Object.freeze([
  KeyId.ED25519,
  KeyId.ML_DSA_87,
]);

// ─── Untrusted-input limits ───────────────────────────────────────────────────

/** Maximum UTF-8 JSON size accepted by full and compact SLink ingress. */
export const MAX_SLINK_JSON_BYTES = 1 * 1024 * 1024;
/** Maximum Base64 characters accepted by the full-JSON transport decoder. */
export const MAX_SLINK_JSON_BASE64_CHARS =
  Math.ceil(MAX_SLINK_JSON_BYTES / 3) * 4;
/** Maximum complete detached MJKSIG artifact size accepted by SLink. */
export const MAX_SLINK_MJKSIG_BYTES = 1 * 1024 * 1024;
/** Maximum raw URL length accepted by SLink URL entry points. */
export const MAX_SLINK_URL_CHARS = 8_192;
/** Maximum query entries accepted from one URL, including duplicate names. */
export const MAX_SLINK_QUERY_PARAM_ENTRIES = 256;
/** Maximum allowlisted query parameter names accepted by a SLink policy. */
export const MAX_SLINK_QUERY_PARAM_KEYS = 64;
/** Maximum length of a single allowlisted query parameter name. */
export const MAX_SLINK_QUERY_PARAM_KEY_CHARS = 256;
/** Maximum UTF-16 code units accepted for id, user_id, and MUID fields. */
export const MAX_SLINK_IDENTIFIER_CHARS = 256;
/** Maximum object nesting depth accepted for caller-provided JSON objects. */
export const MAX_SLINK_JSON_DEPTH = 16;
/** Maximum JSON values accepted for caller-provided JSON objects. */
export const MAX_SLINK_JSON_NODES = 2_048;
