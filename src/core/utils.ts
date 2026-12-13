// ─── Internal helpers ─────────────────────────────────────────────────────────

import { MajikKey } from "@majikah/majik-key";
import { MajikSLinkSigningError, MajikSLinkValidationError } from "./errors.js";
import {
  SLinkClaimType,
  SLinkQueryParamsPolicy,
  SLinkSource,
  SLinkVerificationMethod,
  SLinkUrlInput,
  UrlInfo,
} from "./types.js";
import {
  CANONICAL_PREFIX,
  MAX_SLINK_QUERY_PARAM_ENTRIES,
  MAX_SLINK_QUERY_PARAM_KEYS,
  MAX_SLINK_QUERY_PARAM_KEY_CHARS,
  MAX_SLINK_URL_CHARS,
} from "./constants.js";
import { assertExactKeys, cloneSafeJsonObject } from "./input.js";
import psl from "psl";

export async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const buffer = await crypto.subtle.digest("SHA-256", encoded);
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function generateId(): string {
  // 16-byte random hex — replace with your preferred ID strategy (uuid, nanoid, etc.)
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Detect the likely source platform from a registered domain.
 */
export function detectSource(sld: string): SLinkSource {
  switch (sld.toLowerCase()) {
    case "youtube":
      return "youtube";
    case "twitter":
    case "x":
      return "x";
    case "instagram":
      return "instagram";
    case "tiktok":
      return "tiktok";
    case "github":
      return "github";
    default:
      return "other";
  }
}

// ─── Validators ───────────────────────────────────────────────────────────────

export function assertNonEmptyString(
  value: unknown,
  name: string,
): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new MajikSLinkValidationError(
      `"${name}" must be a non-empty string.`,
    );
  }
}

function getUrlInputValue(input: SLinkUrlInput): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) {
    // Bypass caller-defined own/subclass href getters. The native accessor
    // reads the URL internal slot and rejects Proxy-wrapped impostors.
    const nativeHrefGetter = Object.getOwnPropertyDescriptor(URL.prototype, "href")?.get;
    if (!nativeHrefGetter) {
      throw new MajikSLinkValidationError("Native URL access is unavailable.");
    }
    try {
      return nativeHrefGetter.call(input) as string;
    } catch (error) {
      throw new MajikSLinkValidationError("URL must be a genuine URL instance.", error);
    }
  }
  throw new MajikSLinkValidationError("URL must be provided as a string or URL instance.");
}

/**
 * Parse an absolute URL string or copy a URL instance.
 * This is the shared WHATWG URL conversion used by the public utility layer
 * and SLink-specific normalization.
 */
export function toURL(input: SLinkUrlInput): URL {
  const value = getUrlInputValue(input);
  try {
    return new URL(value);
  } catch (err) {
    throw new MajikSLinkValidationError(
      "URL input must be an absolute, valid URL.",
      err,
    );
  }
}

/**
 * Parse and validate one detached URL instance for SLink use. The URL is
 * created exactly once, then reused for normalization and metadata parsing.
 */
function normalizeSLinkUrlObject(rawUrl: SLinkUrlInput): URL {
  const value = getUrlInputValue(rawUrl);
  if (value.length === 0 || value.length > MAX_SLINK_URL_CHARS) {
    throw new MajikSLinkValidationError(
      `URL must be a non-empty string no longer than ${MAX_SLINK_URL_CHARS} characters.`,
    );
  }
  if (/[\x00-\x1f\x7f]/.test(value)) {
    throw new MajikSLinkValidationError("URL must not contain control characters.");
  }

  const parsedUrl = toURL(value);
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new MajikSLinkValidationError(
      `URL must use http or https. Got: "${parsedUrl.protocol}"`,
    );
  }
  if (parsedUrl.username.length > 0 || parsedUrl.password.length > 0) {
    throw new MajikSLinkValidationError(
      "URL must not contain embedded username or password credentials.",
    );
  }
  if (parsedUrl.href.length > MAX_SLINK_URL_CHARS) {
    throw new MajikSLinkValidationError(
      `URL must be a non-empty string no longer than ${MAX_SLINK_URL_CHARS} characters.`,
    );
  }
  return parsedUrl;
}

/** Retained as a low-level assertion for internal callers. */
export function assertValidHttpUrl(value: string): void {
  normalizeSLinkUrlObject(value);
}

function readNativeMajikKeyState(key: unknown): { fingerprint: string; isLocked: boolean } {
  const fingerprintGetter = Object.getOwnPropertyDescriptor(MajikKey.prototype, "fingerprint")?.get;
  const lockedGetter = Object.getOwnPropertyDescriptor(MajikKey.prototype, "isLocked")?.get;
  if (!fingerprintGetter || !lockedGetter) {
    throw new TypeError("MajikKey runtime brand accessors are unavailable");
  }
  // Both accessors read MajikKey private fields. Calling them directly checks
  // the real instance brand without evaluating a caller-defined property.
  const fingerprint = fingerprintGetter.call(key);
  const isLocked = lockedGetter.call(key);
  if (typeof fingerprint !== "string" || fingerprint.length === 0) {
    throw new TypeError("MajikKey fingerprint is invalid");
  }
  return { fingerprint, isLocked };
}

export function assertMajikKey(key: unknown): asserts key is MajikKey {
  if (!key || typeof key !== "object") {
    throw new MajikSLinkValidationError("A MajikKey instance is required.");
  }
  try {
    readNativeMajikKeyState(key);
  } catch (error) {
    throw new MajikSLinkValidationError(
      "Provided key is not a genuine MajikKey instance.",
      error,
    );
  }
}

export function assertUnlockedKey(key: MajikKey): void {
  let isLocked: boolean;
  try {
    isLocked = readNativeMajikKeyState(key).isLocked;
  } catch (error) {
    throw new MajikSLinkSigningError("MajikKey runtime state is invalid.", error);
  }
  if (isLocked) {
    throw new MajikSLinkSigningError(
      "MajikKey is locked. Call unlock() before creating a MajikSLink.",
    );
  }
}

// ─── URL normalisation ────────────────────────────────────────────────────────

/**
 * Convert a string or URL instance into an absolute URL string that has passed
 * the SLink HTTP(S), credential, and size checks. URL instances are copied via
 * href so the caller's mutable object is never retained or modified.
 */
export function normalizeSLinkUrlInput(rawUrl: SLinkUrlInput): string {
  return normalizeSLinkUrlObject(rawUrl).href;
}

/**
 * Normalize an untrusted query-parameter policy into its canonical persisted
 * representation. The default policy includes every query parameter.
 */
export function normalizeQueryParamsPolicy(
  input?: unknown,
): SLinkQueryParamsPolicy {
  const candidate = input === undefined ? { mode: "all" } : input;
  const policy = cloneSafeJsonObject(candidate, "SLink queryParams policy");
  if (policy.mode === "all" || policy.mode === "none") {
    assertExactKeys(policy, ["mode"], "SLink queryParams policy");
    return Object.freeze({ mode: policy.mode });
  }
  if (policy.mode !== "allowlist" && policy.mode !== "exclude") {
    throw new TypeError(
      'queryParams.mode must be "all", "allowlist", "exclude", or "none"',
    );
  }

  assertExactKeys(policy, ["mode", "keys"], "SLink queryParams policy");
  if (!Array.isArray(policy.keys) ||
    policy.keys.length < 1 ||
    policy.keys.length > MAX_SLINK_QUERY_PARAM_KEYS) {
    throw new TypeError(
      "queryParams.keys must contain between 1 and " +
        MAX_SLINK_QUERY_PARAM_KEYS + " parameter names",
    );
  }

  const keys = policy.keys.map((key, index) => {
    if (typeof key !== "string" || key.length === 0 ||
      key.length > MAX_SLINK_QUERY_PARAM_KEY_CHARS ||
      /[\x00-\x1f\x7f]/.test(key)) {
      throw new TypeError(
        "queryParams.keys[" + index + "] must be a non-empty string of at most " +
          MAX_SLINK_QUERY_PARAM_KEY_CHARS + " characters without control characters",
      );
    }
    return key;
  });

  const normalizedKeys = Array.from(new Set(keys)).sort();
  return Object.freeze({
    mode: policy.mode,
    keys: Object.freeze(normalizedKeys),
  }) as SLinkQueryParamsPolicy;
}

/**
 * Parse and normalize a SLink URL once, returning both its canonical href and
 * structured metadata. URL validation errors are preserved; a URL without a
 * registered public-suffix domain returns urlInfo=null.
 */
export interface ParsedSLinkUrl {
  normalizedUrl: string;
  /** Detached, normalized URL instance used to derive urlInfo. */
  url: URL;
  urlInfo: UrlInfo | null;
}

export function parseSLinkUrl(rawUrl: SLinkUrlInput): ParsedSLinkUrl {
  const parsedUrl = normalizeSLinkUrlObject(rawUrl);
  const normalizedUrl = parsedUrl.href;
  const hostnameStr = parsedUrl.hostname;

  const pslResult = psl.parse(hostnameStr);
  if ("error" in pslResult && pslResult.error) {
    return { normalizedUrl, url: parsedUrl, urlInfo: null };
  }

  const parsed = pslResult as psl.ParsedDomain;
  if (!parsed.domain) return { normalizedUrl, url: parsedUrl, urlInfo: null };

  const sld = parsed.sld ?? hostnameStr;
  const tld = parsed.tld ?? "";
  const subdomain = parsed.subdomain ?? null;
  const domain = parsed.domain;

  // Normalize path: strip trailing slash unless it is the root.
  let path = parsedUrl.pathname;
  if (path !== "/" && path.endsWith("/")) {
    path = path.slice(0, -1);
  }
  if (!path) path = "/";

  const cleanUrl = `${parsedUrl.protocol}//${hostnameStr}${path}`;
  const queryEntries: [string, string][] = [];
  for (const [key, value] of parsedUrl.searchParams.entries()) {
    if (queryEntries.length >= MAX_SLINK_QUERY_PARAM_ENTRIES) {
      throw new MajikSLinkValidationError(
        "URL exceeds the maximum supported query-entry count of " +
          MAX_SLINK_QUERY_PARAM_ENTRIES,
      );
    }
    if (/[\x00-\x1f\x7f]/.test(key) || /[\x00-\x1f\x7f]/.test(value)) {
      throw new MajikSLinkValidationError(
        "URL query parameter names and values must not contain control characters.",
      );
    }
    queryEntries.push([key, value]);
  }

  // The default preview canonicalization includes all query parameters.
  const canonical = buildCanonical(
    subdomain,
    sld,
    tld,
    path,
    { mode: "all" },
    queryEntries,
  );

  return {
    normalizedUrl,
    url: parsedUrl,
    urlInfo: { domain, sld, tld, subdomain, path, cleanUrl, queryEntries, canonical },
  };
}

/**
 * Parse URL metadata, returning null for malformed, ineligible, or
 * unregistered-domain inputs. Use parseSLinkUrl when the normalized href is
 * also needed so validation and PSL parsing only happen once.
 */
export function parseUrlInfo(rawUrl: SLinkUrlInput): UrlInfo | null {
  try {
    return parseSLinkUrl(rawUrl).urlInfo;
  } catch {
    return null;
  }
}

/**
 * Reconstruct the canonical string from already-parsed parts.
 * Used during fromJSON rehydration to avoid re-running PSL.
 */
export function buildCanonical(
  subdomain: string | null,
  sld: string,
  tld: string,
  path: string,
  queryParams: SLinkQueryParamsPolicy = { mode: "all" },
  queryEntries: readonly [string, string][] = [],
): string {
  const policy = normalizeQueryParamsPolicy(queryParams);
  const policyKeys =
    policy.mode === "allowlist" || policy.mode === "exclude"
      ? new Set(policy.keys)
      : null;
  const selectedEntries = policy.mode === "none"
    ? []
    : queryEntries
        .filter(([key]) => {
          if (policy.mode === "all") return true;
          if (policy.mode === "allowlist") return policyKeys!.has(key);
          if (policy.mode === "exclude") return !policyKeys!.has(key);
          return false;
        })
        .map(([key, value]) => [key, value] as [string, string]);

  // JSON encoding makes the policy, selected values, and URL parts
  // unambiguous. The established protocol prefix intentionally remains v1.
  const payload = JSON.stringify({
    subdomain: subdomain ?? "root",
    sld,
    tld,
    path,
    queryParams: policy,
    query: selectedEntries,
  });
  return CANONICAL_PREFIX + payload;
}

/**
 * Derive the natural default verification method for a claim type when the
 * caller doesn't specify one explicitly.
 *   - "ownership"   → "dns_txt" (strongest available proof for a domain the signer controls)
 *   - "attribution" → "page_content" (only proof possible without domain control)
 *   - "reference"   → null (no independent proof is possible at all)
 */
export function defaultVerificationMethod(
  claimType: SLinkClaimType,
): SLinkVerificationMethod {
  switch (claimType) {
    case "ownership":
      return "dns_txt";
    case "attribution":
      return "page_content";
    case "reference":
      return null;
  }
}
