/**
 * Public URL and query-parameter utilities for Majik SLink.
 *
 * Import from "@majikah/majik-slink/utils" to use these helpers independently
 * from the MajikSLink class.
 */

import { MajikSLinkValidationError } from "./core/errors.js";
import {
  MAX_SLINK_QUERY_PARAM_KEYS,
  MAX_SLINK_QUERY_PARAM_KEY_CHARS,
} from "./core/constants.js";
import {
  assertValidHttpUrl,
  buildCanonical,
  defaultVerificationMethod,
  detectSource,
  normalizeQueryParamsPolicy,
  normalizeSLinkUrlInput,
  parseUrlInfo,
} from "./core/utils.js";
import type { SLinkUrlInput, UrlInfo } from "./core/types.js";

/** Query filter modes for URL preprocessing. */
export type UrlQueryParamFilterOptions =
  | { mode: "include"; keys: readonly string[] }
  | { mode: "exclude"; keys: readonly string[] };

/**
 * Parse an absolute URL string or copy an existing URL instance.
 *
 * This helper performs WHATWG URL parsing. Use normalizeSLinkUrl() when the
 * stronger SLink-specific HTTP(S), credential, size, and domain rules apply.
 */
export function toURL(input: SLinkUrlInput): URL {
  const raw = typeof input === "string"
    ? input
    : input instanceof URL
      ? input.href
      : null;
  if (raw === null) {
    throw new MajikSLinkValidationError("URL input must be a string or URL instance.");
  }
  try {
    return new URL(raw);
  } catch (err) {
    throw new MajikSLinkValidationError("URL input must be an absolute, valid URL.", err);
  }
}

/**
 * Return a detached URL object normalized and validated for SLink use.
 * The input must use HTTP(S), contain no embedded credentials, stay within the
 * SDK URL size limit, and resolve to a registered public-suffix domain.
 */
export function normalizeSLinkUrl(input: SLinkUrlInput): URL {
  const normalized = normalizeSLinkUrlInput(input);
  const info = parseUrlInfo(normalized);
  if (!info) {
    throw new MajikSLinkValidationError(
      "URL is not eligible for SLink: it must resolve to a registered public-suffix domain.",
    );
  }
  return new URL(normalized);
}

/**
 * Return a new URL with query parameters selected by decoded, case-sensitive
 * names. Retained entries preserve their original relative order and duplicate
 * occurrences. The input URL instance is never mutated.
 *
 * - include: keep only entries whose names appear in keys.
 * - exclude: remove entries whose names appear in keys.
 *
 * Unlike the signed SLink policy, an empty key list is allowed here.
 */
export function filterUrlQueryParams(
  input: SLinkUrlInput,
  options: UrlQueryParamFilterOptions,
): URL {
  const url = toURL(input);
  if (!options || (options.mode !== "include" && options.mode !== "exclude")) {
    throw new MajikSLinkValidationError(
      'Query filter mode must be "include" or "exclude".',
    );
  }
  if (!Array.isArray(options.keys) ||
    options.keys.length > MAX_SLINK_QUERY_PARAM_KEYS) {
    throw new MajikSLinkValidationError(
      "Query filter keys must be an array containing at most " +
        MAX_SLINK_QUERY_PARAM_KEYS + " names.",
    );
  }

  const keys = new Set<string>();
  for (const key of options.keys) {
    if (typeof key !== "string" ||
      key.length > MAX_SLINK_QUERY_PARAM_KEY_CHARS ||
      /[\x00-\x1f\x7f]/.test(key)) {
      throw new MajikSLinkValidationError(
        "Each query filter key must be a string of at most " +
          MAX_SLINK_QUERY_PARAM_KEY_CHARS + " characters without control characters.",
      );
    }
    keys.add(key);
  }

  const retained = Array.from(url.searchParams.entries()).filter(([name]) =>
    options.mode === "include" ? keys.has(name) : !keys.has(name),
  );
  const search = new URLSearchParams();
  for (const [name, value] of retained) search.append(name, value);
  url.search = retained.length > 0 ? search.toString() : "";
  return url;
}

/**
 * Return true when an input satisfies SLink URL validation and resolves to a
 * registered public-suffix domain. This is not ownership proof or SSRF safety.
 */
export function isSLinkEligibleUrl(input: SLinkUrlInput): boolean {
  return parseUrlInfo(input) !== null;
}

/**
 * Return the full normalized URL metadata, throwing a validation error when
 * the input cannot be used for SLink.
 */
export function getUrlInfo(input: SLinkUrlInput): UrlInfo {
  const info = parseUrlInfo(input);
  if (!info) {
    throw new MajikSLinkValidationError(
      "URL is not eligible for SLink: provide a valid HTTP(S) URL with a registered domain and no embedded credentials.",
    );
  }
  return info;
}

/**
 * Check SLink URL constraints without exposing the internal assertion helper.
 * Throws MajikSLinkValidationError on invalid scheme, credentials, or size.
 */
export function assertSLinkUrl(input: SLinkUrlInput): asserts input is SLinkUrlInput {
  const normalized = normalizeSLinkUrlInput(input);
  assertValidHttpUrl(normalized);
}

/** Existing low-level URL helpers retained as public subpath exports. */
export {
  buildCanonical,
  defaultVerificationMethod,
  detectSource,
  normalizeQueryParamsPolicy,
  normalizeSLinkUrlInput,
  parseUrlInfo,
};
export type { SLinkUrlInput, UrlInfo };
