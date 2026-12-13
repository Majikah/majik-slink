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
  buildCanonical,
  defaultVerificationMethod,
  detectSource,
  normalizeQueryParamsPolicy,
  normalizeSLinkUrlInput,
  parseSLinkUrl,
  toURL,
  parseUrlInfo,
} from "./core/utils.js";
import type { SLinkUrlInput, UrlInfo } from "./core/types.js";

/**
 * Query filter modes for URL preprocessing. These are not the signed SLink
 * policy modes: use `allowlist`/`exclude` on `MajikSLink.create()`.
 */
export type UrlQueryParamFilterOptions =
  | { mode: "include"; keys: readonly string[] }
  | { mode: "exclude"; keys: readonly string[] };


/**
 * Return a detached URL object normalized and validated for SLink use.
 * The input must use HTTP(S), contain no embedded credentials, stay within the
 * SDK URL size limit, and resolve to a registered public-suffix domain.
 */
export function normalizeSLinkUrl(input: SLinkUrlInput): URL {
  const parsed = parseSLinkUrl(input);
  if (!parsed.urlInfo) {
    throw new MajikSLinkValidationError(
      "URL is not eligible for SLink: it must resolve to a registered public-suffix domain.",
    );
  }
  return parsed.url;
}

/**
 * Return a new URL with query parameters selected by decoded, case-sensitive
 * names. Retained entries preserve their original relative order and duplicate
 * occurrences. The input URL instance is never mutated.
 *
 * This helper parses the URL but does not enforce SLink eligibility or make
 * the retained query values trustworthy. Use `normalizeSLinkUrl()` when
 * SLink-specific URL validation is required.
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
  try {
    return parseSLinkUrl(input).urlInfo !== null;
  } catch {
    return false;
  }
}

/**
 * Return full normalized metadata for an eligible SLink URL.
 *
 * This is URL parsing/eligibility information only; it does not authenticate
 * a signer, prove URL ownership, or authorize network access.
 */
export function getUrlInfo(input: SLinkUrlInput): UrlInfo {
  const info = parseSLinkUrl(input).urlInfo;
  if (!info) {
    throw new MajikSLinkValidationError(
      "URL is not eligible for SLink: provide a valid HTTP(S) URL with a registered domain and no embedded credentials.",
    );
  }
  return info;
}

/** Existing low-level URL helpers retained as public subpath exports. */
export {
  buildCanonical,
  defaultVerificationMethod,
  detectSource,
  normalizeQueryParamsPolicy,
  normalizeSLinkUrlInput,
  parseUrlInfo,
  toURL,
};
export type { SLinkUrlInput, UrlInfo };
