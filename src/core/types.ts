// ─── Supporting types ─────────────────────────────────────────────────────────

import type { ISODateString, KeyId } from "@majikah/majik-key";
import type {
  MajikSignatureJSON,
  MajikSignatureRecordV2,
  MajikSignatureV2JSON,
} from "@majikah/majik-signature";

/** Signature JSON accepted at the SLink persistence boundary. V1 is read-only compatibility. */
export type SLinkSignatureJSON = MajikSignatureJSON | MajikSignatureV2JSON;

/**
 * Declared relationship between the signer and the target URL.
 *
 * This is claim metadata, not a finding made by the SDK:
 * - `ownership`: the signer claims control of the domain; the application
 *   should check DNS TXT or page content, according to the selected method.
 * - `attribution`: the signer claims control of content at the URL, but not
 *   the domain/DNS; the application should check page content.
 * - `reference`: the signer makes an attestation without claiming control.
 *   It has no independent URL-control challenge and should not be presented
 *   as verified ownership.
 *
 * SLink does not perform these external checks.
 */
export type SLinkClaimType = "ownership" | "attribution" | "reference";

/**
 * External challenge method expected by the host application.
 * `dns_txt` checks a DNS TXT record; `page_content` checks for the SLink
 * verification code in the public page. `null` means no independent
 * URL-control challenge applies (reference claims).
 *
 * The SDK exposes challenge values but does not run either check.
 */
export type SLinkVerificationMethod = "dns_txt" | "page_content" | null;

/**
 * URL input accepted by SLink entry points. URL instances are read through
 * their native URL state and copied; the caller's instance is never mutated.
 */
export type SLinkUrlInput = string | URL;

/**
 * Selects which decoded URL query entries are included in the canonical
 * payload signed by Majik Signature.
 *
 * Names are case-sensitive. Duplicate matching entries and their order are
 * preserved. Allowlist/exclusion keys are sorted and deduplicated before
 * persistence; the selected policy itself is part of the signed payload.
 */
export type SLinkQueryParamsPolicy =
  | { mode: "all" }
  | { mode: "allowlist"; keys: readonly string[] }
  | { mode: "exclude"; keys: readonly string[] }
  | { mode: "none" };

/**
 * Options for creating and signing a new SLink.
 *
 * The caller provides the application-level user ID and MUID separately.
 * Neither identifier is included in the canonical URL payload.
 */
export interface MajikSLinkCreateOptions {
  readonly id?: string;
  readonly timestamp?: Date;
  readonly status?: "unverified" | "pending";
  readonly claimType?: SLinkClaimType;
  readonly verificationMethod?: SLinkVerificationMethod;
  readonly queryParams?: SLinkQueryParamsPolicy;
  /** Exact set of namespaced signature-purpose KeyIds to use. */
  readonly algorithms?: readonly KeyId[];
}

/**
 * Verification policy for the nested Signature V2 record.
 * `requiredAlgorithms`, when supplied, must match the complete signature
 * algorithm set exactly; it is not a subset or minimum requirement.
 */
export interface MajikSLinkVerificationOptions {
  /** Exact required signature algorithm set; the record must match it completely. */
  readonly requiredAlgorithms?: readonly KeyId[];
}

/**
 * Application workflow status for a SLink claim.
 *
 * These values are not cryptographic proof that an external challenge ran.
 * Persisted `verified` state is downgraded to `unverified` by JSON/bundle
 * hydration; the application must re-establish its challenge result.
 */
export type SLinkVerificationStatus =
  | "pending" // host application reports an external challenge is in progress
  | "unverified" // no successful challenge result is currently trusted
  | "verified" // host application reports its challenge checks passed and called markVerified()
  | "failed" // host application reports the required challenge was not found
  | "sig_invalid"; // host application reports signature verification failed

export interface MajikSLinkJSON {
  version: 2;
  id: string;
  /** Application/database owner identifier; not part of the signed canonical URL. */
  user_id: string;
  /** MUID routing/identity reference; authenticate its relationship to signer keys separately. */
  muid: string;
  /** Full registered domain e.g. "youtube.com" */
  domain: string;
  /** Subdomain or null */
  subdomain: string | null;
  /** Normalised path */
  path: string;
  /** Original URL supplied by the user */
  url: string;
  /** Signed policy controlling which query parameters are included in canonical identity. */
  query_params: SLinkQueryParamsPolicy;
  /** SHA-256 hex digest of the canonical string */
  hash: string;
  /** The short verification code to embed in the page */
  v_code: string;
  /** Detected source platform */
  source: SLinkSource;

  /** Declared claim category; the SDK does not independently establish the claim. */
  claim_type: SLinkClaimType;
  /** External challenge method expected of the host application. */
  verification_method: SLinkVerificationMethod;
  /** Application workflow status; never treat persisted "verified" as proof. */
  status: SLinkVerificationStatus;
  /** ISO-8601 timestamp committed by the nested signature. */
  timestamp: ISODateString;
  /**
   * Time at which markVerified() recorded the local status, or null.
   * It is metadata, not independent challenge evidence; hydration resets a
   * persisted verified status and this value.
   */
  verified_at: ISODateString | null;
  /**
   * Complete self-contained signature record. New records use Signature V2;
   * legacy V1 records are accepted and migrated without re-signing.
   */
  signature: SLinkSignatureJSON;
}

/**
 * Metadata-only SLink representation for database persistence.
 * The detached cryptographic artifact is stored separately as MJKSIG.
 */
export type MajikSLinkCompactJSON = Omit<MajikSLinkJSON, "signature">;

/**
 * Portable SLink bundle combining compact metadata and a detached MJKSIG
 * artifact. The artifact is a Blob using the registered MJKSIG media type.
 */
export interface MajikSLinkBundle {
  /** Bundle wrapper version; independent of the SLink signing protocol. */
  version: 1;
  compact: MajikSLinkCompactJSON;
  mjksig: Blob;
}

/**
 * Source category inferred from the registered domain's second-level label.
 * This is a classification hint, not independent confirmation of platform
 * ownership or a verified source.
 */
export type SLinkSource =
  | "youtube"
  | "x"
  | "instagram"
  | "tiktok"
  | "github"
  | "website"
  | "other";

/**
 * Structured URL data derived by SLink normalization. `canonical` uses the
 * default `all` query policy unless a caller rebuilds it with another policy.
 */
export interface UrlInfo {
  /** Full registered domain e.g. "youtube.com" */
  domain: string;
  /** Second-level domain only e.g. "youtube" */
  sld: string;
  /** Top-level domain e.g. "com" */
  tld: string;
  /** Subdomain or null e.g. "www" | null */
  subdomain: string | null;
  /** Normalised pathname e.g. "/watch/dQw4w9WgXcQ" */
  path: string;
  /** Reconstructed clean URL (no params, no fragment) */
  cleanUrl: string;
  /** Decoded query entries in original order, including duplicate keys. */
  queryEntries: [string, string][];
  /** The string that is actually hashed + signed using the default all policy */
  canonical: string;
}

/**
 * Unsigned URL challenge preview. It contains the canonical hash/code but no
 * Majik Signature record and provides no evidence that a page or DNS record
 * currently contains the challenge.
 */
export interface SLinkCodePreview {
  /** The short string to embed in the page */
  v_code: string;
  /** SHA-256 hex of canonical */
  hash: string;
  /** Reconstructed clean URL */
  cleanUrl: string;
  /** Parsed URL parts */
  urlInfo: UrlInfo;
  /** Resolved query-parameter policy used to generate this preview. */
  queryParams: SLinkQueryParamsPolicy;
}

/**
 * Internal validated-construction shape. Public callers should use
 * `MajikSLink.create()`, `fromJSON()`, or `fromBundle()`; the class
 * constructor is runtime-gated and is not a supported construction API.
 */
export interface MajikSLinkConstructorOptions {
  version: 2;
  id: string;
  user_id: string;
  muid: string;
  domain: string;
  sld: string;
  tld: string;
  subdomain: string | null;
  path: string;
  url: string;
  clean_url: string;
  query_params: SLinkQueryParamsPolicy;
  hash: string;
  v_code: string;
  source: SLinkSource;
  claim_type?: SLinkClaimType;
  verification_method?: SLinkVerificationMethod;
  status: SLinkVerificationStatus;
  verified_at: Date | null;
  signature: MajikSignatureRecordV2;
  timestamp: Date;
}
