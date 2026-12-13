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
 * What kind of relationship the user claims to have with this URL.
 *   - "ownership":    user controls the domain (can add a DNS TXT record).
 *                      Strongest proof; independent of any single page's content.
 *   - "attribution":  user controls the *content* at this URL (a profile bio,
 *                      video description, repo README) but not the domain/DNS
 *                      itself — e.g. a YouTube channel, a GitHub profile.
 *                      Provable only via page-embed code, never DNS.
 *   - "reference":     user controls neither the domain nor the content.
 *                      A pure attestation ("this URL is about me / relevant to
 *                      me") with no independent proof possible. Should never
 *                      be presented to end users as "verified" — surface it
 *                      as "attested by <signer>" instead.
 */
export type SLinkClaimType = "ownership" | "attribution" | "reference";

export type SLinkVerificationMethod = "dns_txt" | "page_content" | null;

/** Accepted URL inputs. URL instances are copied and never mutated by SLink. */
export type SLinkUrlInput = string | URL;

/**
 * Selects which URL query parameters are authenticated by the SLink signature.
 * Allowlist keys are normalized to a sorted, unique list before persistence.
 */
export type SLinkQueryParamsPolicy =
  | { mode: "all" }
  | { mode: "allowlist"; keys: readonly string[] }
  | { mode: "exclude"; keys: readonly string[] }
  | { mode: "none" };

/** Options for creating and signing a new SLink. */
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

/** Verification policy for a SLink's nested Signature V2 record. */
export interface MajikSLinkVerificationOptions {
  /** Exact required signature algorithm set; the record must match it completely. */
  readonly requiredAlgorithms?: readonly KeyId[];
}

/** Verification status of a MajikSLink. Reference claims cannot enter pending, verified, or failed states. */
export type SLinkVerificationStatus =
  | "pending"
  | "unverified" // created but scrape not yet attempted
  | "verified" // challenge found on page + signature valid
  | "failed" // scrape ran but challenge not found
  | "sig_invalid"; // challenge found but signature did not verify

export interface MajikSLinkJSON {
  version: 2;
  id: string;
  user_id: string;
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

  claim_type: SLinkClaimType;
  verification_method: SLinkVerificationMethod;
  /** Verification status */
  status: SLinkVerificationStatus;
  /** ISO timestamp of when this SLink was created */
  timestamp: ISODateString;
  /** ISO timestamp of the last verification attempt, or null */
  verified_at: ISODateString | null;
  /** Complete self-contained signature record. Legacy V1 records are accepted on input. */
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

/** Source platform of the signed URL */
export type SLinkSource =
  | "youtube"
  | "x"
  | "instagram"
  | "tiktok"
  | "github"
  | "website"
  | "other";

/** Structured URL parts extracted during normalisation */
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

/** Lightweight code-only payload — useful for the UI before full create() */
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
