/**
 * majik-slink.ts
 */

import type { MajikKey } from "@majikah/majik-key";
import { KeyId, type KeyId as MajikKeyId } from "@majikah/majik-key";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  MajikSignature,
  MajikSignatureEnvelopeV2,
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
  type ExpectedSignerV2,
  type FileLike,
  type MajikSignerPublicKeys,
  type VerificationResultV2,
  resolveSignatureAlgorithms,
  signatureAlgorithmIds,
  bytesToBase64,
} from "@majikah/majik-signature";
import {
  MajikSLinkConstructorOptions,
  MajikSLinkCreateOptions,
  MajikSLinkVerificationOptions,
  MajikSLinkJSON,
  MajikSLinkBundle,
  MajikSLinkCompactJSON,
  SLinkClaimType,
  SLinkCodePreview,
  SLinkQueryParamsPolicy,
  SLinkSource,
  SLinkVerificationMethod,
  SLinkVerificationStatus,
  SLinkUrlInput,
  UrlInfo,
} from "./core/types.js";
import {
  MajikSLinkError,
  MajikSLinkSerializationError,
  MajikSLinkSigningError,
  MajikSLinkValidationError,
} from "./core/errors.js";
import {
  CODE_HEX_LENGTH, CODE_PREFIX, SLINK_VERSION,
  DEFAULT_SLINK_SIGNATURE_ALGORITHMS,
  MAX_SLINK_IDENTIFIER_CHARS, MAX_SLINK_JSON_BYTES,
  MAX_SLINK_JSON_BASE64_CHARS, MAX_SLINK_MJKSIG_BYTES,
  MAX_SLINK_URL_CHARS,
} from "./core/constants.js";
import {
  assertExactKeys, cloneSafeJsonObject, copyBoundedSLinkArtifact,
  decodeCanonicalBase64JsonObject, encodeCanonicalBase64, readPlainDataObject,
} from "./core/input.js";
import {
  assertMajikKey,
  assertUnlockedKey,
  buildCanonical,
  defaultVerificationMethod,
  detectSource,
  generateId,
  parseSLinkUrl,
  parseUrlInfo,
  normalizeQueryParamsPolicy,
  sha256Hex,
} from "./core/utils.js";


const CONSTRUCTOR_TOKEN = Symbol("MajikSLink.internal-constructor");

type SLinkVerificationKeys = MajikSignerPublicKeys | ExpectedSignerV2;

/** Resolve an explicit profile through Majik Signature's authoritative registry. */
function resolveSLinkSignatureAlgorithms(
  requested?: readonly MajikKeyId[],
): readonly MajikKeyId[] {
  try {
    return signatureAlgorithmIds(
      resolveSignatureAlgorithms(requested ?? DEFAULT_SLINK_SIGNATURE_ALGORITHMS),
    );
  } catch (error) {
    throw new MajikSLinkValidationError(
      "algorithms must be a non-empty, duplicate-free set of implemented signature-purpose KeyIds.",
      error,
    );
  }
}

/** Convert legacy MUID V1 keys to the algorithm-tagged Signature V2 trust model. */
function normalizeExpectedSigner(
  input?: SLinkVerificationKeys,
): ExpectedSignerV2 | undefined {
  if (input === undefined) return undefined;

  // SLink must not read untrusted signer records before Majik Signature sees
  // them: copy through own data descriptors and validate the exact local shape.
  const root = readPlainDataObject(input, "SLink expected signer");
  if (Object.prototype.hasOwnProperty.call(root, "keys")) {
    const expected = cloneSafeJsonObject(root, "SLink ExpectedSignerV2");
    assertExactKeys(expected, ["signerId", "keys"], "SLink ExpectedSignerV2");
    if (typeof expected.signerId !== "string" ||
      !Array.isArray(expected.keys) ||
      expected.keys.length < 1 ||
      expected.keys.length > 32) {
      throw new TypeError("ExpectedSignerV2 must contain a signerId and a bounded non-empty keys array");
    }
    for (let index = 0; index < expected.keys.length; index++) {
      const entry = expected.keys[index];
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
        throw new TypeError("ExpectedSignerV2.keys[" + index + "] must be a plain key record");
      }
      assertExactKeys(
        entry as Record<string, unknown>,
        ["id", "publicKey"],
        "ExpectedSignerV2.keys[" + index + "]",
      );
    }
    return expected as unknown as ExpectedSignerV2;
  }

  assertExactKeys(
    root,
    ["signerId", "edPublicKey", "mlDsaPublicKey"],
    "Legacy SLink signer keys",
  );
  if (typeof root.signerId !== "string") {
    throw new TypeError("Legacy signerId must be a string");
  }
  return {
    signerId: root.signerId,
    keys: [
      {
        id: KeyId.ED25519,
        publicKey: bytesToBase64(copyLegacyPublicKeyBytes(root.edPublicKey, "edPublicKey")),
      },
      {
        id: KeyId.ML_DSA_87,
        publicKey: bytesToBase64(copyLegacyPublicKeyBytes(root.mlDsaPublicKey, "mlDsaPublicKey")),
      },
    ],
  };
}

function embeddedExpectedSigner(
  signature: MajikSignatureRecordV2,
): ExpectedSignerV2 {
  return {
    signerId: signature.signerId,
    keys: signature.keys.map((entry) => ({
      id: entry.id,
      publicKey: entry.publicKey,
    })),
  };
}

const SLINK_JSON_FIELDS = [
  "version", "id", "user_id", "muid", "domain", "subdomain", "path",
  "url", "query_params", "hash", "v_code", "source", "claim_type", "verification_method",
  "status", "timestamp", "verified_at", "signature",
] as const;
const SLINK_COMPACT_FIELDS = SLINK_JSON_FIELDS.filter((field) => field !== "signature");
const SLINK_BUNDLE_FIELDS = ["version", "compact", "mjksig"] as const;
const SLINK_SOURCES = new Set(["youtube", "x", "instagram", "tiktok", "github", "website", "other"]);
const SLINK_STATUSES = new Set(["pending", "unverified", "verified", "failed", "sig_invalid"]);

function assertBoundedSLinkString(
  value: unknown, field: string, maxLength = MAX_SLINK_IDENTIFIER_CHARS,
): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0 ||
    value.length > maxLength || /[\x00-\x1f\x7f]/.test(value)) {
    throw new TypeError(field + " must be a non-empty string of at most " +
      maxLength + " characters without control characters");
  }
}
function safeInputErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : "Unknown input error";
  return message.length > 256 ? message.slice(0, 253) + "..." : message;
}

function readAllowedInputOptions(
  input: unknown,
  path: string,
  allowedFields: readonly string[],
): Record<string, unknown> {
  const record = input === undefined
    ? Object.create(null) as Record<string, unknown>
    : readPlainDataObject(input, path);
  const allowed = new Set(allowedFields);
  const unexpected: string[] = [];
  for (const field of Object.keys(record)) {
    if (!allowed.has(field)) unexpected.push(field);
  }
  if (unexpected.length > 0) {
    throw new TypeError(path + " contains unsupported field(s): " + unexpected.join(", "));
  }
  return record;
}

function copyLegacyPublicKeyBytes(value: unknown, field: string): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(field + " must be a Uint8Array");
  }
  const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
  const byteLengthGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteLength")?.get;
  const byteOffsetGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteOffset")?.get;
  const bufferGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")?.get;
  if (!byteLengthGetter || !byteOffsetGetter || !bufferGetter) {
    throw new TypeError("Native Uint8Array size inspection is unavailable");
  }
  const byteLength = Number(byteLengthGetter.call(value));
  if (!Number.isSafeInteger(byteLength) || byteLength <= 0 || byteLength > 8_192) {
    throw new TypeError(field + " exceeds the maximum supported public-key size");
  }
  const backingBuffer = bufferGetter.call(value);
  if (!(backingBuffer instanceof ArrayBuffer)) {
    throw new TypeError(field + " must not use shared memory");
  }
  const byteOffset = Number(byteOffsetGetter.call(value));
  const view = new Uint8Array(backingBuffer, byteOffset, byteLength);
  const copy = new Uint8Array(byteLength);
  copy.set(view);
  return copy;
}

function parseCanonicalIsoDate(value: unknown, field: string): Date {
  assertBoundedSLinkString(value, field, 32);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw new TypeError(field + " must be a canonical ISO 8601 UTC timestamp");
  }
  return parsed;
}
function validateSLinkMetadataRecord(
  record: Record<string, unknown>, includeSignature: boolean,
): {
  timestamp: Date;
  verifiedAt: Date | null;
  queryParams: SLinkQueryParamsPolicy;
} {
  assertExactKeys(record, includeSignature ? SLINK_JSON_FIELDS : SLINK_COMPACT_FIELDS,
    includeSignature ? "MajikSLink JSON" : "MajikSLink compact JSON");
  if (record.version !== SLINK_VERSION) {
    throw new TypeError("Unsupported MajikSLink record version: " + String(record.version));
  }
  assertBoundedSLinkString(record.id, "id");
  assertBoundedSLinkString(record.user_id, "user_id");
  assertBoundedSLinkString(record.muid, "muid");
  assertBoundedSLinkString(record.domain, "domain", 253);
  assertBoundedSLinkString(record.path, "path", MAX_SLINK_URL_CHARS);
  assertBoundedSLinkString(record.url, "url", MAX_SLINK_URL_CHARS);
  if (record.subdomain !== null && (typeof record.subdomain !== "string" ||
    record.subdomain.length > 253 || /[\x00-\x1f\x7f]/.test(record.subdomain))) {
    throw new TypeError("subdomain must be null or a valid bounded string");
  }
  if (typeof record.hash !== "string" || !/^[0-9a-f]{64}$/.test(record.hash)) {
    throw new TypeError("hash must be a 64-character lowercase SHA-256 hex digest");
  }
  if (typeof record.v_code !== "string" ||
    record.v_code !== CODE_PREFIX + record.hash.slice(0, CODE_HEX_LENGTH)) {
    throw new TypeError("v_code must match the stored SHA-256 hash");
  }
  if (typeof record.source !== "string" || !SLINK_SOURCES.has(record.source)) {
    throw new TypeError("source is not a supported SLink source");
  }
  if (record.claim_type !== "ownership" && record.claim_type !== "attribution" &&
    record.claim_type !== "reference") {
    throw new TypeError('claim_type must be "ownership", "attribution", or "reference"');
  }
  if (record.verification_method !== null && record.verification_method !== "dns_txt" &&
    record.verification_method !== "page_content") {
    throw new TypeError('verification_method must be "dns_txt", "page_content", or null');
  }
  if (
    (record.claim_type === "reference" && record.verification_method !== null) ||
    (record.claim_type === "attribution" && record.verification_method !== "page_content") ||
    (record.claim_type === "ownership" &&
      record.verification_method !== "dns_txt" &&
      record.verification_method !== "page_content")
  ) {
    throw new TypeError("verification_method is incompatible with claim_type");
  }
  if (typeof record.status !== "string" || !SLINK_STATUSES.has(record.status)) {
    throw new TypeError("status is not a supported SLink verification status");
  }
  const timestamp = parseCanonicalIsoDate(record.timestamp, "timestamp");
  const verifiedAt = record.verified_at === null ? null :
    parseCanonicalIsoDate(record.verified_at, "verified_at");
  if (record.status === "verified" && verifiedAt === null) {
    throw new TypeError("verified records must include verified_at");
  }
  if (record.status !== "verified" && verifiedAt !== null) {
    throw new TypeError("verified_at must be null unless status is verified");
  }
  const queryParams = normalizeQueryParamsPolicy(record.query_params);
  if (queryParams.mode === "allowlist" || queryParams.mode === "exclude") {
    const rawKeys = (record.query_params as { keys?: unknown[] }).keys;
    if (
      !Array.isArray(rawKeys) ||
      rawKeys.length !== queryParams.keys.length ||
      rawKeys.some((key, index) => key !== queryParams.keys[index])
    ) {
      throw new TypeError("query_params.keys must be sorted and deduplicated");
    }
  }
  if (
    record.claim_type === "reference" &&
    (record.status === "pending" || record.status === "verified" || record.status === "failed")
  ) {
    throw new TypeError("reference claims cannot enter a challenge-verification state");
  }
  const urlInfo = parseUrlInfo(record.url);
  if (!urlInfo || urlInfo.domain !== record.domain ||
    urlInfo.subdomain !== record.subdomain || urlInfo.path !== record.path) {
    throw new TypeError("The stored URL does not match its domain, subdomain, and path fields");
  }
  const detectedSource = detectSource(urlInfo.sld);
  if (
    record.source !== detectedSource &&
    !(detectedSource === "other" && record.source === "website")
  ) {
    throw new TypeError("source does not match the platform derived from the registered domain");
  }
  if (includeSignature && (record.signature === null ||
    typeof record.signature !== "object" || Array.isArray(record.signature))) {
    throw new TypeError('"signature" must be a full MajikSignatureJSON object');
  }
  return { timestamp, verifiedAt, queryParams };
}

// ─── MajikSLink ───────────────────────────────────────────────────────────────

/**
 * A version-2 SLink record: URL canonicalization and claim metadata bound to a
 * Majik Signature record.
 *
 * SLink normalizes an eligible HTTP(S) URL, applies its signed query policy,
 * derives a deterministic hash/code from that canonical URL payload, and signs
 * the payload with the selected Majik Signature profile. The default profile
 * is Ed25519 + ML-DSA-87.
 *
 * Claim types describe what the host application asserts and must verify
 * externally. The SDK does not authenticate MUID ownership, perform DNS
 * lookups, scrape pages, or fetch the target URL. A valid signature proves
 * that the canonical URL payload was signed by the corresponding key; it
 * does not independently prove URL control or real-world identity.
 *
 * The canonical payload prefix remains `majik-slink-v1:`. The SLink record,
 * bundle wrapper, canonical payload, and nested signature each have their own
 * version contract.
 */
export class MajikSLink {
  private readonly _version: 2;
  private readonly _id: string;
  private readonly _user_id: string;
  private readonly _muid: string;

  // URL parts (normalised)
  private readonly _domain: string; // "youtube.com"
  private readonly _sld: string; // "youtube"
  private readonly _tld: string; // "com"
  private readonly _subdomain: string | null;
  private readonly _path: string;

  private readonly _url: string; // original input URL
  private readonly _clean_url: string; // stripped clean URL
  private readonly _query_params: SLinkQueryParamsPolicy;

  private readonly _hash: string; // SHA-256 hex of canonical
  private readonly _v_code: string; // "majik-slink:<hash[:32]>"

  private readonly _source: SLinkSource;
  #status: SLinkVerificationStatus;
  #verifiedAtMs: number | null;

  private readonly _claim_type: SLinkClaimType;
  private readonly _verification_method: SLinkVerificationMethod;
  #signature: MajikSignatureRecordV2;
  #timestampMs: number;

  // ── Private constructor — use MajikSLink.create() ────────────────────────

  private constructor(
    data: MajikSLinkConstructorOptions,
    token: typeof CONSTRUCTOR_TOKEN,
  ) {
    if (token !== CONSTRUCTOR_TOKEN) {
      throw new TypeError("MajikSLink instances must be created through the validated factory methods.");
    }
    this._version = data.version;
    this._id = data.id;
    this._user_id = data.user_id;
    this._muid = data.muid;
    this._domain = data.domain;
    this._sld = data.sld;
    this._tld = data.tld;
    this._subdomain = data.subdomain;
    this._path = data.path;
    this._url = data.url;
    this._clean_url = data.clean_url;
    this._query_params = normalizeQueryParamsPolicy(data.query_params);
    this._hash = data.hash;
    this._v_code = data.v_code;
    this._source = data.source;
    // `??` — not `||` — so an explicit `null` (a deliberate "no verification
    // possible" for claim_type "reference") is preserved rather than being
    // silently overwritten by the default.
    this._claim_type = data.claim_type ?? "ownership";
    this._verification_method =
      data.verification_method ?? defaultVerificationMethod(this._claim_type);
    this.#status = data.status;
    this.#verifiedAtMs = data.verified_at?.getTime() ?? null;
    this.#signature = MajikSignatureRecordV2.fromJSON(data.signature.toJSON());
    this.#timestampMs = Date.prototype.getTime.call(data.timestamp);
    Object.freeze(this);
  }
  // ── Getters ──────────────────────────────────────────────────────────────

  get version(): 2 {
    return this._version;
  }
  get id(): string {
    return this._id;
  }
  /** Application user identifier stored as metadata; not part of the signed URL payload. */
  get userId(): string {
    return this._user_id;
  }

  /** MUID/routing identifier stored as metadata; authenticate its mapping to signer keys separately. */
  get muid(): string {
    return this._muid;
  }

  /** Full registered domain e.g. "youtube.com" */
  get domain(): string {
    return this._domain;
  }
  /** Second-level domain e.g. "youtube" */
  get sld(): string {
    return this._sld;
  }
  /** Top-level domain e.g. "com" */
  get tld(): string {
    return this._tld;
  }
  /** Subdomain or null e.g. "www" */
  get subdomain(): string | null {
    return this._subdomain;
  }
  /** Normalised path */
  get path(): string {
    return this._path;
  }

  /** Normalized URL href derived from the supplied input; query authentication follows queryParams. */
  get url(): string {
    return this._url;
  }
  /** Query-param-free URL */
  get cleanUrl(): string {
    return this._clean_url;
  }
  /** Resolved signed query-parameter policy. Returned as a defensive snapshot. */
  get queryParams(): SLinkQueryParamsPolicy {
    return this._query_params.mode === "allowlist" ||
      this._query_params.mode === "exclude"
      ? { mode: this._query_params.mode, keys: [...this._query_params.keys] }
      : { mode: this._query_params.mode };
  }

  /** SHA-256 hex digest of the canonical string */
  get hash(): string {
    return this._hash;
  }
  /** Short verification code to embed in the page ("majik-slink:…") */
  get vCode(): string {
    return this._v_code;
  }

  /** Platform category inferred from the registered domain; not proof of platform ownership. */
  get source(): SLinkSource {
    return this._source;
  }
  /** Current in-memory workflow status; persisted verified state is not trusted on hydration. */
  get status(): SLinkVerificationStatus {
    return this.#status;
  }
  /** Defensive copy of the time markVerified() was called, or null when not marked verified. */
  get verifiedAt(): Date | null {
    return this.#verifiedAtMs === null ? null : new Date(this.#verifiedAtMs);
  }

  /**
   * The complete self-contained MajikSignature instance, including embedded
   * public keys. Authenticate those keys through MUID separately before
   * trusting the claimed signer identity.
   */
  get signature(): MajikSignatureRecordV2 {
    return MajikSignatureRecordV2.fromJSON(this.#signature.toJSON());
  }

  /** Namespaced signature algorithms committed by this SLink's Signature V2 record. */
  get algorithms(): readonly MajikKeyId[] {
    return Object.freeze([...this.#signature.algorithms]);
  }

  /** Majik Key fingerprint of the signer recorded by the nested signature. */
  get signerId(): string {
    return this.#signature.signerId;
  }

  /** Return a detached JSON snapshot of the complete signature record. */
  get signatureJSON() {
    const snapshot = cloneSafeJsonObject(
      this.#signature.toJSON(),
      "MajikSignature JSON snapshot",
    );
    return snapshot as unknown as ReturnType<MajikSignatureRecordV2["toJSON"]>;
  }

  /** Declared claim category; the SDK does not verify the external claim itself. */
  get claimType(): SLinkClaimType {
    return this._claim_type;
  }
  /** External challenge method expected from the host application, or null for reference claims. */
  get verificationMethod(): SLinkVerificationMethod {
    return this._verification_method;
  }

  /** Defensive Date copy of the timestamp included in the signed Signature record. */
  get timestamp(): Date {
    return new Date(this.#timestampMs);
  }

  /**
   * True when this instance's in-memory status is `verified`.
   * This is an application-maintained flag, not an independent check that
   * DNS/page evidence exists. JSON/bundle hydration resets it to false.
   */
  get isVerified(): boolean {
    return this.#status === "verified";
  }

  /** The OTP-display chunks (groups of 4 hex chars from the hash) */
  get codeChunks(): string[] {
    const hex = this._hash.slice(0, CODE_HEX_LENGTH);
    const chunks: string[] = [];
    for (let i = 0; i < hex.length; i += 4) {
      chunks.push(hex.slice(i, i + 4));
    }
    return chunks;
  }

  /**
   * The DNS TXT record name to publish for `"dns_txt"` verification.
   * Only meaningful when `verificationMethod === "dns_txt"` — for
   * `"page_content"` or `"reference"` SLinks this value is simply
   * irrelevant (not an error), so check `verificationMethod` before using it.
   *
   * @example "_majik-challenge.example.com"
   */
  get dnsRecordName(): string {
    return `_majik-challenge.${this._domain}`;
  }

  /**
   * The DNS TXT record value to publish for `"dns_txt"` verification.
   * See `dnsRecordName` — only meaningful when
   * `verificationMethod === "dns_txt"`.
   *
   * @example "majik-slink-verify=majik-slink:a1b2c3d4..."
   */
  get dnsRecordValue(): string {
    return `majik-slink-verify=${this._v_code}`;
  }

  // ── Static: create ────────────────────────────────────────────────────────

  /**
   * Create and sign a new MajikSLink.
   *
   * @param rawUrl  Eligible public HTTP(S) URL as a string or URL instance.
   *                The input is copied and normalized before signing.
   * @param key     A genuine, unlocked MajikKey containing every selected
   *                signature private key.
   * @param userId  Bounded application user identifier; stored as metadata.
   * @param muid    Bounded MUID/routing identifier; authenticate its mapping to
   *                the signer separately.
   * @param options Optional claim/method, initial status, signing timestamp,
   *                signed query policy, and exact signature algorithm set.
   *
   * @remarks
   * This method creates the cryptographic attestation only. It does not
   * authenticate the MUID or perform a DNS TXT/page-content challenge.
   *
   * @throws {MajikSLinkValidationError} for bad inputs.
   * @throws {MajikSLinkSigningError}    when the key is locked or lacks signing keys.
   * @throws {MajikSLinkError}           for unexpected failures.
   *
   * @example
   *   const slink = await MajikSLink.create(
   *     "https://youtube.com/watch?v=dQw4w9WgXcQ",
   *     unlockedKey,
   *     user.id,
   *   );
   *   console.log(slink.vCode); // "majik-slink:a1b2c3d4…"
   */
  static async create(
    rawUrl: SLinkUrlInput,
    key: MajikKey,
    userId: string,
    muid: string,
    options?: MajikSLinkCreateOptions,
  ): Promise<MajikSLink> {
    // ── Validate and normalize caller-controlled inputs ──────────────────
    const safeOptions = readAllowedInputOptions(
      options,
      "MajikSLink create options",
      ["id", "timestamp", "status", "claimType", "verificationMethod", "queryParams", "algorithms"],
    );
    assertBoundedSLinkString(userId, "userId");
    assertBoundedSLinkString(muid, "Majik Universal ID");
    const idInput = safeOptions.id;
    if (idInput !== undefined) assertBoundedSLinkString(idInput, "id");

    assertMajikKey(key);
    assertUnlockedKey(key);

    // Resolve and freeze the exact requested profile before touching signing keys.
    const algorithms = resolveSLinkSignatureAlgorithms(
      safeOptions.algorithms as readonly MajikKeyId[] | undefined,
    );
    const missingAlgorithms = key.missingKeys(algorithms);
    if (missingAlgorithms.length > 0) {
      throw new MajikSLinkSigningError(
        "MajikKey is missing required signing key(s): " + missingAlgorithms.join(", ") +
          ". Provision these KeyIds before creating an SLink with this profile.",
      );
    }

    const parsedUrl = parseSLinkUrl(rawUrl);
    const normalizedUrl = parsedUrl.normalizedUrl;
    const urlInfo = parsedUrl.urlInfo;
    if (!urlInfo) {
      throw new MajikSLinkValidationError(
        `Could not parse URL into a valid registered domain: "${normalizedUrl}". Ensure it is a public HTTP(S) URL.`,
      );
    }

    let queryParams: SLinkQueryParamsPolicy;
    try {
      queryParams = normalizeQueryParamsPolicy(safeOptions.queryParams);
    } catch (err) {
      throw new MajikSLinkValidationError(
        'queryParams must be { mode: "all" }, { mode: "none" }, { mode: "allowlist", keys: [...] }, or { mode: "exclude", keys: [...] }.',
        err,
      );
    }
    const canonical = buildCanonical(
      urlInfo.subdomain,
      urlInfo.sld,
      urlInfo.tld,
      urlInfo.path,
      queryParams,
      urlInfo.queryEntries,
    );

    const id = (idInput as string | undefined) ?? generateId();

    const claimType = (safeOptions.claimType ?? "ownership") as SLinkClaimType;
    if (claimType !== "ownership" && claimType !== "attribution" && claimType !== "reference") {
      throw new MajikSLinkValidationError("claimType must be ownership, attribution, or reference.");
    }
    const verificationMethod = (safeOptions.verificationMethod ??
      defaultVerificationMethod(claimType)) as SLinkVerificationMethod;
    if (
      verificationMethod !== null &&
      verificationMethod !== "dns_txt" &&
      verificationMethod !== "page_content"
    ) {
      throw new MajikSLinkValidationError("verificationMethod must be dns_txt, page_content, or null.");
    }
    if (
      (claimType === "reference" && verificationMethod !== null) ||
      (claimType === "attribution" && verificationMethod !== "page_content")
    ) {
      throw new MajikSLinkValidationError("verificationMethod is incompatible with claimType.");
    }
    const status = (safeOptions.status ?? "unverified") as SLinkVerificationStatus;
    if (status !== "unverified" && status !== "pending") {
      throw new MajikSLinkValidationError(
        "Invalid status: create() may only initialize an SLink as unverified or pending. " +
          "Use the verification state methods after performing the required checks.",
      );
    }
    if (claimType === "reference" && status === "pending") {
      throw new MajikSLinkValidationError(
        "Reference claims cannot be initialized as pending because they have no independent verification process.",
      );
    }

    let timestampMs: number;
    try {
      timestampMs = safeOptions.timestamp === undefined
        ? Date.now()
        : Date.prototype.getTime.call(safeOptions.timestamp);
    } catch (err) {
      throw new MajikSLinkValidationError("timestamp must be a valid Date.", err);
    }
    if (!Number.isFinite(timestampMs)) {
      throw new MajikSLinkValidationError("timestamp must be a valid Date.");
    }
    const ts = new Date(timestampMs);

    const hash = await sha256Hex(canonical);
    const v_code = `${CODE_PREFIX}${hash.slice(0, CODE_HEX_LENGTH)}`;

    let signature: MajikSignatureRecordV2;
    try {
      signature = await MajikSignature.sign(canonical, key, {
        contentType: "majik-slink/url",
        timestamp: ts.toISOString(),
        algorithms,
      });
    } catch (err) {
      throw new MajikSLinkSigningError(
        "Failed to sign the SLink canonical URL.",
        err,
      );
    }

    return new MajikSLink({
      version: SLINK_VERSION,
      id,
      user_id: userId,
      muid,
      domain: urlInfo.domain,
      sld: urlInfo.sld,
      tld: urlInfo.tld,
      subdomain: urlInfo.subdomain,
      path: urlInfo.path,
      url: normalizedUrl,
      clean_url: urlInfo.cleanUrl,
      query_params: queryParams,
      hash,
      v_code,
      source: detectSource(urlInfo.sld),
      claim_type: claimType,
      verification_method: verificationMethod,
      status,
      verified_at: null,
      signature,
      timestamp: ts,
    }, CONSTRUCTOR_TOKEN);
  }

  // ── Static: generateChallenge ─────────────────────────────────────────────

  /**
   * Derive the verification code and URL info for a raw URL *without* signing.
   *
   * Use this in the UI to show the challenge code to the user before they
   * confirm and trigger the full `create()` flow.
   *
   * Returns null when the URL is invalid/ineligible or the query policy is
   * invalid. This is only a preview: it does not sign, scrape, or query DNS.
   *
   * @example
   *   const preview = await MajikSLink.generateChallenge(url);
   *   if (preview) setChallenge(preview.v_code);
   */
  static async generateChallenge(
    rawUrl: SLinkUrlInput,
    queryParamsInput?: SLinkQueryParamsPolicy,
  ): Promise<SLinkCodePreview | null> {
    const urlInfo = parseUrlInfo(rawUrl);
    if (!urlInfo) return null;

    let queryParams: SLinkQueryParamsPolicy;
    let canonical: string;
    try {
      queryParams = normalizeQueryParamsPolicy(queryParamsInput);
      canonical = buildCanonical(
        urlInfo.subdomain,
        urlInfo.sld,
        urlInfo.tld,
        urlInfo.path,
        queryParams,
        urlInfo.queryEntries,
      );
    } catch {
      return null;
    }

    const hash = await sha256Hex(canonical);
    const v_code = `${CODE_PREFIX}${hash.slice(0, CODE_HEX_LENGTH)}`;

    const previewUrlInfo = { ...urlInfo, canonical };
    return {
      v_code,
      hash,
      cleanUrl: urlInfo.cleanUrl,
      urlInfo: previewUrlInfo,
      queryParams,
    };
  }

  // ── Cryptographic verification ──────────────────────────────────────────

  /**
   * Verify a SLink's signature against its canonical URL.
   *
   * By default, this uses the public keys embedded in the full signature,
   * allowing self-contained offline verification. Pass trusted public keys
   * resolved through MUID to additionally authenticate the signer identity.
   *
   * This does not scrape the target page or check DNS ownership.
   */
  static #isAuthenticInstance(value: unknown): value is MajikSLink {
    try {
      if (!(value instanceof MajikSLink)) return false;
      void value.#signature;
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Verify a SLink supplied as an instance or full JSON record.
   *
   * JSON input is structurally hydrated before verification. Embedded keys
   * are used when expected signer keys are omitted; pass authenticated keys
   * to verify signer identity. This method does not perform URL-control
   * challenges or network requests.
   *
   * @param slink SLink instance or full version-2 JSON record.
   * @param publicKeys Optional trusted expected-signer key descriptor.
   * @param options Optional exact-set signature algorithm policy.
   */
  static verifySignature(
    slink: MajikSLink | MajikSLinkJSON,
    publicKeys?: SLinkVerificationKeys,
    options?: MajikSLinkVerificationOptions,
  ): Promise<VerificationResultV2> {
    const instance =
      MajikSLink.#isAuthenticInstance(slink) ? slink : MajikSLink.fromJSON(slink);
    return instance.verify(publicKeys, options);
  }

  /**
   * Verify this SLink's signature against its canonical URL.
   *
   * Omit `publicKeys` for self-contained verification using the keys embedded
   * in the signature. Supply MUID-authenticated keys when identity trust is
   * required. Embedded keys establish cryptographic consistency, not the
   * real-world identity of the signer. The outer `user_id` and `muid` fields
   * are untrusted routing metadata, not signer credentials; resolve the
   * expected MUID through an authenticated source and pass its keys here.
   *
   * @param publicKeys Optional expected signer keys. Omit for self-contained
   *                   verification using the record's embedded keys.
   * @param options Optional exact-set `requiredAlgorithms` policy.
   * @returns Verification result with a reason when signature, key set, hash,
   *          or verification code validation fails.
   */
  async verify(
    publicKeys?: SLinkVerificationKeys,
    options?: MajikSLinkVerificationOptions,
  ): Promise<VerificationResultV2> {
    const safeOptions = readAllowedInputOptions(
      options,
      "MajikSLink verification options",
      ["requiredAlgorithms"],
    );
    const urlInfo = parseUrlInfo(this._url)!;
    const canonical = buildCanonical(
      this._subdomain,
      this._sld,
      this._tld,
      this._path,
      this._query_params,
      urlInfo.queryEntries,
    );
    const expectedSigner =
      normalizeExpectedSigner(publicKeys) ??
      embeddedExpectedSigner(this.#signature);
    const requiredAlgorithms = safeOptions.requiredAlgorithms === undefined
      ? undefined
      : resolveSLinkSignatureAlgorithms(
        safeOptions.requiredAlgorithms as readonly MajikKeyId[],
      );

    const signatureResult = await MajikSignature.verify(
      canonical,
      this.#signature,
      expectedSigner,
      requiredAlgorithms === undefined ? undefined : { requiredAlgorithms },
    );
    if (!signatureResult.valid) return signatureResult;

    const expectedHash = Array.from(
      sha256(new TextEncoder().encode(canonical)),
    )
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
    const expectedCode = CODE_PREFIX + expectedHash.slice(0, CODE_HEX_LENGTH);
    if (this._hash !== expectedHash || this._v_code !== expectedCode) {
      return {
        ...signatureResult,
        valid: false,
        reason: "SLink hash or verification code does not match its canonical URL.",
      };
    }

    return signatureResult;
  }

  // ── Status mutation ───────────────────────────────────────────────────────

  /**
   * Set the in-memory status to verified after the host application has
   * independently completed the required DNS/page-content challenge.
   *
   * This method verifies the SLink signature and canonical hash/code, then
   * records the current time. It does not perform the external challenge and
   * cannot know whether the caller actually completed it. Call it only after
   * your application has authenticated the signer identity and claim evidence.
   *
   * Omitting `publicKeys` verifies only against embedded keys; it does not
   * authenticate the MUID-to-key relationship. Reference claims are rejected.
   *
   * @param publicKeys Optional authenticated expected-signer descriptor.
   * @param options Optional exact-set signature algorithm policy.
   */
  async markVerified(
    publicKeys?: SLinkVerificationKeys,
    options?: MajikSLinkVerificationOptions,
  ): Promise<this> {
    if (this._claim_type === "reference") {
      throw new MajikSLinkValidationError(
        "Reference claims cannot be marked verified because they have no independent verification method.",
      );
    }
    const verification = await this.verify(publicKeys, options);
    if (!verification.valid) {
      throw new MajikSLinkValidationError(
        "Cannot mark an SLink verified until its signature and canonical hash are valid.",
        verification.reason,
      );
    }
    this.#status = "verified";
    this.#verifiedAtMs = Date.now();
    return this;
  }

  /**
   * Record that the host application's external challenge check failed.
   * This changes only local workflow status; it does not scrape a page or
   * query DNS. Reference claims cannot enter this challenge-failure state.
   */
  markFailed(): this {
    if (this._claim_type === "reference") {
      throw new MajikSLinkValidationError(
        "Reference claims do not have an independent challenge to fail.",
      );
    }
    this.#status = "failed";
    this.#verifiedAtMs = null;
    return this;
  }

  /**
   * Record that the application observed the challenge but signature
   * verification failed. This changes local status only; it does not fetch or
   * inspect the target page.
   */
  markSignatureInvalid(): this {
    this.#status = "sig_invalid";
    this.#verifiedAtMs = null;
    return this;
  }

  /**
   * Set local workflow status to pending while the application performs its
   * external challenge check. Reference claims have no independent challenge.
   */
  markPending(): this {
    if (this._claim_type === "reference") {
      throw new MajikSLinkValidationError(
        "Reference claims do not have an independent verification process.",
      );
    }
    this.#status = "pending";
    this.#verifiedAtMs = null;
    return this;
  }

  // ── URL utilities ─────────────────────────────────────────────────────────

  /**
   * Return normalized URL metadata derived from this SLink's stored URL.
   * Returns null only if parsing no longer yields an eligible registered
   * domain; this method does not make a network request.
   */
  parseUrlInfo(): UrlInfo | null {
    return parseUrlInfo(this._clean_url);
  }

  /**
   * Returns true if two SLink instances (or a raw URL + this SLink) refer
   * to the same canonical resource under their respective signed query policies.
   *
   * Returns null when a URL input is invalid or ineligible. When comparing
   * two SLink instances, each instance's own signed query policy is used.
   *
   * @example
   *   slink.isSameResource(otherSlink); // true/false
   *   slink.isSameResource("https://youtube.com/watch?v=abc"); // true/false/null
   */
  isSameResource(other: MajikSLink | SLinkUrlInput): boolean | null {
    if (typeof other === "string" || other instanceof URL) {
      const info = parseUrlInfo(other);
      if (!info) return null; // Indicates parse error

      // Compare canonical strings
      const canonical = buildCanonical(
        info.subdomain,
        info.sld,
        info.tld,
        info.path,
        this._query_params,
        info.queryEntries,
      );
      const thisInfo = parseUrlInfo(this._url)!;
      const thisCanonical = buildCanonical(
        this._subdomain,
        this._sld,
        this._tld,
        this._path,
        this._query_params,
        thisInfo.queryEntries,
      );
      return canonical === thisCanonical;
    }
    if (!MajikSLink.#isAuthenticInstance(other)) {
      throw new MajikSLinkValidationError("Comparison target must be a genuine MajikSLink instance or a URL.");
    }
    const otherInfo = parseUrlInfo(other._url)!;
    const thisInfo = parseUrlInfo(this._url)!;
    const otherCanonical = buildCanonical(
      other._subdomain,
      other._sld,
      other._tld,
      other._path,
      other._query_params,
      otherInfo.queryEntries,
    );
    const thisCanonical = buildCanonical(
      this._subdomain,
      this._sld,
      this._tld,
      this._path,
      this._query_params,
      thisInfo.queryEntries,
    );
    return thisCanonical === otherCanonical;
  }

  // ── Serialisation ─────────────────────────────────────────────────────────

  /**
   * Return a detached full-record JSON snapshot, including the nested
   * Signature V2 record. Mutating the returned object does not mutate this
   * instance.
   */
  toJSON(): MajikSLinkJSON {
    return {
      version: this._version,
      id: this._id,
      user_id: this._user_id,
      muid: this._muid,
      domain: this._domain,
      subdomain: this._subdomain,
      path: this._path,
      url: this._url,
      query_params: this.queryParams,
      hash: this._hash,
      v_code: this._v_code,
      source: this._source,
      claim_type: this._claim_type,
      verification_method: this._verification_method,
      status: this.#status,
      timestamp: new Date(this.#timestampMs).toISOString(),
      verified_at: this.#verifiedAtMs === null ? null : new Date(this.#verifiedAtMs).toISOString(),
      signature: this.signatureJSON,
    };
  }

  /**
   * Rehydrate a MajikSLink from an untrusted plain JSON object (e.g. a database row).
   * Does NOT re-verify the signature — call `verify()` explicitly with
   * externally-resolved public keys. Persisted `verified` state is downgraded
   * to `unverified`: JSON cannot prove that an external DNS/page challenge was
   * observed, and that evidence is not part of the signed SLink payload.
   *
   * @throws {MajikSLinkSerializationError} if any required field is missing or malformed.
   */
  static fromJSON(raw: unknown): MajikSLink {
    try {
      const json = cloneSafeJsonObject(raw, "MajikSLink JSON", MAX_SLINK_JSON_BYTES);
      const { timestamp, verifiedAt, queryParams } = validateSLinkMetadataRecord(json, true);
      const parsedSignature = MajikSignature.fromJSON(
        json.signature as MajikSLinkJSON["signature"],
      );
      // Migrate V1 records without re-signing the historical canonical payload.
      const signature = parsedSignature instanceof MajikSignatureRecordV1
        ? MajikSignature.migrateV1ToV2(parsedSignature)
        : MajikSignatureRecordV2.fromJSON(parsedSignature);
      const signatureJSON = signature.toJSON();
      if (signatureJSON.contentType !== "majik-slink/url") {
        throw new TypeError('The embedded signature contentType must be "majik-slink/url".');
      }
      if (signatureJSON.timestamp !== json.timestamp) {
        throw new TypeError("The SLink timestamp must match the signed signature timestamp.");
      }
      const urlInfo = parseUrlInfo(json.url as string);
      if (!urlInfo) throw new TypeError("The stored URL could not be parsed.");
      return new MajikSLink({
        version: SLINK_VERSION,
        id: json.id as string,
        user_id: json.user_id as string,
        muid: json.muid as string,
        domain: json.domain as string,
        sld: urlInfo.sld,
        tld: urlInfo.tld,
        subdomain: json.subdomain as string | null,
        path: json.path as string,
        url: json.url as string,
        clean_url: urlInfo.cleanUrl,
        query_params: queryParams,
        hash: json.hash as string,
        v_code: json.v_code as string,
        source: json.source as SLinkSource,
        claim_type: json.claim_type as SLinkClaimType,
        verification_method: json.verification_method as SLinkVerificationMethod,
        status: json.status === "verified"
          ? "unverified"
          : json.status as SLinkVerificationStatus,
        verified_at: json.status === "verified" ? null : verifiedAt,
        signature,
        timestamp,
      }, CONSTRUCTOR_TOKEN);
    } catch (err) {
      if (err instanceof MajikSLinkError) throw err;
      throw new MajikSLinkSerializationError(
        "Failed to deserialize MajikSLink from JSON: " + safeInputErrorMessage(err),
        err,
      );
    }
  }

  /**
   * Return a detached metadata-only snapshot suitable for a database row.
   * The complete signature is intentionally omitted and stored in the
   * separate MJKSIG artifact returned by `toBundle()`.
   */
  toCompact(): MajikSLinkCompactJSON {
    const { signature: _signature, ...compact } = this.toJSON();
    return compact;
  }

  /**
   * Produce a new storage bundle containing compact metadata and a detached
   * MJKSIG CBOR Blob with exactly one SLink signature.
   */
  toBundle(): MajikSLinkBundle {
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(
      this.#signature,
    );

    return {
      version: 1,
      compact: this.toCompact(),
      mjksig: envelope.toMJKSIG(),
    };
  }

  /**
   * Reconstruct a complete SLink from compact metadata and a detached MJKSIG
   * artifact. The artifact may be a Blob, File, Uint8Array, or ArrayBuffer.
   *
   * Reconstruction bounds and copies the artifact, validates the MJKSIG
   * container and the single SLink signature, verifies against embedded keys,
   * and recomputes the canonical hash/code. Persisted `verified` status is
   * downgraded during hydration; external challenge evidence must be
   * re-established by the host application.
   *
   * @param bundle Version-1 SLink bundle.
   * @returns Reconstructed SLink after embedded-key cryptographic verification.
   */
  static async fromBundle(
    bundle: MajikSLinkBundle,
  ): Promise<MajikSLink>;
  static async fromBundle(
    compact: MajikSLinkCompactJSON,
    mjksig: FileLike,
  ): Promise<MajikSLink>;
  static async fromBundle(
    compactOrBundle: MajikSLinkCompactJSON | MajikSLinkBundle,
    detachedArtifact?: FileLike,
  ): Promise<MajikSLink> {
    try {
      const root = readPlainDataObject(compactOrBundle, "MajikSLink compact record or bundle");
      const isBundle = Object.prototype.hasOwnProperty.call(root, "compact") ||
        Object.prototype.hasOwnProperty.call(root, "mjksig");
      let compactInput: unknown;
      let artifactInput: unknown;
      if (isBundle) {
        assertExactKeys(root, SLINK_BUNDLE_FIELDS, "MajikSLink bundle");
        if (root.version !== 1) {
          throw new TypeError("Unsupported MajikSLink bundle version: " + String(root.version));
        }
        if (detachedArtifact !== undefined) {
          throw new TypeError("Pass the detached artifact either in the bundle or as the second argument, not both.");
        }
        compactInput = root.compact;
        artifactInput = root.mjksig;
      } else {
        compactInput = compactOrBundle;
        artifactInput = detachedArtifact;
      }

      const compact = cloneSafeJsonObject(compactInput, "MajikSLink compact JSON", MAX_SLINK_JSON_BYTES);
      validateSLinkMetadataRecord(compact, false);
      if (artifactInput === undefined || artifactInput === null) {
        throw new TypeError("A detached MJKSIG artifact is required to reconstruct a MajikSLink.");
      }

      const artifactBytes = await copyBoundedSLinkArtifact(artifactInput, MAX_SLINK_MJKSIG_BYTES);
      const envelope = await MajikSignatureEnvelopeV2.fromMJKSIG(artifactBytes);
      const envelopeJSON = envelope.toJSON();
      const unsupportedEnvelopeFields = Object.keys(envelopeJSON).filter(
        (field) => field !== "version" && field !== "alg" && field !== "signatures",
      );
      if (envelopeJSON.version !== 2 || unsupportedEnvelopeFields.length > 0) {
        throw new TypeError(
          "A MajikSLink detached artifact must not contain envelope-level policy, seal, chain-anchor, or file-version metadata.",
        );
      }
      if (envelope.signatures.length !== 1) {
        throw new TypeError("A MajikSLink artifact must contain exactly one signature.");
      }
      const signature = envelope.signatures[0];
      if (signature.contentType !== "majik-slink/url") {
        throw new TypeError('The detached signature contentType must be "majik-slink/url".');
      }

      const slink = MajikSLink.fromJSON({ ...compact, signature: signature.toJSON() });
      const verification = await slink.verify();
      if (!verification.valid) {
        throw new TypeError("The detached signature does not verify against the SLink canonical URL: " +
          (verification.reason ?? "signature verification failed"));
      }
      const urlInfo = parseUrlInfo(slink._url)!;
      const canonical = buildCanonical(
        slink._subdomain,
        slink._sld,
        slink._tld,
        slink._path,
        slink._query_params,
        urlInfo.queryEntries,
      );
      const expectedHash = await sha256Hex(canonical);
      const expectedCode = CODE_PREFIX + expectedHash.slice(0, CODE_HEX_LENGTH);
      if (slink._hash !== expectedHash || slink._v_code !== expectedCode) {
        throw new TypeError("The compact SLink hash or verification code does not match its canonical URL.");
      }
      return slink;
    } catch (err) {
      if (err instanceof MajikSLinkError) throw err;
      throw new MajikSLinkSerializationError(
        "Failed to reconstruct MajikSLink from its detached bundle: " +
          safeInputErrorMessage(err),
        err,
      );
    }
  }

  /**
   * Serialize the complete JSON record as canonical padded Base64.
   * The output is bounded by `MAX_SLINK_JSON_BYTES` before encoding.
   * Use `toBundle()` instead for database plus detached-artifact storage.
   */
  serialize(): string {
    try {
      const json = JSON.stringify(this.toJSON());
      const bytes = new TextEncoder().encode(json);
      if (bytes.byteLength > MAX_SLINK_JSON_BYTES) {
        throw new TypeError("Serialized MajikSLink exceeds the maximum supported size of " +
          MAX_SLINK_JSON_BYTES + " bytes.");
      }
      return encodeCanonicalBase64(bytes);
    } catch (err) {
      if (err instanceof MajikSLinkSerializationError) throw err;
      throw new MajikSLinkSerializationError("Failed to serialize MajikSLink.", err);
    }
  }

  /**
   * Deserialize a bounded canonical Base64 full-record representation
   * produced by `serialize()`. Non-canonical Base64, malformed UTF-8, invalid
   * JSON, and invalid full-record schemas are rejected. Persisted `verified`
   * status is downgraded during hydration.
   */
  static deserialize(base64: string): MajikSLink {
    try {
      if (typeof base64 !== "string" || base64.length > MAX_SLINK_JSON_BASE64_CHARS) {
        throw new TypeError("MajikSLink Base64 input exceeds the maximum supported encoded size.");
      }
      const json = decodeCanonicalBase64JsonObject(base64, "MajikSLink Base64 JSON", MAX_SLINK_JSON_BYTES);
      return MajikSLink.fromJSON(json);
    } catch (err) {
      if (err instanceof MajikSLinkError) throw err;
      throw new MajikSLinkSerializationError("Failed to deserialize MajikSLink from base64.", err);
    }
  }

  /** Return the same canonical Base64 representation as `serialize()`. */
  toString(): string {
    return this.serialize();
  }

  // ── Debug / display helpers ────────────────────────────────────────────────

  /**
   * Human-readable diagnostic summary for logs and developer tools.
   * The summary may include identifiers and URLs; avoid logging it where such
   * metadata is sensitive.
   */
  toSummary(): string {
    return [
      `MajikSLink v${this._version}`,
      `  id:       ${this._id}`,
      `  user:     ${this._user_id}`,
      `  url:      ${this._clean_url}`,
      `  v_code:   ${this._v_code}`,
      `  claim:    ${this._claim_type} (${this._verification_method ?? "no verification possible"})`,
      `  status:   ${this.#status}`,
      `  source:   ${this._source}`,
      `  query:    ${this._query_params.mode}`,
      `  signed:   ${new Date(this.#timestampMs).toISOString()}`,
      `  verified: ${this.#verifiedAtMs === null ? "—" : new Date(this.#verifiedAtMs).toISOString()}`,
    ].join("\n");
  }
}

// Freeze static methods
Object.freeze(MajikSLink);

// Freeze instance methods
Object.freeze(MajikSLink.prototype);
