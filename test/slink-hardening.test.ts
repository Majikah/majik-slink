import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import {
  MajikSignature,
  MajikSignatureEnvelopeV2,
  knownSignatureAlgorithms,
  type SignatureByteLength,
  MJKSIG_CBOR_VERSION,
  MJKSIG_HEADER_LEN,
  MJKSIG_MAGIC,
  MJKSIG_MAGIC_LEN,
} from "@majikah/majik-signature";
import { MajikSLink } from "../src/majik-slink";
import {
  MAX_SLINK_IDENTIFIER_CHARS,
  MAX_SLINK_JSON_BYTES,
  MAX_SLINK_JSON_BASE64_CHARS,
  MAX_SLINK_MJKSIG_BYTES,
  MAX_SLINK_URL_CHARS,
} from "../src/core/constants";
import { MajikSLinkSerializationError } from "../src/core/errors";
import { getTestKey } from "./helpers/crypto";

const CONTENT_TYPE = "application/vnd.majikah.mjksig";

function makeContainer(
  version: number,
  payload: Uint8Array,
  options: { reserved?: number; declaredLength?: number } = {},
): Uint8Array {
  const output = new Uint8Array(MJKSIG_HEADER_LEN + payload.byteLength);
  output.set(MJKSIG_MAGIC, 0);
  output[MJKSIG_MAGIC_LEN] = version & 0xff;
  output[MJKSIG_MAGIC_LEN + 1] = options.reserved ?? 0;
  const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
  view.setUint32(
    MJKSIG_MAGIC_LEN + 2,
    options.declaredLength ?? payload.byteLength,
    false,
  );
  output.set(payload, MJKSIG_HEADER_LEN);
  return output;
}

function appendByte(input: Uint8Array, value = 0): Uint8Array {
  const output = new Uint8Array(input.byteLength + 1);
  output.set(input);
  output[output.length - 1] = value;
  return output;
}

function maximumConstraintBytes(constraint: SignatureByteLength): number {
  return typeof constraint === "number" ? constraint : constraint.max;
}

function base64CharacterLength(bytes: number): number {
  return Math.ceil(bytes / 3) * 4;
}

describe("SLink hostile-input and serialization hardening", () => {
  let key: MajikKey;
  let keyB: MajikKey;
  let slink: MajikSLink;
  let compact: ReturnType<MajikSLink["toCompact"]>;
  let bundle: ReturnType<MajikSLink["toBundle"]>;
  let artifactBytes: Uint8Array;

  beforeAll(async () => {
    [key, keyB] = await Promise.all([getTestKey(), getTestKey()]);
    slink = await MajikSLink.create(
      "https://github.com/majikah/majik-slink?utm_source=test#readme",
      key,
      "slink-security-user",
      "slink-security-muid",
      { timestamp: new Date("2026-12-01T12:34:56.000Z") },
    );
    compact = slink.toCompact();
    bundle = slink.toBundle();
    artifactBytes = new Uint8Array(await bundle.mjksig.arrayBuffer());
  }, 120000);


  describe("profile-aware serialization budgets", () => {
    it("bounds the complete registered profile with measured headroom", () => {
      const handlers = knownSignatureAlgorithms();
      const rawProfileBytes = handlers.reduce(
        (total, handler) =>
          total +
          maximumConstraintBytes(handler.sizes.publicKey) +
          maximumConstraintBytes(handler.sizes.signature),
        0,
      );
      const jsonProfileBytes = handlers.reduce(
        (total, handler) =>
          total +
          base64CharacterLength(maximumConstraintBytes(handler.sizes.publicKey)) +
          base64CharacterLength(maximumConstraintBytes(handler.sizes.signature)) +
          192,
        128 * 1024,
      );

      // Current profile capacity plus a fixed reserve for record metadata and
      // bounded nested TSA data. These limits remain far below the 16 MiB
      // Majik Signature parser ceiling.
      expect(MAX_SLINK_MJKSIG_BYTES).toBeGreaterThanOrEqual(
        rawProfileBytes + 128 * 1024,
      );
      expect(MAX_SLINK_JSON_BYTES).toBeGreaterThanOrEqual(jsonProfileBytes);
      expect(MAX_SLINK_JSON_BASE64_CHARS).toBe(
        Math.ceil(MAX_SLINK_JSON_BYTES / 3) * 4,
      );
      expect(MAX_SLINK_MJKSIG_BYTES).toBeLessThan(16 * 1024 * 1024);
      expect(MAX_SLINK_JSON_BYTES).toBeLessThan(16 * 1024 * 1024);
    });
  });

  describe("strict full and compact JSON schemas", () => {
    it("accepts the exact full and compact record contracts", async () => {
      const restored = MajikSLink.fromJSON(slink.toJSON());
      expect((await restored.verify()).valid).toBe(true);
      expect(restored.toCompact()).toEqual(compact);
      await expect(MajikSLink.fromBundle(compact, artifactBytes)).resolves.toBeInstanceOf(
        MajikSLink,
      );
    });

    it("accepts semantically identical policy objects regardless of JSON property order", async () => {
      const signed = await MajikSLink.create(
        "https://youtube.com/watch?v=abc123",
        key,
        "slink-security-user",
        "slink-security-muid",
        { queryParams: { mode: "allowlist", keys: ["v", "id"] } },
      );
      const record = signed.toJSON();
      (record as any).query_params = {
        keys: ["id", "v"],
        mode: "allowlist",
      };

      const restored = MajikSLink.fromJSON(record);
      expect(restored.queryParams).toEqual({
        mode: "allowlist",
        keys: ["id", "v"],
      });
      expect((await restored.verify()).valid).toBe(true);
    });

    it("rejects unknown, missing, compact-only, and signature-injected fields", async () => {
      const extra = { ...slink.toJSON(), unexpected: true };
      expect(() => MajikSLink.fromJSON(extra)).toThrow(MajikSLinkSerializationError);

      const missingMuid = { ...slink.toJSON() } as Record<string, unknown>;
      delete missingMuid.muid;
      expect(() => MajikSLink.fromJSON(missingMuid)).toThrow(
        MajikSLinkSerializationError,
      );

      const compactWithSignature = {
        ...compact,
        signature: slink.signatureJSON,
      };
      await expect(MajikSLink.fromBundle(compactWithSignature as any, artifactBytes))
        .rejects.toThrow(MajikSLinkSerializationError);

      const fullAsCompact = { ...slink.toJSON() };
      await expect(MajikSLink.fromBundle(fullAsCompact as any, artifactBytes))
        .rejects.toThrow(MajikSLinkSerializationError);
    });

    it("validates canonical query-parameter policies and their signed effect", async () => {
      const unsorted = {
        ...slink.toJSON(),
        query_params: { mode: "allowlist", keys: ["v", "id"] },
      };
      expect(() => MajikSLink.fromJSON(unsorted)).toThrow(
        /sorted and deduplicated/i,
      );

      const duplicate = {
        ...slink.toJSON(),
        query_params: { mode: "allowlist", keys: ["v", "v"] },
      };
      expect(() => MajikSLink.fromJSON(duplicate)).toThrow(
        /sorted and deduplicated/i,
      );

      const unsortedExcluded = {
        ...slink.toJSON(),
        query_params: { mode: "exclude", keys: ["utm_source", "ref"] },
      };
      expect(() => MajikSLink.fromJSON(unsortedExcluded)).toThrow(
        /sorted and deduplicated/i,
      );

      const duplicateExcluded = {
        ...slink.toJSON(),
        query_params: { mode: "exclude", keys: ["ref", "ref"] },
      };
      expect(() => MajikSLink.fromJSON(duplicateExcluded)).toThrow(
        /sorted and deduplicated/i,
      );

      const unknownPolicyField = {
        ...slink.toJSON(),
        query_params: { mode: "none", keys: [] },
      };
      expect(() => MajikSLink.fromJSON(unknownPolicyField)).toThrow(
        MajikSLinkSerializationError,
      );

      const invalidMode = {
        ...slink.toJSON(),
        query_params: { mode: "selected", keys: ["v"] },
      };
      expect(() => MajikSLink.fromJSON(invalidMode)).toThrow(
        MajikSLinkSerializationError,
      );

      const emptyExcludedKeys = {
        ...slink.toJSON(),
        query_params: { mode: "exclude", keys: [] },
      };
      expect(() => MajikSLink.fromJSON(emptyExcludedKeys)).toThrow(
        MajikSLinkSerializationError,
      );

      await expect(
        MajikSLink.create(
          "https://youtube.com/watch?v=abc",
          key,
          "slink-security-user",
          "slink-security-muid",
          { queryParams: { mode: "allowlist", keys: [""] } as any },
        ),
      ).rejects.toThrow(/queryParams must be/i);
    });

    it("rejects a changed query policy when validating the detached signature", async () => {
      const signed = await MajikSLink.create(
        "https://youtube.com/watch?v=abc123&utm_source=test",
        key,
        "slink-security-user",
        "slink-security-muid",
        { queryParams: { mode: "allowlist", keys: ["v"] } },
      );
      const changedFull = {
        ...signed.toJSON(),
        query_params: { mode: "none" },
      };
      const restored = MajikSLink.fromJSON(changedFull);
      expect((await restored.verify()).valid).toBe(false);

      const changedCompact = {
        ...signed.toCompact(),
        query_params: { mode: "none" },
      };
      const artifact = signed.toBundle().mjksig;
      await expect(
        MajikSLink.fromBundle(changedCompact as any, artifact),
      ).rejects.toThrow(/does not verify against the SLink canonical URL/i);
    });

    it("rejects compact records with omitted metadata, unknown fields, and accessors", async () => {
      const missing = { ...compact } as Record<string, unknown>;
      delete missing.user_id;
      await expect(MajikSLink.fromBundle(missing as any, artifactBytes)).rejects.toThrow(
        MajikSLinkSerializationError,
      );

      const extra = { ...compact, providerKey: "r2://attacker-controlled" };
      await expect(MajikSLink.fromBundle(extra as any, artifactBytes)).rejects.toThrow(
        MajikSLinkSerializationError,
      );

      let getterCalled = false;
      const accessor = { ...compact } as any;
      Object.defineProperty(accessor, "muid", {
        enumerable: true,
        configurable: true,
        get() {
          getterCalled = true;
          throw new Error("untrusted compact getter executed");
        },
      });
      await expect(MajikSLink.fromBundle(accessor, artifactBytes)).rejects.toThrow(
        MajikSLinkSerializationError,
      );
      expect(getterCalled).toBe(false);
    });

    it("rejects invalid claim and verification-method combinations", async () => {
      const referenceWithDns = {
        ...slink.toJSON(),
        claim_type: "reference",
        verification_method: "dns_txt",
      };
      expect(() => MajikSLink.fromJSON(referenceWithDns)).toThrow(
        MajikSLinkSerializationError,
      );

      const attributionWithDns = {
        ...slink.toJSON(),
        claim_type: "attribution",
        verification_method: "dns_txt",
      };
      expect(() => MajikSLink.fromJSON(attributionWithDns)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("rejects ownership records with no method and impossible verified states", async () => {
      const ownershipWithoutMethod = {
        ...slink.toJSON(),
        verification_method: null,
      };
      expect(() => MajikSLink.fromJSON(ownershipWithoutMethod)).toThrow(
        MajikSLinkSerializationError,
      );

      const verifiedWithoutTimestamp = {
        ...slink.toJSON(),
        status: "verified",
        verified_at: null,
      };
      expect(() => MajikSLink.fromJSON(verifiedWithoutTimestamp)).toThrow(
        MajikSLinkSerializationError,
      );

      const reference = {
        ...slink.toJSON(),
        claim_type: "reference",
        verification_method: null,
        status: "verified",
        verified_at: "2026-12-02T00:00:00.000Z",
      };
      expect(() => MajikSLink.fromJSON(reference)).toThrow(
        MajikSLinkSerializationError,
      );

      const pendingReference = {
        ...slink.toJSON(),
        claim_type: "reference",
        verification_method: null,
        status: "pending",
      };
      expect(() => MajikSLink.fromJSON(pendingReference)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("accepts website as the generic category for unrecognized domains", async () => {
      const customDomain = await MajikSLink.create(
        "https://example.org/about",
        key,
        "slink-security-user",
        "slink-security-muid",
      );
      expect(customDomain.source).toBe("other");
      const websiteRecord = {
        ...customDomain.toJSON(),
        source: "website",
      };
      expect(MajikSLink.fromJSON(websiteRecord).source).toBe("website");
    });

    it("rejects unsupported versions, invalid enums, and mismatched URL metadata", () => {
      const unsupported = { ...slink.toJSON(), version: 99 };
      expect(() => MajikSLink.fromJSON(unsupported)).toThrow(
        MajikSLinkSerializationError,
      );

      const forgedSource = { ...slink.toJSON(), source: "youtube" };
      expect(() => MajikSLink.fromJSON(forgedSource)).toThrow(
        /source does not match the platform/i,
      );

      const invalidSource = { ...slink.toJSON(), source: "attacker-controlled" };
      expect(() => MajikSLink.fromJSON(invalidSource)).toThrow(
        MajikSLinkSerializationError,
      );

      const invalidStatus = { ...slink.toJSON(), status: "approved" };
      expect(() => MajikSLink.fromJSON(invalidStatus)).toThrow(
        MajikSLinkSerializationError,
      );

      const invalidMethod = { ...slink.toJSON(), verification_method: "http" };
      expect(() => MajikSLink.fromJSON(invalidMethod)).toThrow(
        MajikSLinkSerializationError,
      );

      const mismatchedDomain = { ...slink.toJSON(), domain: "evil.example" };
      expect(() => MajikSLink.fromJSON(mismatchedDomain)).toThrow(
        MajikSLinkSerializationError,
      );

      const mismatchedPath = { ...slink.toJSON(), path: "/attacker-path" };
      expect(() => MajikSLink.fromJSON(mismatchedPath)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("requires bounded identifiers, URL fields, canonical dates, and matching signature time", () => {
      const oversizedId = {
        ...slink.toJSON(),
        id: "i".repeat(MAX_SLINK_IDENTIFIER_CHARS + 1),
      };
      expect(() => MajikSLink.fromJSON(oversizedId)).toThrow(
        MajikSLinkSerializationError,
      );

      const oversizedUrl = {
        ...slink.toJSON(),
        url: "https://github.com/" + "x".repeat(9000),
      };
      expect(() => MajikSLink.fromJSON(oversizedUrl)).toThrow(
        MajikSLinkSerializationError,
      );

      const malformedDate = {
        ...slink.toJSON(),
        timestamp: "2026-12-01",
      };
      expect(() => MajikSLink.fromJSON(malformedDate)).toThrow(
        MajikSLinkSerializationError,
      );

      const changedDate = {
        ...slink.toJSON(),
        timestamp: "2026-12-01T12:34:57.000Z",
      };
      expect(() => MajikSLink.fromJSON(changedDate)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("requires a well-formed SHA-256 hash and a verification code that matches it", async () => {
      const malformedHash = { ...slink.toJSON(), hash: "z".repeat(64) };
      expect(() => MajikSLink.fromJSON(malformedHash)).toThrow(
        MajikSLinkSerializationError,
      );

      const wrongCode = { ...slink.toJSON(), v_code: "majik-slink:" + "0".repeat(32) };
      expect(() => MajikSLink.fromJSON(wrongCode)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("checks stored hash and verification code when verifying a full JSON record", async () => {
      const tampered = slink.toJSON();
      const replacementHash = "0".repeat(64);
      const forged = {
        ...tampered,
        hash: replacementHash,
        v_code: "majik-slink:" + replacementHash.slice(0, 32),
      };
      const restored = MajikSLink.fromJSON(forged);
      expect((await restored.verify()).valid).toBe(false);
      expect((await MajikSLink.verifySignature(forged)).valid).toBe(false);
      await expect(restored.markVerified()).rejects.toThrow(/signature and canonical hash/i);
    });

    it("prevents runtime callers from bypassing the validated factory constructor", async () => {
      expect(() => new (MajikSLink as any)({})).toThrow(
        /validated factory methods/i,
      );
    });

    it("rejects oversized object graphs and object-key floods before expensive reconstruction", async () => {
      const oversized = {
        ...slink.toJSON(),
        id: "x".repeat(MAX_SLINK_JSON_BYTES + 1),
      };
      expect(() => MajikSLink.fromJSON(oversized)).toThrow(
        MajikSLinkSerializationError,
      );

      const keyFlood = slink.toJSON() as any;
      for (let index = 0; index < 2_100; index++) {
        keyFlood["attackerField" + index] = index;
      }
      expect(() => MajikSLink.fromJSON(keyFlood)).toThrow(
        MajikSLinkSerializationError,
      );

      const nonFinite = slink.toJSON() as any;
      nonFinite.signature.attackerNumber = Number.POSITIVE_INFINITY;
      expect(() => MajikSLink.fromJSON(nonFinite)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("rejects the wrong detached bundle wrapper shape and duplicated artifacts", async () => {
      await expect(
        MajikSLink.fromBundle({ ...bundle, extra: "unexpected" } as any),
      ).rejects.toThrow(MajikSLinkSerializationError);

      await expect(
        MajikSLink.fromBundle({ ...bundle, version: 2 as any }),
      ).rejects.toThrow(MajikSLinkSerializationError);

      await expect(
        MajikSLink.fromBundle(bundle as any, artifactBytes),
      ).rejects.toThrow(MajikSLinkSerializationError);
    });
  });

  describe("create() input hardening", () => {
    it("rejects overlong URLs and invalid runtime option enums", async () => {
      const longUrl = "https://example.com/" + "a".repeat(MAX_SLINK_URL_CHARS);
      await expect(
        MajikSLink.create(longUrl, key, "slink-security-user", "slink-security-muid"),
      ).rejects.toThrow(/maximum|characters/i);

      await expect(
        MajikSLink.create(
          "https://example.com/false-verified-status",
          key,
          "slink-security-user",
          "slink-security-muid",
          { status: "verified" as any },
        ),
      ).rejects.toThrow(/unverified or pending/i);

      await expect(
        MajikSLink.create(
          "https://user:password@example.com/credentials",
          key,
          "slink-security-user",
          "slink-security-muid",
        ),
      ).rejects.toThrow(/credentials/i);

      const reference = await MajikSLink.create(
        "https://example.com/reference-only",
        key,
        "slink-security-user",
        "slink-security-muid",
        { claimType: "reference" },
      );
      await expect(reference.markVerified()).rejects.toThrow(/reference claims cannot/i);
      expect(() => reference.markPending()).toThrow(/reference claims do not have/i);
      expect(() => reference.markFailed()).toThrow(/reference claims do not have/i);
      await expect(
        MajikSLink.create(
          "https://example.com/reference-pending",
          key,
          "slink-security-user",
          "slink-security-muid",
          { claimType: "reference", status: "pending" },
        ),
      ).rejects.toThrow(/reference claims cannot be initialized as pending/i);

      await expect(
        MajikSLink.create(
          "https://example.com/invalid-status",
          key,
          "slink-security-user",
          "slink-security-muid",
          { status: "approved" as any },
        ),
      ).rejects.toThrow(/status/i);

      await expect(
        MajikSLink.create(
          "https://example.com/invalid-claim",
          key,
          "slink-security-user",
          "slink-security-muid",
          { claimType: "unknown" as any },
        ),
      ).rejects.toThrow(/claimType/i);

      await expect(
        MajikSLink.create(
          "https://example.com/invalid-method",
          key,
          "slink-security-user",
          "slink-security-muid",
          { claimType: "attribution", verificationMethod: "dns_txt" },
        ),
      ).rejects.toThrow(/incompatible/i);
    });

    it("rejects URL control characters before parsing", async () => {
      const controlCharacterUrl = "https://example.com/" + String.fromCharCode(0) + "injected";
      await expect(
        MajikSLink.create(
          controlCharacterUrl,
          key,
          "slink-security-user",
          "slink-security-muid",
        ),
      ).rejects.toThrow(/control characters/i);
      expect(await MajikSLink.generateChallenge(controlCharacterUrl)).toBeNull();
    });
  });

  describe("hostile JavaScript object graphs", () => {
    it("rejects accessors without invoking them at the root or inside signatures", () => {
      const rootGetter = slink.toJSON() as any;
      let rootGetterCalled = false;
      Object.defineProperty(rootGetter, "muid", {
        enumerable: true,
        configurable: true,
        get() {
          rootGetterCalled = true;
          throw new Error("untrusted getter executed");
        },
      });
      expect(() => MajikSLink.fromJSON(rootGetter)).toThrow(
        MajikSLinkSerializationError,
      );
      expect(rootGetterCalled).toBe(false);

      const nestedGetter = slink.toJSON() as any;
      let nestedGetterCalled = false;
      Object.defineProperty(nestedGetter.signature, "contentType", {
        enumerable: true,
        configurable: true,
        get() {
          nestedGetterCalled = true;
          throw new Error("nested getter executed");
        },
      });
      expect(() => MajikSLink.fromJSON(nestedGetter)).toThrow(
        MajikSLinkSerializationError,
      );
      expect(nestedGetterCalled).toBe(false);
    });

    it("rejects cyclic, exotic-prototype, sparse-array, symbol, and prototype-polluting inputs", async () => {
      const cyclic = slink.toJSON() as any;
      cyclic.self = cyclic;
      expect(() => MajikSLink.fromJSON(cyclic)).toThrow(
        MajikSLinkSerializationError,
      );

      const exotic = slink.toJSON();
      Object.setPrototypeOf(exotic, Date.prototype);
      expect(() => MajikSLink.fromJSON(exotic)).toThrow(
        MajikSLinkSerializationError,
      );

      const sparse = slink.toJSON() as any;
      sparse.signature.tsa = { nested: new Array(2) };
      expect(() => MajikSLink.fromJSON(sparse)).toThrow(
        MajikSLinkSerializationError,
      );

      const withSymbol = slink.toJSON() as any;
      withSymbol[Symbol("untrusted")] = "hidden";
      expect(() => MajikSLink.fromJSON(withSymbol)).toThrow(
        MajikSLinkSerializationError,
      );

      const polluted = JSON.parse(JSON.stringify(slink.toJSON()));
      Object.defineProperty(polluted, "__proto__", {
        enumerable: true,
        value: { polluted: true },
      });
      expect(() => MajikSLink.fromJSON(polluted)).toThrow(
        MajikSLinkSerializationError,
      );
      expect(({} as any).polluted).toBeUndefined();
    });

    it("rejects excessive nesting inside the embedded signature object", async () => {
      const deeplyNested = slink.toJSON() as any;
      let nested: Record<string, unknown> = {};
      for (let index = 0; index < 24; index++) {
        nested = { next: nested };
      }
      deeplyNested.signature.untrusted = nested;
      expect(() => MajikSLink.fromJSON(deeplyNested)).toThrow(
        MajikSLinkSerializationError,
      );
    });
  });

  describe("binary parser and malformed-input handling", () => {
    it("accepts Blob, FileLike Uint8Array views, and ArrayBuffer inputs", async () => {
      const overriddenBlob = new Blob([artifactBytes as BlobPart], { type: CONTENT_TYPE });
      Object.defineProperty(overriddenBlob, "arrayBuffer", {
        configurable: true,
        value: async () => {
          throw new Error("untrusted Blob method override must not execute");
        },
      });
      const nativeBlobRestored = await MajikSLink.fromBundle(compact, overriddenBlob);
      expect(nativeBlobRestored.id).toBe(slink.id);

      const blobRestored = await MajikSLink.fromBundle(compact, bundle.mjksig);
      expect((await blobRestored.verify()).valid).toBe(true);

      const backing = new Uint8Array(artifactBytes.byteLength + 14);
      backing.fill(0xff);
      backing.set(artifactBytes, 7);
      const view = backing.subarray(7, 7 + artifactBytes.byteLength);
      const viewRestored = await MajikSLink.fromBundle(compact, view);
      expect(viewRestored.id).toBe(slink.id);

      const buffer = Uint8Array.from(artifactBytes).buffer as ArrayBuffer;
      const bufferRestored = await MajikSLink.fromBundle(compact, buffer);
      expect(bufferRestored.hash).toBe(slink.hash);
    });

    it.each([
      ["empty bytes", () => new Uint8Array()],
      ["truncated header", () => artifactBytes.subarray(0, MJKSIG_HEADER_LEN - 1)],
      ["wrong magic", () => {
        const bytes = Uint8Array.from(artifactBytes);
        bytes[0] ^= 0xff;
        return bytes;
      }],
      ["unsupported container version", () => {
        const bytes = Uint8Array.from(artifactBytes);
        bytes[MJKSIG_MAGIC_LEN] = 0xff;
        return bytes;
      }],
      ["non-zero reserved flags", () => {
        const bytes = Uint8Array.from(artifactBytes);
        bytes[MJKSIG_MAGIC_LEN + 1] = 1;
        return bytes;
      }],
      ["trailing bytes", () => appendByte(artifactBytes)],
      ["truncated payload declaration", () => {
        const bytes = Uint8Array.from(artifactBytes);
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        view.setUint32(MJKSIG_MAGIC_LEN + 2, artifactBytes.byteLength, false);
        return bytes;
      }],
      ["truncated CBOR document", () => makeContainer(MJKSIG_CBOR_VERSION, new Uint8Array([0xff]))],
      ["multiple CBOR top-level items", () => {
        const payload = artifactBytes.subarray(MJKSIG_HEADER_LEN);
        return makeContainer(MJKSIG_CBOR_VERSION, appendByte(payload, 0x00));
      }],
      ["CBOR map without an envelope schema", () =>
        makeContainer(MJKSIG_CBOR_VERSION, new Uint8Array([0xa0]))],
    ] as const)("rejects %s", async (_label, makeMalformed) => {
      const malformed = makeMalformed();
      await expect(
        MajikSLink.fromBundle(compact, malformed),
      ).rejects.toThrow(MajikSLinkSerializationError);
    });

    it("rejects oversized Blob, Uint8Array, and ArrayBuffer before parsing", async () => {
      const oversized = new Uint8Array(MAX_SLINK_MJKSIG_BYTES + 1);
      await expect(
        MajikSLink.fromBundle(compact, oversized),
      ).rejects.toThrow(/maximum|between 1 and/i);

      await expect(
        MajikSLink.fromBundle(compact, oversized.buffer as ArrayBuffer),
      ).rejects.toThrow(/maximum|between 1 and/i);

      await expect(
        MajikSLink.fromBundle(
          compact,
          new Blob([oversized], { type: CONTENT_TYPE }),
        ),
      ).rejects.toThrow(/maximum|between 1 and/i);
    });

    it("rejects unsupported FileLike objects instead of coercing them", async () => {
      await expect(
        MajikSLink.fromBundle(compact, { size: 10, arrayBuffer: async () => artifactBytes.buffer } as any),
      ).rejects.toThrow(MajikSLinkSerializationError);
    });

    it("rejects compact/artifact mismatches even when the compact hash and code agree", async () => {
      const wrongHash = "0".repeat(64);
      const changedCompact = {
        ...compact,
        hash: wrongHash,
        v_code: "majik-slink:" + wrongHash.slice(0, 32),
      };
      await expect(
        MajikSLink.fromBundle(changedCompact, bundle.mjksig),
      ).rejects.toThrow(/hash or verification code/i);
    });


    it("rejects detached envelopes with unrelated policy metadata", async () => {
      const signatureJSON = slink.signatureJSON;
      const allowedSigners = [{
        signerId: signatureJSON.signerId,
        keys: signatureJSON.keys.map((entry) => ({ ...entry })),
      }];
      const signature = {
        ...signatureJSON,
        allowlistHash: MajikSignatureEnvelopeV2.hashAllowlist(allowedSigners).toJSON(),
      };
      const envelope = MajikSignatureEnvelopeV2.fromJSON({
        version: 2,
        alg: [...slink.algorithms],
        policy: {
          version: 0,
          issuerSignerId: signature.signerId,
          signers: {
            mode: "allowlist",
            allowedSigners,
          },
          algorithms: { mode: "open" },
        },
        signatures: [signature],
      });

      await expect(
        MajikSLink.fromBundle(compact, envelope.toMJKSIG()),
      ).rejects.toThrow(/envelope-level policy/i);
    });

    it("rejects artifacts with multiple signatures", async () => {
      const other = await MajikSLink.create(
        "https://example.org/security-test",
        keyB,
        "slink-security-user",
        "slink-security-muid",
      );
      const multi = MajikSignatureEnvelopeV2.empty()
        .withSignature(slink.signatureJSON)
        .withSignature(other.signatureJSON)
        .toMJKSIG();
      const parsedMulti = await MajikSignatureEnvelopeV2.fromMJKSIG(
        new Uint8Array(await multi.arrayBuffer()),
      );
      expect(parsedMulti.signatures).toHaveLength(2);
      await expect(MajikSLink.fromBundle(compact, multi)).rejects.toThrow(
        /exactly one signature/i,
      );
    });
  });

  describe("Base64 transport hardening", () => {
    it("round-trips canonical Base64 and rejects invalid or non-canonical encodings", async () => {
      const encoded = slink.serialize();
      expect((await MajikSLink.deserialize(encoded).verify()).valid).toBe(true);

      expect(() => MajikSLink.deserialize("")).toThrow(
        MajikSLinkSerializationError,
      );
      expect(() => MajikSLink.deserialize("not base64!")).toThrow(
        MajikSLinkSerializationError,
      );
      expect(() => MajikSLink.deserialize(encoded + " ")).toThrow(
        MajikSLinkSerializationError,
      );
      expect(() => MajikSLink.deserialize(encoded.replace(/=+$/, ""))).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("rejects invalid UTF-8, deeply nested JSON, and oversized Base64 before hydration", async () => {
      const invalidUtf8 = btoa(String.fromCharCode(0xff));
      expect(() => MajikSLink.deserialize(invalidUtf8)).toThrow(
        MajikSLinkSerializationError,
      );

      const deeplyNested = "[".repeat(24) + "null" + "]".repeat(24);
      const nestedBase64 = btoa(deeplyNested);
      expect(() => MajikSLink.deserialize(nestedBase64)).toThrow(
        MajikSLinkSerializationError,
      );

      const oversized = "A".repeat(Math.ceil(MAX_SLINK_JSON_BYTES / 3) * 4 + 4);
      expect(() => MajikSLink.deserialize(oversized)).toThrow(
        MajikSLinkSerializationError,
      );
    });
  });

  describe("defensive copies and instance immutability", () => {
    it("freezes the public object while preserving controlled status methods", async () => {
      expect(Object.isFrozen(slink)).toBe(true);
      expect(() => {
        (slink as any)._hash = "tampered";
      }).toThrow();

      const pending = slink.markPending();
      expect(pending).toBe(slink);
      expect(slink.status).toBe("pending");
      expect((await slink.verify()).valid).toBe(true);
    });

    it("returns defensive copies of signature and JSON snapshots", async () => {
      const exposedSignature = slink.signature;
      expect(exposedSignature).not.toBe(slink.signature);
      const exposedJSON = slink.signatureJSON as any;
      exposedJSON.contentType = "application/x-attacker";
      exposedJSON.signerEdPublicKey = "changed";
      expect(slink.signatureJSON.contentType).toBe("majik-slink/url");

      const full = slink.toJSON() as any;
      full.signature.contentType = "application/x-mutated";
      full.url = "https://attacker.example";
      expect(slink.signatureJSON.contentType).toBe("majik-slink/url");
      expect(slink.url).toContain("github.com");

      const compactCopy = slink.toCompact() as any;
      compactCopy.path = "/tampered";
      expect(slink.path).not.toBe("/tampered");
    });

    it("can require MUID-authenticated public keys for a verified transition", async () => {
      const matchingKeys = MajikSignature.publicKeysFromMajikKey(key);
      const mismatchedKeys = MajikSignature.publicKeysFromMajikKey(keyB);
      const created = await MajikSLink.create(
        "https://example.com/trusted-transition",
        key,
        "slink-security-user",
        "slink-security-muid",
      );

      await expect(created.markVerified(mismatchedKeys)).rejects.toThrow(
        /signature and canonical hash/i,
      );
      await created.markVerified(matchingKeys);
      expect(created.status).toBe("verified");
      expect(created.verifiedAt).toBeInstanceOf(Date);
    });

    it("copies input and returned Date values", async () => {
      const suppliedDate = new Date("2026-12-02T00:00:00.000Z");
      const created = await MajikSLink.create(
        "https://example.net/date-copy",
        key,
        "slink-security-user",
        "slink-security-muid",
        { timestamp: suppliedDate },
      );
      suppliedDate.setUTCFullYear(2001);
      expect(created.timestamp.toISOString()).toBe("2026-12-02T00:00:00.000Z");

      const exposedTimestamp = created.timestamp;
      exposedTimestamp.setUTCFullYear(2002);
      expect(created.timestamp.toISOString()).toBe("2026-12-02T00:00:00.000Z");

      await created.markVerified();
      const exposedVerifiedAt = created.verifiedAt!;
      exposedVerifiedAt.setUTCFullYear(2003);
      expect(created.verifiedAt!.getUTCFullYear()).not.toBe(2003);
    });

    it("returns independent bundle and compact snapshots on each call", () => {
      const first = slink.toBundle();
      (first.compact as any).id = "mutated";
      const second = slink.toBundle();
      expect(second.compact.id).toBe(slink.id);
      expect(second.mjksig.size).toBeGreaterThan(0);
    });
  });
});
