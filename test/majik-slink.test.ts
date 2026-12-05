import { describe, it, expect, beforeAll } from "vitest";
import { MajikSLink } from "../src/majik-slink";
import { MajikKey } from "@majikah/majik-key";
import {
  MajikSignature,
  MajikSignatureEnvelope,
} from "@majikah/majik-signature";

import { getTestKey } from "./helpers/crypto";
import {
  MajikSLinkSerializationError,
  MajikSLinkValidationError,
} from "../src/core/errors";
import { CODE_HEX_LENGTH, CODE_PREFIX } from "../src/core/constants";

// ─── TEST SUITE ──────────────────────────────────────────────────────────────

describe("MajikSLink Class Unit Tests", () => {
  // ── SHARED KEY POOL ─────────────────────────────────────────────────────
  //
  // Created ONCE, in parallel, at the top of the suite to optimise test run
  // times, matching the strategy used in majik-signature.test.ts.
  let keyA: MajikKey;
  let keyB: MajikKey;

  const dummyUserId = "user_abc123";
  const dummyMuid = "muid_xyz987";
  const standardUrl = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";

  beforeAll(async () => {
    console.log(
      "[majik-slink] Generating shared key pool (2 keys, parallel)...",
    );
    [keyA, keyB] = await Promise.all([getTestKey(), getTestKey()]);
    console.log("[majik-slink] Shared key pool ready.");
  }, 120000);

  // ── INITIALISATION & CREATION TESTS ─────────────────────────────────────

  describe("Creation (.create)", () => {
    it("should successfully create and sign an SLink with a standard valid URL", async () => {
      const slink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );

      expect(slink).toBeInstanceOf(MajikSLink);
      expect(slink.version).toBe(2);
      expect(slink.userId).toBe(dummyUserId);
      expect(slink.muid).toBe(dummyMuid);

      // Verification Defaults
      expect(slink.claimType).toBe("ownership");
      expect(slink.verificationMethod).toBe("dns_txt");
      expect(slink.status).toBe("unverified");
      expect(slink.isVerified).toBe(false);

      // URL parts
      expect(slink.domain).toBe("youtube.com");
      expect(slink.sld).toBe("youtube");
      expect(slink.tld).toBe("com");
      expect(slink.subdomain).toBe("www");
      expect(slink.path).toBe("/watch");
      expect(slink.cleanUrl).toBe("https://www.youtube.com/watch");
      expect(slink.source).toBe("youtube");

      // Crypto payload
      expect(slink.hash).toBeDefined();
      expect(slink.vCode.startsWith(CODE_PREFIX)).toBe(true);
      expect(slink.signature).toBeInstanceOf(MajikSignature);
      expect(slink.signatureJSON.signerId).toBe(keyA.fingerprint);
      expect(slink.signatureJSON.signerEdPublicKey).toBeDefined();
      expect(slink.signatureJSON.signerMlDsaPublicKey).toBeDefined();
    });

    it("should strip query parameters, fragments, and trailing slashes for the canonical cleanUrl", async () => {
      const noisyUrl =
        "https://github.com/majikah/repo/?utm_source=test&ref=123#readme";
      const slink = await MajikSLink.create(
        noisyUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );

      expect(slink.cleanUrl).toBe("https://github.com/majikah/repo");
      expect(slink.path).toBe("/majikah/repo");
      expect(slink.source).toBe("github");
    });

    it("should set appropriate default verification methods for different claim types", async () => {
      const attrSlink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
        {
          claimType: "attribution",
        },
      );
      expect(attrSlink.claimType).toBe("attribution");
      expect(attrSlink.verificationMethod).toBe("page_content");

      const refSlink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
        {
          claimType: "reference",
        },
      );
      expect(refSlink.claimType).toBe("reference");
      expect(refSlink.verificationMethod).toBeNull();
    });

    it("should explicitly reject malformed or non-HTTP URLs", async () => {
      await expect(
        MajikSLink.create("not-a-url", keyA, dummyUserId, dummyMuid),
      ).rejects.toThrow(MajikSLinkValidationError);
      await expect(
        MajikSLink.create("ftp://example.com", keyA, dummyUserId, dummyMuid),
      ).rejects.toThrow(MajikSLinkValidationError);
    });

    it("should reject empty strings for required parameters", async () => {
      await expect(
        MajikSLink.create(standardUrl, keyA, "", dummyMuid),
      ).rejects.toThrow(/userId.*must be a non-empty string/);
    });
  });

  // ── CHALLENGE GENERATION TESTS ──────────────────────────────────────────

  describe("Challenge Generation (.generateChallenge)", () => {
    it("should generate a valid challenge payload for a well-formed URL without signing", async () => {
      const challenge = await MajikSLink.generateChallenge(standardUrl);

      expect(challenge).not.toBeNull();
      expect(challenge?.v_code).toMatch(/^majik-slink:/);
      expect(challenge?.cleanUrl).toBe("https://www.youtube.com/watch");
      expect(challenge?.hash.length).toBe(64);
      expect(challenge?.urlInfo.domain).toBe("youtube.com");
    });

    it("should return null gracefully instead of throwing for an invalid URL", async () => {
      const challenge =
        await MajikSLink.generateChallenge("invalid-url-string");
      expect(challenge).toBeNull();
    });

    it("should generate identical v_codes for URLs that resolve to the same canonical resource", async () => {
      const challenge1 = await MajikSLink.generateChallenge(
        "https://x.com/profile",
      );
      const challenge2 = await MajikSLink.generateChallenge(
        "https://x.com/profile?tracker=123#top",
      );

      expect(challenge1?.v_code).toBe(challenge2?.v_code);
      expect(challenge1?.hash).toBe(challenge2?.hash);
    });
  });

  // ── VERIFICATION TESTS ──────────────────────────────────────────────────

  describe("Cryptographic Verification (.verify & .verifySignature)", () => {
    let slink: MajikSLink;
    let publicKeysA: any;
    let publicKeysB: any;

    beforeAll(async () => {
      slink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );
      publicKeysA = MajikSignature.publicKeysFromMajikKey(keyA);
      publicKeysB = MajikSignature.publicKeysFromMajikKey(keyB);
    });

    it("should verify standalone using public keys embedded in the full signature", () => {
      const result = slink.verify();
      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);
    });

    it("should also verify against externally supplied authenticated public keys", () => {
      const result = slink.verify(publicKeysA);
      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);
    });

    it("should fail when externally supplied public keys do not match the signer", () => {
      const result = slink.verify(publicKeysB);
      expect(result.valid).toBe(false);
    });

    it("should allow static standalone verification of a full JSON representation", () => {
      const result = MajikSLink.verifySignature(slink.toJSON());
      expect(result.valid).toBe(true);
    });

    it("should verify a full JSON representation against supplied trusted keys", () => {
      const result = MajikSLink.verifySignature(slink.toJSON(), publicKeysA);
      expect(result.valid).toBe(true);
    });
  });

  // ── STATE MUTATION TESTS ────────────────────────────────────────────────

  describe("Status Mutations", () => {
    it("should mutate status states properly via marking functions", async () => {
      const slink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );
      expect(slink.status).toBe("unverified");
      expect(slink.isVerified).toBe(false);

      slink.markPending();
      expect(slink.status).toBe("pending");

      slink.markFailed();
      expect(slink.status).toBe("failed");

      slink.markSignatureInvalid();
      expect(slink.status).toBe("sig_invalid");

      slink.markVerified();
      expect(slink.status).toBe("verified");
      expect(slink.isVerified).toBe(true);
      expect(slink.verifiedAt).toBeInstanceOf(Date);
    });
  });

  // ── SERIALISATION TESTS ─────────────────────────────────────────────────

  describe("Serialization & Deserialization", () => {
    let slink: MajikSLink;

    beforeAll(async () => {
      slink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );
    });

    it("should round-trip full JSON with a real MajikSignature instance", () => {
      const json = slink.toJSON();
      expect(typeof json).toBe("object");
      expect(json.signature.signerId).toBe(keyA.fingerprint);
      expect(json.signature.signerEdPublicKey).toBeDefined();

      const hydrated = MajikSLink.fromJSON(json);
      expect(hydrated).toBeInstanceOf(MajikSLink);
      expect(hydrated.signature).toBeInstanceOf(MajikSignature);
      expect(hydrated.id).toBe(slink.id);
      expect(hydrated.hash).toBe(slink.hash);
      expect(hydrated.verify().valid).toBe(true);
    });

    it("should produce a metadata-only database projection", () => {
      const compact = slink.toCompact();
      expect(compact.id).toBe(slink.id);
      expect(compact.hash).toBe(slink.hash);
      expect(compact).not.toHaveProperty("signature");
    });

    it("should round-trip the detached MJKSIG bundle", async () => {
      const bundle = slink.toBundle();
      expect(bundle.version).toBe(1);
      expect(bundle.compact).not.toHaveProperty("signature");
      expect(bundle.mjksig).toBeInstanceOf(Blob);
      expect(bundle.mjksig.type).toBe("application/vnd.majikah.mjksig");

      const hydrated = await MajikSLink.fromBundle(bundle);
      expect(hydrated).toBeInstanceOf(MajikSLink);
      expect(hydrated.signature).toBeInstanceOf(MajikSignature);
      expect(hydrated.id).toBe(slink.id);
      expect(hydrated.verify().valid).toBe(true);
    });

    it("should accept Blob/FileLike input alongside compact JSON", async () => {
      const bundle = slink.toBundle();
      const blob = new Blob([await bundle.mjksig.arrayBuffer()], {
        type: "application/vnd.majikah.mjksig",
      });
      const hydrated = await MajikSLink.fromBundle(bundle.compact, blob);

      expect(hydrated.id).toBe(slink.id);
      expect(hydrated.verify().valid).toBe(true);
    });

    it("should reject a detached signature that does not match compact metadata", async () => {
      const bundle = slink.toBundle();
      const mismatchedCompact = {
        ...bundle.compact,
        path: "/tampered",
      };

      await expect(
        MajikSLink.fromBundle(mismatchedCompact, bundle.mjksig),
      ).rejects.toThrow(MajikSLinkSerializationError);
    });

    it("should reject an envelope containing more than one signature", async () => {
      const other = await MajikSLink.create(
        "https://example.com/other",
        keyB,
        dummyUserId,
        dummyMuid,
      );
      const multiSignature = MajikSignatureEnvelope.empty()
        .withSignature(slink.signature.toJSON())
        .withSignature(other.signature.toJSON())
        .toMJKSIG();
      const parsedMulti = await MajikSignatureEnvelope.fromMJKSIG(
        new Uint8Array(await multiSignature.arrayBuffer()),
      );
      expect(parsedMulti.signatures).toHaveLength(2);

      await expect(
        MajikSLink.fromBundle(slink.toCompact(), multiSignature),
      ).rejects.toThrow(/exactly one signature/i);
    });

    it("should round-trip through the full-JSON Base64 transport", () => {
      const base64 = slink.serialize();
      expect(typeof base64).toBe("string");

      const hydrated = MajikSLink.deserialize(base64);
      expect(hydrated.domain).toBe(slink.domain);
      expect(hydrated.vCode).toBe(slink.vCode);
      expect(hydrated.signature).toBeInstanceOf(MajikSignature);
      expect(hydrated.verify().valid).toBe(true);
    });

    it("should reject malformed JSON missing required fields", () => {
      const badJson = { version: 1, id: "incomplete" };
      expect(() => MajikSLink.fromJSON(badJson)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("should reject unsupported SLink record versions", () => {
      const json = slink.toJSON();
      (json as any).version = 1;

      expect(() => MajikSLink.fromJSON(json)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("should throw a Serialization Error for an invalid claim_type", () => {
      const json = slink.toJSON();
      (json as any).claim_type = "invalid_claim";
      expect(() => MajikSLink.fromJSON(json)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("should reject compact-signature JSON in the full JSON parser", () => {
      const json = slink.toJSON() as any;
      json.signature = slink.signature.toCompact();
      expect(() => MajikSLink.fromJSON(json)).toThrow(
        MajikSLinkSerializationError,
      );
    });
  });

  // ── UTILITIES & GETTERS ─────────────────────────────────────────────────

  describe("Getters and Utility Operations", () => {
    let slink: MajikSLink;

    beforeAll(async () => {
      slink = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );
    });

    it("should split the hash into correct OTP-style code chunks (.codeChunks)", () => {
      const chunks = slink.codeChunks;
      expect(chunks.length).toBe(CODE_HEX_LENGTH / 4); // Should have 8 chunks of 4 characters each
      expect(chunks.join("")).toBe(slink.hash.slice(0, CODE_HEX_LENGTH));
    });

    it("should correctly format DNS TXT record payloads", () => {
      expect(slink.dnsRecordName).toBe("_majik-challenge.youtube.com");
      expect(slink.dnsRecordValue).toBe(`majik-slink-verify=${slink.vCode}`);
    });

    it("should identify when comparing to the same resource (.isSameResource)", async () => {
      const noisyUrl = `${standardUrl}?tracked=true#comments`;

      // String comparison
      expect(slink.isSameResource(noisyUrl)).toBe(true);
      expect(slink.isSameResource("https://different.com")).toBe(false);

      // Object comparison
      const identicalSLink = await MajikSLink.create(
        noisyUrl,
        keyB,
        dummyUserId,
        dummyMuid,
      );
      expect(slink.isSameResource(identicalSLink)).toBe(true);
    });

    it("should return null for isSameResource if provided a malformed string URL", () => {
      expect(slink.isSameResource("invalid-url")).toBeNull();
    });

    it("should safely produce a human-readable summary string (.toSummary)", () => {
      const summary = slink.toSummary();
      expect(typeof summary).toBe("string");
      expect(summary).toContain(`MajikSLink v2`);
      expect(summary).toContain(`id:`);
      expect(summary).toContain(`claim:    ownership (dns_txt)`);
      expect(summary).toContain(`source:   youtube`);
    });
  });
});
