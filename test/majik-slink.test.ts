import { describe, it, expect, beforeAll } from "vitest";
import { MajikSLink } from "../src/majik-slink";
import { MajikKey } from "@majikah/majik-key";
import {
  MajikSignature,
  MajikSignatureEnvelope,
  MajikSignatureEnvelopeV2,
  MajikSignatureRecordV2,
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
      expect(slink.signature).toBeInstanceOf(MajikSignatureRecordV2);
      expect(slink.signatureJSON.signerId).toBe(keyA.fingerprint);
      expect(slink.signatureJSON.keys.map((entry) => entry.id)).toEqual([
        "classic:ed25519",
        "pq:ml-dsa-87",
      ]);
    });

    it("accepts URL objects and stores a normalized detached URL without mutating the caller", async () => {
      const input = new URL("HTTPS://WWW.YOUTUBE.COM:443/watch/?v=abc123#fragment");
      const originalHref = input.href;
      const slink = await MajikSLink.create(
        input,
        keyA,
        dummyUserId,
        dummyMuid,
      );

      expect(slink.url).toBe("https://www.youtube.com/watch/?v=abc123#fragment");
      expect(slink.path).toBe("/watch");
      expect((await slink.verify()).valid).toBe(true);
      expect(input.href).toBe(originalHref);
    });

    it("keeps cleanUrl query-free while signing all query parameters by default", async () => {
      const noisyUrl =
        "https://github.com/majikah/repo/?utm_source=test&ref=123#readme";
      const slink = await MajikSLink.create(
        noisyUrl,
        keyA,
        dummyUserId,
        dummyMuid,
      );
      const changedQuery = await MajikSLink.create(
        "https://github.com/majikah/repo?utm_source=other&ref=123",
        keyA,
        dummyUserId,
        dummyMuid,
      );

      expect(slink.cleanUrl).toBe("https://github.com/majikah/repo");
      expect(slink.path).toBe("/majikah/repo");
      expect(slink.source).toBe("github");
      expect(slink.queryParams).toEqual({ mode: "all" });
      expect(slink.hash).not.toBe(changedQuery.hash);
      expect((await slink.verify()).valid).toBe(true);
    });

    it("supports allowlisting resource identity parameters while excluding tracking noise", async () => {
      const queryParams = { mode: "allowlist", keys: ["v"] } as const;
      const first = await MajikSLink.create(
        "https://www.youtube.com/watch?v=abc123&utm_source=one&ref=home&list=PL1",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const sameVideo = await MajikSLink.create(
        "https://www.youtube.com/watch?ref=elsewhere&v=abc123&utm_campaign=two&list=PL2",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const otherVideo = await MajikSLink.create(
        "https://www.youtube.com/watch?v=xyz789&utm_source=one",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );

      expect(first.queryParams).toEqual({ mode: "allowlist", keys: ["v"] });
      expect(first.hash).toBe(sameVideo.hash);
      expect(first.hash).not.toBe(otherVideo.hash);
      expect((await first.verify()).valid).toBe(true);
    });

    it("supports excluding selected query parameters while signing all remaining entries", async () => {
      const queryParams = { mode: "exclude", keys: ["utm_source", "ref"] } as const;
      const first = await MajikSLink.create(
        "https://www.youtube.com/watch?v=abc123&utm_source=one&list=PL1&ref=home",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const sameResource = await MajikSLink.create(
        "https://www.youtube.com/watch?utm_source=two&v=abc123&ref=elsewhere&list=PL1",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const changedIncludedParameter = await MajikSLink.create(
        "https://www.youtube.com/watch?v=abc123&utm_source=one&list=PL2&ref=home",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );

      expect(first.queryParams).toEqual({
        mode: "exclude",
        keys: ["ref", "utm_source"],
      });
      expect(first.hash).toBe(sameResource.hash);
      expect(first.hash).not.toBe(changedIncludedParameter.hash);
      expect((await first.verify()).valid).toBe(true);
    });

    it("preserves duplicate non-excluded query values and their relative order", async () => {
      const queryParams = { mode: "exclude", keys: ["utm_source"] } as const;
      const first = await MajikSLink.create(
        "https://example.com/watch?id=one&utm_source=x&id=two",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const sameValues = await MajikSLink.create(
        "https://example.com/watch?id=one&id=two&utm_source=y",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const reversedValues = await MajikSLink.create(
        "https://example.com/watch?id=two&id=one&utm_source=x",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );

      expect(first.hash).toBe(sameValues.hash);
      expect(first.hash).not.toBe(reversedValues.hash);
    });

    it("preserves duplicate allowlisted query values and their relative order", async () => {
      const queryParams = { mode: "allowlist", keys: ["v"] } as const;
      const first = await MajikSLink.create(
        "https://example.com/watch?v=one&utm_source=x&v=two",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const sameValues = await MajikSLink.create(
        "https://example.com/watch?utm_source=y&v=one&v=two",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const reversedValues = await MajikSLink.create(
        "https://example.com/watch?v=two&v=one",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );

      expect(first.hash).toBe(sameValues.hash);
      expect(first.hash).not.toBe(reversedValues.hash);
    });

    it("supports excluding every query parameter with the none policy", async () => {
      const queryParams = { mode: "none" } as const;
      const first = await MajikSLink.create(
        "https://example.com/resource?a=1&b=2",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const second = await MajikSLink.create(
        "https://example.com/resource?utm_source=elsewhere&ref=home",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );

      expect(first.hash).toBe(second.hash);
      expect((await first.verify()).valid).toBe(true);
      expect(first.queryParams).toEqual({ mode: "none" });
    });

    it("binds the query policy itself into the canonical signature", async () => {
      const all = await MajikSLink.create(
        "https://example.com/resource",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams: { mode: "all" } },
      );
      const none = await MajikSLink.create(
        "https://example.com/resource",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams: { mode: "none" } },
      );

      expect(all.hash).not.toBe(none.hash);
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

    it("applies the requested query-parameter policy to challenge previews", async () => {
      const challenge1 = await MajikSLink.generateChallenge(
        "https://x.com/profile",
      );
      const challenge2 = await MajikSLink.generateChallenge(
        "https://x.com/profile?tracker=123#top",
      );
      const noParams1 = await MajikSLink.generateChallenge(
        "https://x.com/profile?a=1",
        { mode: "none" },
      );
      const noParams2 = await MajikSLink.generateChallenge(
        "https://x.com/profile?utm_source=other",
        { mode: "none" },
      );
      const allowlisted = await MajikSLink.generateChallenge(
        "https://youtube.com/watch?v=abc&utm_source=one",
        { mode: "allowlist", keys: ["v"] },
      );
      const excluding = await MajikSLink.generateChallenge(
        "https://youtube.com/watch?v=abc&utm_source=one&list=PL1",
        { mode: "exclude", keys: ["utm_source"] },
      );
      const excludingNoiseOnly = await MajikSLink.generateChallenge(
        "https://youtube.com/watch?utm_source=two&v=abc&list=PL1",
        { mode: "exclude", keys: ["utm_source"] },
      );

      expect(challenge1?.hash).not.toBe(challenge2?.hash);
      expect(noParams1?.hash).toBe(noParams2?.hash);
      expect(allowlisted?.urlInfo.canonical).toContain('"mode":"allowlist"');
      expect(allowlisted?.queryParams).toEqual({ mode: "allowlist", keys: ["v"] });
      expect(excluding?.hash).toBe(excludingNoiseOnly?.hash);
      expect(excluding?.queryParams).toEqual({
        mode: "exclude",
        keys: ["utm_source"],
      });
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

    it("should verify standalone using public keys embedded in the full signature", async () => {
      const result = await slink.verify();
      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);
    });

    it("should also verify against externally supplied authenticated public keys", async () => {
      const result = await slink.verify(publicKeysA);
      expect(result.valid).toBe(true);
      expect(result.signerId).toBe(keyA.fingerprint);
    });

    it("should fail when externally supplied public keys do not match the signer", async () => {
      const result = await slink.verify(publicKeysB);
      expect(result.valid).toBe(false);
    });

    it("should allow static standalone verification of a full JSON representation", async () => {
      const result = await MajikSLink.verifySignature(slink.toJSON());
      expect(result.valid).toBe(true);
    });

    it("should verify a full JSON representation against supplied trusted keys", async () => {
      const result = await MajikSLink.verifySignature(slink.toJSON(), publicKeysA);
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
      await slink.markVerified();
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

    it("should round-trip full JSON with a real MajikSignature instance", async () => {
      const json = slink.toJSON();
      expect(typeof json).toBe("object");
      expect(json.signature.signerId).toBe(keyA.fingerprint);
      expect(json.signature.keys.map((entry) => entry.id)).toEqual([
        "classic:ed25519",
        "pq:ml-dsa-87",
      ]);

      const hydrated = MajikSLink.fromJSON(json);
      expect(hydrated).toBeInstanceOf(MajikSLink);
      expect(hydrated.signature).toBeInstanceOf(MajikSignatureRecordV2);
      expect(hydrated.id).toBe(slink.id);
      expect(hydrated.hash).toBe(slink.hash);
      expect((await hydrated.verify()).valid).toBe(true);
    });

    it("migrates legacy V1 JSON and detached artifacts without re-signing", async () => {
      const preview = await MajikSLink.generateChallenge(slink.url, slink.queryParams);
      if (!preview) throw new Error("Expected a valid SLink challenge preview");
      const legacySignature = await MajikSignature.v1.sign(
        preview.urlInfo.canonical,
        keyA,
        {
          contentType: "majik-slink/url",
          timestamp: slink.timestamp.toISOString(),
        },
      );
      const legacyJson = {
        ...slink.toJSON(),
        signature: legacySignature.toJSON(),
      };

      const fromLegacyJson = MajikSLink.fromJSON(legacyJson);
      expect(fromLegacyJson.signature.version).toBe(2);
      expect(fromLegacyJson.signature.payloadVersion).toBe(1);
      expect((await fromLegacyJson.verify()).valid).toBe(true);

      const legacyArtifact = MajikSignatureEnvelope.empty()
        .withSignature(legacySignature.toJSON())
        .toMJKSIG();
      const fromLegacyBundle = await MajikSLink.fromBundle(
        slink.toCompact(),
        legacyArtifact,
      );
      expect(fromLegacyBundle.signature.version).toBe(2);
      expect(fromLegacyBundle.signature.payloadVersion).toBe(1);
      expect((await fromLegacyBundle.verify()).valid).toBe(true);
    });

    it("should produce a metadata-only database projection", async () => {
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
      expect(hydrated.signature).toBeInstanceOf(MajikSignatureRecordV2);
      expect(hydrated.id).toBe(slink.id);
      expect((await hydrated.verify()).valid).toBe(true);
    });

    it("preserves normalized query policy through full JSON and detached bundle round-trips", async () => {
      const created = await MajikSLink.create(
        "https://youtube.com/watch?v=abc123&utm_source=test",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams: { mode: "allowlist", keys: ["v", "id", "v"] } },
      );

      expect(created.queryParams).toEqual({
        mode: "allowlist",
        keys: ["id", "v"],
      });

      const fromJson = MajikSLink.fromJSON(created.toJSON());
      expect(fromJson.queryParams).toEqual(created.queryParams);
      expect((await fromJson.verify()).valid).toBe(true);

      const fromBundle = await MajikSLink.fromBundle(created.toBundle());
      expect(fromBundle.queryParams).toEqual(created.queryParams);
      expect(fromBundle.hash).toBe(created.hash);
      expect((await fromBundle.verify()).valid).toBe(true);
    });

    it("preserves an exclusion policy through full JSON and detached bundle round-trips", async () => {
      const created = await MajikSLink.create(
        "https://example.com/resource?id=123&utm_source=campaign&ref=homepage",
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams: { mode: "exclude", keys: ["utm_source", "ref"] } },
      );

      expect(created.queryParams).toEqual({
        mode: "exclude",
        keys: ["ref", "utm_source"],
      });

      const fromJson = MajikSLink.fromJSON(created.toJSON());
      expect(fromJson.queryParams).toEqual(created.queryParams);
      expect((await fromJson.verify()).valid).toBe(true);

      const fromBundle = await MajikSLink.fromBundle(created.toBundle());
      expect(fromBundle.queryParams).toEqual(created.queryParams);
      expect(fromBundle.hash).toBe(created.hash);
      expect((await fromBundle.verify()).valid).toBe(true);
    });

    it("should accept Blob/FileLike input alongside compact JSON", async () => {
      const bundle = slink.toBundle();
      const blob = new Blob([await bundle.mjksig.arrayBuffer()], {
        type: "application/vnd.majikah.mjksig",
      });
      const hydrated = await MajikSLink.fromBundle(bundle.compact, blob);

      expect(hydrated.id).toBe(slink.id);
      expect((await hydrated.verify()).valid).toBe(true);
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
      const multiSignature = MajikSignatureEnvelopeV2.empty()
        .withSignature(slink.signature.toJSON())
        .withSignature(other.signature.toJSON())
        .toMJKSIG();
      const parsedMulti = await MajikSignatureEnvelopeV2.fromMJKSIG(
        new Uint8Array(await multiSignature.arrayBuffer()),
      );
      expect(parsedMulti.signatures).toHaveLength(2);

      await expect(
        MajikSLink.fromBundle(slink.toCompact(), multiSignature),
      ).rejects.toThrow(/exactly one signature/i);
    });

    it("should round-trip through the full-JSON Base64 transport", async () => {
      const base64 = slink.serialize();
      expect(typeof base64).toBe("string");

      const hydrated = MajikSLink.deserialize(base64);
      expect(hydrated.domain).toBe(slink.domain);
      expect(hydrated.vCode).toBe(slink.vCode);
      expect(hydrated.signature).toBeInstanceOf(MajikSignatureRecordV2);
      expect((await hydrated.verify()).valid).toBe(true);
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

    it("should throw a Serialization Error for an invalid claim_type", async () => {
      const json = slink.toJSON();
      (json as any).claim_type = "invalid_claim";
      expect(() => MajikSLink.fromJSON(json)).toThrow(
        MajikSLinkSerializationError,
      );
    });

    it("should reject compact-signature JSON in the full JSON parser", async () => {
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

    it("should split the hash into correct OTP-style code chunks (.codeChunks)", async () => {
      const chunks = slink.codeChunks;
      expect(chunks.length).toBe(CODE_HEX_LENGTH / 4); // Should have 8 chunks of 4 characters each
      expect(chunks.join("")).toBe(slink.hash.slice(0, CODE_HEX_LENGTH));
    });

    it("should correctly format DNS TXT record payloads", async () => {
      expect(slink.dnsRecordName).toBe("_majik-challenge.youtube.com");
      expect(slink.dnsRecordValue).toBe(`majik-slink-verify=${slink.vCode}`);
    });

    it("compares resources using the resolved signed query policy", async () => {
      const noisyUrl =
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ&utm_source=tracking#comments";
      const queryParams = { mode: "allowlist", keys: ["v"] } as const;
      const allowlisted = await MajikSLink.create(
        standardUrl,
        keyA,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const sameVideo = await MajikSLink.create(
        noisyUrl,
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );
      const otherVideo = await MajikSLink.create(
        "https://www.youtube.com/watch?v=another-video&utm_source=tracking",
        keyB,
        dummyUserId,
        dummyMuid,
        { queryParams },
      );

      expect(slink.isSameResource(noisyUrl)).toBe(false);
      expect(allowlisted.isSameResource(noisyUrl)).toBe(true);
      expect(allowlisted.isSameResource(sameVideo)).toBe(true);
      expect(allowlisted.isSameResource(otherVideo)).toBe(false);
      expect(allowlisted.isSameResource("https://different.com")).toBe(false);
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
