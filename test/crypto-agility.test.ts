import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "@majikah/majik-key";
import {
  MajikSignatureEnvelopeV2,
  base64ToBytes,
  bytesToBase64,
} from "@majikah/majik-signature";
import {
  DEFAULT_SLINK_SIGNATURE_ALGORITHMS,
  MajikSLink,
  MajikSLinkSigningError,
  MajikSLinkValidationError,
} from "../src/index.js";

const TEST_URL = "https://example.com/identity/profile";
const USER_ID = "crypto-agility-user";
const MUID = "muid-crypto-agility";

describe("MajikSLink crypto-agile signing profiles", () => {
  let key: MajikKey;

  beforeAll(async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    key = await MajikKey.create(
      mnemonic,
      "crypto-agility-test-passphrase",
      "SLink Crypto Agility Test",
      {
        keys: [
          KeyId.ML_DSA_65,
          KeyId.SLH_DSA_SHAKE_128F,
          KeyId.FALCON_512,
        ],
      },
    );
  });

  it("keeps the exported hybrid profile fixed and uses it by default", async () => {
    expect(DEFAULT_SLINK_SIGNATURE_ALGORITHMS).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);

    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID);

    expect(slink.algorithms).toEqual(DEFAULT_SLINK_SIGNATURE_ALGORITHMS);
    expect(slink.signature.algorithms).toEqual(DEFAULT_SLINK_SIGNATURE_ALGORITHMS);
    expect(slink.signerId).toBe(key.fingerprint);
    expect((await slink.verify()).valid).toBe(true);
  });

  it("signs and verifies a caller-selected stable ML-DSA profile exactly", async () => {
    const algorithms = [KeyId.ML_DSA_65] as const;
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
      algorithms,
    });

    expect(slink.algorithms).toEqual(algorithms);
    expect((await slink.verify(undefined, { requiredAlgorithms: algorithms })).valid)
      .toBe(true);

    const mismatchedPolicy = await slink.verify(undefined, {
      requiredAlgorithms: [KeyId.ML_DSA_87],
    });
    expect(mismatchedPolicy.valid).toBe(false);
    expect(mismatchedPolicy.reason).toContain("required policy");
  });

  it("supports a registered stable SLH-DSA profile", async () => {
    const algorithms = [KeyId.SLH_DSA_SHAKE_128F] as const;
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
      algorithms,
    });

    expect(slink.algorithms).toEqual(algorithms);
    expect((await slink.verify(undefined, { requiredAlgorithms: algorithms })).valid)
      .toBe(true);
  });

  it("allows explicitly selected experimental Falcon profiles", async () => {
    const algorithms = [KeyId.FALCON_512] as const;
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
      algorithms,
    });

    expect(slink.algorithms).toEqual(algorithms);
    expect((await slink.verify(undefined, { requiredAlgorithms: algorithms })).valid)
      .toBe(true);
  });

  it.each([
    ["unknown", "pq:unknown-signature"],
    ["duplicate", [KeyId.ED25519, KeyId.ED25519]],
    ["KEM", [KeyId.ML_KEM_768]],
    ["key-agreement", [KeyId.X25519]],
    ["wallet", [KeyId.BTC]],
    ["reserved", [KeyId.FN_DSA_512]],
    ["unsupported", [KeyId.LMS]],
  ])("rejects %s algorithms", async (_name, requested) => {
    await expect(
      MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
        algorithms: (Array.isArray(requested) ? requested : [requested]) as KeyId[],
      }),
    ).rejects.toBeInstanceOf(MajikSLinkValidationError);
  });

  it("rejects a valid profile when the MajikKey lacks its selected key", async () => {
    await expect(
      MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
        algorithms: [KeyId.ML_DSA_44],
      }),
    ).rejects.toBeInstanceOf(MajikSLinkSigningError);
  });

  it("rejects an empty profile rather than falling back to the default", async () => {
    await expect(
      MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
        algorithms: [],
      }),
    ).rejects.toBeInstanceOf(MajikSLinkValidationError);
  });

  it("round-trips default and alternate profiles through JSON, Base64, and detached CBOR", async () => {
    const profiles: readonly (readonly KeyId[])[] = [
      DEFAULT_SLINK_SIGNATURE_ALGORITHMS,
      [KeyId.ML_DSA_65],
      [KeyId.SLH_DSA_SHAKE_128F],
      [KeyId.FALCON_512],
    ];
    let expectedHash: string | undefined;
    let expectedCode: string | undefined;

    for (const algorithms of profiles) {
      const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
        algorithms,
      });

      if (expectedHash === undefined) {
        expectedHash = slink.hash;
        expectedCode = slink.vCode;
      } else {
        expect(slink.hash).toBe(expectedHash);
        expect(slink.vCode).toBe(expectedCode);
      }

      const restoredRecords = [
        MajikSLink.fromJSON(slink.toJSON()),
        MajikSLink.deserialize(slink.serialize()),
        await MajikSLink.fromBundle(slink.toBundle()),
      ];

      for (const restored of restoredRecords) {
        expect(restored.algorithms).toEqual(algorithms);
        expect(restored.signerId).toBe(slink.signerId);
        expect(restored.hash).toBe(slink.hash);
        expect(restored.vCode).toBe(slink.vCode);
        expect(
          (await restored.verify(undefined, { requiredAlgorithms: algorithms })).valid,
        ).toBe(true);
      }
    }
  });

  it("rejects same-size algorithm-ID substitution at cryptographic verification", async () => {
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
      algorithms: [KeyId.SLH_DSA_SHAKE_128F],
    });
    const substituted = slink.toJSON() as any;
    // SHA2-128f and SHAKE-128f use identical encoded key/signature sizes.
    // Structural validation alone therefore cannot identify this substitution.
    substituted.signature.keys[0].id = KeyId.SLH_DSA_SHA2_128F;
    substituted.signature.signatures[0].alg = KeyId.SLH_DSA_SHA2_128F;

    const restored = MajikSLink.fromJSON(substituted);
    const result = await restored.verify();
    expect(result.valid).toBe(false);
  });

  it.each([
    ["unknown", "pq:unknown-signature"],
    ["KEM", KeyId.ML_KEM_768],
    ["reserved", KeyId.FN_DSA_512],
  ])("rejects a signature record relabelled as a %s KeyId", async (_name, id) => {
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID);
    const substituted = slink.toJSON() as any;
    substituted.signature.keys[1].id = id;
    substituted.signature.signatures[1].alg = id;

    expect(() => MajikSLink.fromJSON(substituted)).toThrow();
  });

  it("rejects duplicate algorithm/key entries in an imported signature record", async () => {
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID);
    const duplicate = slink.toJSON() as any;
    duplicate.signature.keys[1].id = duplicate.signature.keys[0].id;
    duplicate.signature.signatures[1].alg = duplicate.signature.signatures[0].alg;

    expect(() => MajikSLink.fromJSON(duplicate)).toThrow();
  });

  it("rejects a structurally valid but mismatched embedded public key", async () => {
    const slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
      algorithms: [KeyId.SLH_DSA_SHAKE_128F],
    });
    const tampered = slink.toJSON() as any;
    const publicKey = base64ToBytes(tampered.signature.keys[0].publicKey);
    publicKey[0] ^= 0x01;
    tampered.signature.keys[0].publicKey = bytesToBase64(publicKey);

    const restored = MajikSLink.fromJSON(tampered);
    expect((await restored.verify()).valid).toBe(false);

    const artifact = MajikSignatureEnvelopeV2.empty()
      .withSignature(tampered.signature)
      .toMJKSIG();
    await expect(
      MajikSLink.fromBundle(slink.toCompact(), artifact),
    ).rejects.toThrow(/does not verify/i);
  });

});
