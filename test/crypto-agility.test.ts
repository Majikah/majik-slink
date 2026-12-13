import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "@majikah/majik-key";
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
});
