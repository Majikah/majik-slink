import { beforeAll, describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import type { MajikKey } from "@majikah/majik-key";
import { MajikSLink } from "../src/majik-slink.js";
import { MAX_SLINK_QUERY_PARAM_ENTRIES } from "../src/core/constants.js";
import { MajikSLinkValidationError } from "../src/core/errors.js";
import { getTestKey } from "./helpers/crypto.js";

const USER_ID = "slink-adversarial-user";
const MUID = "slink-adversarial-muid";
const TEST_URL = "https://example.com/security?resource=original";

function cloneRecord(value: ReturnType<MajikSLink["toJSON"]>) {
  return JSON.parse(JSON.stringify(value)) as ReturnType<MajikSLink["toJSON"]>;
}

function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return state / 0x1_0000_0000;
  };
}

describe("MajikSLink final adversarial security pass", () => {
  let key: MajikKey;
  let slink: MajikSLink;

  beforeAll(async () => {
    key = await getTestKey();
    slink = await MajikSLink.create(TEST_URL, key, USER_ID, MUID);
  }, 120_000);

  describe("public API data boundaries", () => {
    it("rejects accessor-backed create options without invoking attacker getters", async () => {
      let getterCalled = false;
      const options = {};
      Object.defineProperty(options, "id", {
        enumerable: true,
        get() {
          getterCalled = true;
          return "attacker-selected-id";
        },
      });

      await expect(
        MajikSLink.create(TEST_URL, key, USER_ID, MUID, options as never),
      ).rejects.toThrow(/data property|plain object/i);
      expect(getterCalled).toBe(false);
    });

    it("rejects accessor-backed verification options without invoking getters", async () => {
      let getterCalled = false;
      const options = {};
      Object.defineProperty(options, "requiredAlgorithms", {
        enumerable: true,
        get() {
          getterCalled = true;
          return [KeyId.ED25519];
        },
      });

      await expect(slink.verify(undefined, options as never)).rejects.toThrow(
        /data property|plain object/i,
      );
      expect(getterCalled).toBe(false);
    });

    it("rejects accessor-backed expected-signer keys before reading them", async () => {
      let getterCalled = false;
      const signer = { signerId: slink.signerId };
      Object.defineProperty(signer, "keys", {
        enumerable: true,
        get() {
          getterCalled = true;
          return slink.signatureJSON.keys;
        },
      });

      await expect(slink.verify(signer as never)).rejects.toThrow(
        /data property|plain object/i,
      );
      expect(getterCalled).toBe(false);
    });

    it("rejects forged MajikKey prototypes instead of accepting duck-typed key objects", async () => {
      const forged = Object.create(Object.getPrototypeOf(key));
      await expect(
        MajikSLink.create(TEST_URL, forged as MajikKey, USER_ID, MUID),
      ).rejects.toBeInstanceOf(MajikSLinkValidationError);
    });

    it("uses the native URL href slot instead of a caller-defined own getter", async () => {
      let getterCalled = false;
      const input = new URL(TEST_URL);
      Object.defineProperty(input, "href", {
        configurable: true,
        get() {
          getterCalled = true;
          throw new Error("attacker-controlled URL getter");
        },
      });

      const created = await MajikSLink.create(input, key, USER_ID, MUID);
      expect(created.url).toBe(TEST_URL);
      expect(getterCalled).toBe(false);
    });

    it("rejects forged MajikSLink prototypes at object-to-object comparison boundaries", () => {
      const forged = Object.create(MajikSLink.prototype);
      expect(() => slink.isSameResource(forged as MajikSLink))
        .toThrow(MajikSLinkValidationError);
      expect(() => MajikSLink.verifySignature(forged as MajikSLink))
        .toThrow();
    });

    it("rejects undeclared create options rather than silently ignoring them", async () => {
      await expect(
        MajikSLink.create(TEST_URL, key, USER_ID, MUID, {
          id: "valid-id",
          allowUntrustedSigner: true,
        } as never),
      ).rejects.toThrow(/unsupported field/i);
    });
  });

  describe("bounded URL parsing", () => {
    it("rejects query collections above the explicit entry ceiling", async () => {
      const query = Array.from(
        { length: MAX_SLINK_QUERY_PARAM_ENTRIES + 1 },
        (_, index) => "k" + index + "=v",
      ).join("&");
      await expect(
        MajikSLink.create("https://example.com/security?" + query, key, USER_ID, MUID),
      ).rejects.toThrow(/query-entry count/i);
    });

    it("rejects control characters after percent-decoding query names and values", async () => {
      await expect(
        MajikSLink.create(
          "https://example.com/security?name=%0d%0aInjected%3Avalue",
          key,
          USER_ID,
          MUID,
        ),
      ).rejects.toThrow(/control characters/i);
      expect(
        await MajikSLink.generateChallenge(
          "https://example.com/security?name=%00value",
        ),
      ).toBeNull();
    });
  });

  describe("detached byte-source snapshotting", () => {
    it("uses native typed-array accessors and snapshots caller bytes before parsing", async () => {
      const artifact = slink.toBundle().mjksig;
      const bytes = new Uint8Array(await artifact.arrayBuffer());
      let getterCalled = false;
      Object.defineProperty(bytes, "byteLength", {
        configurable: true,
        get() {
          getterCalled = true;
          return Number.MAX_SAFE_INTEGER;
        },
      });
      Object.defineProperty(bytes, "buffer", {
        configurable: true,
        get() {
          getterCalled = true;
          throw new Error("attacker-controlled buffer getter");
        },
      });

      const restored = await MajikSLink.fromBundle(slink.toCompact(), bytes);
      expect(getterCalled).toBe(false);
      expect((await restored.verify()).valid).toBe(true);
    });
  });

  describe("prototype pollution and unsigned verification state", () => {
    it("rejects ordinary JSON ingress while Object.prototype is polluted", () => {
      const property = "__slinkSecurityProbe__";
      Object.defineProperty(Object.prototype, property, {
        configurable: true,
        enumerable: false,
        writable: true,
        value: "polluted",
      });

      try {
        expect(() => MajikSLink.fromJSON(slink.toJSON())).toThrow(
          /Object.prototype is polluted/i,
        );
      } finally {
        Reflect.deleteProperty(Object.prototype, property);
      }
    });

    it("downgrades a forged persisted verified status on full JSON hydration", async () => {
      const forged = cloneRecord(slink.toJSON());
      forged.status = "verified";
      forged.verified_at = forged.timestamp;

      const restored = MajikSLink.fromJSON(forged);
      expect((await restored.verify()).valid).toBe(true);
      expect(restored.status).toBe("unverified");
      expect(restored.verifiedAt).toBeNull();
      expect(restored.isVerified).toBe(false);
    });

    it("downgrades persisted verified status when reconstructing a detached bundle", async () => {
      const compact = slink.toCompact();
      compact.status = "verified";
      compact.verified_at = compact.timestamp;

      const restored = await MajikSLink.fromBundle(compact, slink.toBundle().mjksig);
      expect((await restored.verify()).valid).toBe(true);
      expect(restored.status).toBe("unverified");
      expect(restored.verifiedAt).toBeNull();
      expect(restored.isVerified).toBe(false);
    });

    it("clears stale verified timestamps when transitioning to a non-verified state", async () => {
      const verified = await MajikSLink.create(TEST_URL, key, USER_ID, MUID);
      await verified.markVerified();
      expect(verified.verifiedAt).toBeInstanceOf(Date);

      verified.markPending();
      expect(verified.status).toBe("pending");
      expect(verified.verifiedAt).toBeNull();

      await verified.markVerified();
      verified.markFailed();
      expect(verified.status).toBe("failed");
      expect(verified.verifiedAt).toBeNull();

      await verified.markVerified();
      verified.markSignatureInvalid();
      expect(verified.status).toBe("sig_invalid");
      expect(verified.verifiedAt).toBeNull();
    });
  });

  describe("deterministic mutation fuzzing", () => {
    it("fails closed for a repeatable seeded corpus of URL, signature-byte, and timestamp mutations", async () => {
      const random = seededRandom(0x5a17c0de);

      for (let index = 0; index < 24; index++) {
        const candidate = cloneRecord(slink.toJSON());
        const mode = index % 3;

        if (mode === 0) {
          const url = new URL(candidate.url);
          url.searchParams.set("resource", "mutated-" + Math.floor(random() * 0x1_0000_0000));
          candidate.url = url.href;
        } else if (mode === 1) {
          const entry = candidate.signature.signatures[0]!;
          const current = entry.signature;
          const replacement = current[0] === "A" ? "B" : "A";
          entry.signature = replacement + current.slice(1);
        } else {
          const nextTimestamp = new Date(
            Date.parse(candidate.timestamp) + 1_000 + Math.floor(random() * 60_000),
          ).toISOString();
          candidate.timestamp = nextTimestamp;
          candidate.signature.timestamp = nextTimestamp;
        }

        const restored = MajikSLink.fromJSON(candidate);
        const verification = await restored.verify();
        expect(verification.valid, "mutation case " + index).toBe(false);
      }
    });
  });

  describe("untrusted identity metadata contract", () => {
    it("demonstrates that user_id and muid are not signer authentication", async () => {
      const changedMetadata = cloneRecord(slink.toJSON());
      changedMetadata.user_id = "different-application-user";
      changedMetadata.muid = "different-untrusted-muid";

      const restored = MajikSLink.fromJSON(changedMetadata);
      // SLink intentionally signs canonical URL identity, not app routing
      // identifiers. Resolve this MUID to trusted signer keys in the caller.
      expect((await restored.verify()).valid).toBe(true);
      expect(restored.userId).toBe("different-application-user");
      expect(restored.muid).toBe("different-untrusted-muid");
    });
  });
});
