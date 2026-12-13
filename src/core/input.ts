/**
 * Safe ingress helpers for untrusted SLink JSON and detached artifacts.
 *
 * These checks deliberately run before signature parsing or binary decoding.
 * Inputs are copied into ordinary data-only JSON objects so caller-owned
 * getters, prototypes, references, and later mutations cannot affect parsing.
 */
import {
  MAX_SLINK_JSON_BYTES,
  MAX_SLINK_JSON_DEPTH,
  MAX_SLINK_JSON_NODES,
  MAX_SLINK_MJKSIG_BYTES,
} from "./constants.js";

const BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function jsonStringByteLength(value: string): number {
  // Count the serialized JSON string, including quotes and escape expansion.
  let bytes = 2;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x22 || code === 0x5c) {
      bytes += 2;
    } else if (code <= 0x1f) {
      bytes += code === 0x08 || code === 0x09 || code === 0x0a ||
        code === 0x0c || code === 0x0d ? 2 : 6;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++;
      } else {
        // JSON.stringify escapes an unpaired UTF-16 surrogate.
        bytes += 6;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      bytes += 6;
    } else if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else {
      bytes += 3;
    }
    if (bytes > MAX_SLINK_JSON_BYTES) return bytes;
  }
  return bytes;
}

const STANDARD_OBJECT_PROTOTYPE_KEYS = new Set([
  "constructor",
  "__defineGetter__",
  "__defineSetter__",
  "hasOwnProperty",
  "__lookupGetter__",
  "__lookupSetter__",
  "isPrototypeOf",
  "propertyIsEnumerable",
  "toLocaleString",
  "toString",
  "valueOf",
  "__proto__",
]);

function hasUnpollutedObjectPrototype(): boolean {
  try {
    const keys = Reflect.ownKeys(Object.prototype);
    return keys.length === STANDARD_OBJECT_PROTOTYPE_KEYS.size &&
      keys.every((key) => typeof key === "string" && STANDARD_OBJECT_PROTOTYPE_KEYS.has(key));
  } catch {
    return false;
  }
}

function assertPlainPrototype(value: object, path: string): void {
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(path + " must use a plain object prototype");
  }
  if (prototype === Object.prototype && !hasUnpollutedObjectPrototype()) {
    throw new TypeError(path + " cannot be read while Object.prototype is polluted");
  }
}

/**
 * Read own enumerable data properties without ever evaluating getters.
 * This is used for the outer bundle because its artifact is binary, not JSON.
 */
export function readPlainDataObject(
  input: unknown,
  path = "SLink input",
): Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new TypeError(path + " must be a plain object");
  }

  const object = input as object;
  assertPlainPrototype(object, path);
  const keys = Reflect.ownKeys(object);
  if (keys.length > 20) {
    throw new TypeError(path + " exceeds the maximum number of root properties");
  }
  if (keys.some((key) => typeof key === "symbol")) {
    throw new TypeError(path + " must not contain symbol properties");
  }

  const result: Record<string, unknown> = {};
  for (const rawKey of keys) {
    const key = rawKey as string;
    const descriptor = Object.getOwnPropertyDescriptor(object, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
      throw new TypeError(path + "." + key + " must be an enumerable data property");
    }
    if (
      key === "__proto__" ||
      key === "prototype" ||
      key === "constructor"
    ) {
      throw new TypeError(path + " contains a forbidden property name");
    }
    result[key] = descriptor.value;
  }
  return result;
}

/**
 * Validate and deeply copy a JSON-like plain object without invoking getters.
 * Cycles, sparse arrays, non-finite numbers, exotic prototypes, accessors,
 * symbol keys, and non-JSON values are rejected.
 */
export function cloneSafeJsonObject(
  input: unknown,
  path = "SLink JSON",
  maxBytes = MAX_SLINK_JSON_BYTES,
): Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new TypeError(path + " must be a plain JSON object");
  }

  const active = new WeakSet<object>();
  let nodes = 0;
  let estimatedBytes = 2;

  const addBytes = (amount: number, itemPath: string): void => {
    estimatedBytes += amount;
    if (estimatedBytes > maxBytes) {
      throw new TypeError(
        path + " exceeds the maximum supported size of " + maxBytes +
          " bytes (at " + itemPath + ")",
      );
    }
  };

  const visit = (value: unknown, depth: number, itemPath: string): unknown => {
    nodes++;
    if (nodes > MAX_SLINK_JSON_NODES) {
      throw new TypeError(
        path + " exceeds the maximum supported node count of " +
          MAX_SLINK_JSON_NODES,
      );
    }
    if (depth > MAX_SLINK_JSON_DEPTH) {
      throw new TypeError(
        path + " exceeds the maximum supported nesting depth of " +
          MAX_SLINK_JSON_DEPTH + " at " + itemPath,
      );
    }

    if (value === null) {
      addBytes(4, itemPath);
      return null;
    }
    if (typeof value === "boolean") {
      addBytes(value ? 4 : 5, itemPath);
      return value;
    }
    if (typeof value === "string") {
      if (value.length > maxBytes) {
        throw new TypeError(itemPath + " exceeds the maximum supported string size");
      }
      addBytes(jsonStringByteLength(value), itemPath);
      return value;
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        throw new TypeError(itemPath + " must be a finite number");
      }
      addBytes(String(value).length, itemPath);
      return value;
    }
    if (typeof value !== "object") {
      throw new TypeError(itemPath + " contains a non-JSON value");
    }

    const object = value as object;
    if (active.has(object)) {
      throw new TypeError(itemPath + " contains a cyclic object reference");
    }
    active.add(object);

    try {
      if (Array.isArray(value)) {
        if (Object.getPrototypeOf(value) !== Array.prototype) {
          throw new TypeError(itemPath + " must use the standard Array prototype");
        }
        if (value.length > MAX_SLINK_JSON_NODES - nodes) {
          throw new TypeError(itemPath + " exceeds the maximum supported node count");
        }

        const keys = Reflect.ownKeys(value);
        if (keys.some((key) => typeof key === "symbol")) {
          throw new TypeError(itemPath + " must not contain symbol properties");
        }
        if (
          keys.length !== value.length + 1 ||
          !keys.includes("length") ||
          keys.some((key) =>
            key !== "length" &&
            (typeof key !== "string" || !/^(0|[1-9][0-9]*)$/.test(key) ||
              Number(key) >= value.length)
          )
        ) {
          throw new TypeError(itemPath + " must not be sparse or have extra properties");
        }

        addBytes(2, itemPath);
        const copy: unknown[] = new Array(value.length);
        for (let i = 0; i < value.length; i++) {
          const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
          if (
            !descriptor ||
            !descriptor.enumerable ||
            !("value" in descriptor)
          ) {
            throw new TypeError(itemPath + "[" + i + "] must be a data property");
          }
          addBytes(1, itemPath);
          copy[i] = visit(descriptor.value, depth + 1, itemPath + "[" + i + "]");
        }
        return copy;
      }

      assertPlainPrototype(object, itemPath);
      const keys = Reflect.ownKeys(object);
      if (keys.length > MAX_SLINK_JSON_NODES - nodes) {
        throw new TypeError(path + " exceeds the maximum supported node count");
      }
      if (keys.some((key) => typeof key === "symbol")) {
        throw new TypeError(itemPath + " must not contain symbol properties");
      }

      addBytes(2 + Math.max(0, keys.length - 1), itemPath);
      const copy: Record<string, unknown> = {};
      for (const rawKey of keys) {
        const key = rawKey as string;
        if (
          key === "__proto__" ||
          key === "prototype" ||
          key === "constructor"
        ) {
          throw new TypeError(itemPath + " contains a forbidden property name");
        }
        const descriptor = Object.getOwnPropertyDescriptor(object, key);
        if (
          !descriptor ||
          !descriptor.enumerable ||
          !("value" in descriptor)
        ) {
          throw new TypeError(
            itemPath + "." + key + " must be an enumerable data property",
          );
        }
        addBytes(jsonStringByteLength(key) + 1, itemPath);
        copy[key] = visit(
          descriptor.value,
          depth + 1,
          itemPath + "." + key,
        );
      }
      return copy;
    } finally {
      active.delete(object);
    }
  };

  return visit(input, 0, path) as Record<string, unknown>;
}

export function assertExactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
  path: string,
): void {
  const actual = Object.keys(value);
  const allowed = new Set(expected);
  const unknown = actual.filter((key) => !allowed.has(key));
  const missing = expected.filter((key) => !Object.prototype.hasOwnProperty.call(value, key));
  if (unknown.length || missing.length) {
    const details = [
      unknown.length ? "unsupported field(s): " + unknown.join(", ") : "",
      missing.length ? "missing field(s): " + missing.join(", ") : "",
    ].filter(Boolean).join("; ");
    throw new TypeError(path + " has an invalid shape (" + details + ")");
  }
}

/** Bound and preflight a JSON string before native JSON.parse is invoked. */
export function parseSafeJsonObjectString(
  input: unknown,
  path = "SLink JSON string",
  maxBytes = MAX_SLINK_JSON_BYTES,
): Record<string, unknown> {
  if (typeof input !== "string" || input.length === 0) {
    throw new TypeError(path + " must be a non-empty string");
  }
  if (
    input.length > maxBytes ||
    new TextEncoder().encode(input).byteLength > maxBytes
  ) {
    throw new TypeError(
      path + " exceeds the maximum supported size of " + maxBytes + " bytes",
    );
  }

  let depth = 0;
  let tokens = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < input.length; i++) {
    const char = input[i]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      inString = true;
      tokens++;
    } else if (char === "{" || char === "[") {
      depth++;
      tokens++;
      if (depth > MAX_SLINK_JSON_DEPTH) {
        throw new TypeError(
          path + " exceeds the maximum supported nesting depth of " +
            MAX_SLINK_JSON_DEPTH,
        );
      }
    } else if (char === "}" || char === "]") {
      depth--;
      if (depth < 0) throw new TypeError(path + " has unbalanced JSON delimiters");
    } else if (char === "," || char === ":") {
      tokens++;
    }
    if (tokens > MAX_SLINK_JSON_NODES * 2) {
      throw new TypeError(path + " exceeds the maximum supported JSON token count");
    }
  }
  if (inString || depth !== 0) {
    throw new TypeError(path + " has unterminated strings or unbalanced delimiters");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(input);
  } catch (error) {
    throw new TypeError(path + " is not valid JSON", { cause: error });
  }
  return cloneSafeJsonObject(parsed, path, maxBytes);
}

/** Encode bytes as canonical padded Base64 in browser- and Node-compatible chunks. */
export function encodeCanonicalBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(bytes.byteLength, offset + chunkSize)),
    );
  }
  return btoa(binary);
}

/** Decode a bounded canonical Base64 JSON object using fatal UTF-8 decoding. */
export function decodeCanonicalBase64JsonObject(
  input: unknown,
  path = "SLink Base64 JSON",
  maxBytes = MAX_SLINK_JSON_BYTES,
): Record<string, unknown> {
  const maxEncodedChars = Math.ceil(maxBytes / 3) * 4;
  if (
    typeof input !== "string" ||
    input.length === 0 ||
    input.length > maxEncodedChars ||
    !BASE64_PATTERN.test(input)
  ) {
    throw new TypeError(
      path + " exceeds the maximum supported encoded size or is not canonical Base64",
    );
  }

  let binary: string;
  try {
    binary = atob(input);
  } catch (error) {
    throw new TypeError(path + " is not valid Base64", { cause: error });
  }
  if (btoa(binary) !== input) {
    throw new TypeError(path + " must use canonical padded Base64");
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  if (bytes.byteLength > maxBytes) {
    throw new TypeError(
      path + " exceeds the maximum supported decoded size of " + maxBytes + " bytes",
    );
  }

  let json: string;
  try {
    json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    throw new TypeError(path + " does not contain valid UTF-8", { cause: error });
  }
  return parseSafeJsonObjectString(json, path, maxBytes);
}

/**
 * Copy one supported FileLike input into an owned byte array after checking
 * its size. Blob subclasses cannot override the native read method used here.
 */
export async function copyBoundedSLinkArtifact(
  input: unknown,
  maxBytes = MAX_SLINK_MJKSIG_BYTES,
): Promise<Uint8Array> {
  let size: number;
  let bytes: Uint8Array;

  if (typeof Blob !== "undefined" && input instanceof Blob) {
    const sizeGetter = Object.getOwnPropertyDescriptor(Blob.prototype, "size")?.get;
    size = sizeGetter ? Number(sizeGetter.call(input)) : input.size;
    if (!Number.isSafeInteger(size) || size <= 0 || size > maxBytes) {
      throw new TypeError(
        "Detached MJKSIG artifact must be between 1 and " + maxBytes + " bytes",
      );
    }
    const buffer = await Blob.prototype.arrayBuffer.call(input);
    bytes = new Uint8Array(buffer);
  } else if (input instanceof Uint8Array) {
    const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
    const byteLengthGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteLength")?.get;
    const byteOffsetGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteOffset")?.get;
    const bufferGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")?.get;
    if (!byteLengthGetter || !byteOffsetGetter || !bufferGetter) {
      throw new TypeError("Native Uint8Array size inspection is unavailable");
    }
    size = Number(byteLengthGetter.call(input));
    if (!Number.isSafeInteger(size) || size <= 0 || size > maxBytes) {
      throw new TypeError(
        "Detached MJKSIG artifact must be between 1 and " + maxBytes + " bytes",
      );
    }
    const backingBuffer = bufferGetter.call(input);
    if (!(backingBuffer instanceof ArrayBuffer)) {
      throw new TypeError("Shared-memory MJKSIG artifacts are not supported");
    }
    const byteOffset = Number(byteOffsetGetter.call(input));
    const view = new Uint8Array(backingBuffer, byteOffset, size);
    bytes = new Uint8Array(size);
    bytes.set(view);
  } else if (input instanceof ArrayBuffer) {
    const byteLengthGetter = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")?.get;
    if (!byteLengthGetter) {
      throw new TypeError("Native ArrayBuffer size inspection is unavailable");
    }
    size = Number(byteLengthGetter.call(input));
    if (!Number.isSafeInteger(size) || size <= 0 || size > maxBytes) {
      throw new TypeError(
        "Detached MJKSIG artifact must be between 1 and " + maxBytes + " bytes",
      );
    }
    const view = new Uint8Array(input, 0, size);
    bytes = new Uint8Array(size);
    bytes.set(view);
  } else {
    throw new TypeError(
      "Detached MJKSIG artifact must be a Blob, File, Uint8Array, or ArrayBuffer",
    );
  }

  if (bytes.byteLength !== size || bytes.byteLength > maxBytes) {
    throw new TypeError("Detached MJKSIG artifact size changed during reading");
  }
  return bytes;
}
