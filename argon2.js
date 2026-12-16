import { argon2, randomBytes, timingSafeEqual } from "node:crypto";
import { deserialize, serialize } from "@phc/format";
import { promisify } from "node:util";

const fn = promisify(argon2);
const generateSalt = promisify(randomBytes);

export const argon2d = "argon2d";
export const argon2i = "argon2i";
export const argon2id = "argon2id";

/** @type {Set<import("node:crypto").Argon2Algorithm>} */
const types = new Set([argon2d, argon2i, argon2id]);

const defaults = Object.freeze({
  hashLength: 32,
  memoryCost: 1 << 16,
  parallelism: 4,
  timeCost: 3,
  type: argon2id,
});

/**
 * Hashes a password with Argon2, producing an encoded hash
 *
 * @param {Buffer | string} password The plaintext password to be hashed
 * @param {Object} [options] The parameters for Argon2
 * @param {number} [options.hashLength=32]
 * @param {number} [options.timeCost=3]
 * @param {number} [options.memoryCost=65536]
 * @param {number} [options.parallelism=4]
 * @param {import("node:crypto").Argon2Algorithm} [options.type=argon2id]
 * @param {Buffer} [options.salt]
 * @param {Buffer} [options.associatedData]
 * @param {Buffer} [options.secret]
 * @returns {Promise<string>} The encoded hash generated from `password`
 */
export async function hash(password, options) {
  const {
    hashLength,
    timeCost,
    secret = Buffer.alloc(0),
    type,
    memoryCost,
    parallelism,
    salt,
    associatedData = Buffer.alloc(0),
  } = { ...defaults, ...options };

  if (hashLength > 2 ** 32 - 1) {
    throw new RangeError("Hash length is too large");
  }

  if (memoryCost > 2 ** 32 - 1) {
    throw new RangeError("Memory cost is too large");
  }

  if (timeCost > 2 ** 32 - 1) {
    throw new RangeError("Time cost is too large");
  }

  if (parallelism > 2 ** 24 - 1) {
    throw new RangeError("Parallelism is too large");
  }

  const nonce = salt ?? (await generateSalt(16));

  const derivedKey = await fn(type, {
    associatedData,
    memory: memoryCost,
    message: password,
    nonce,
    parallelism,
    passes: timeCost,
    secret,
    tagLength: hashLength,
  });

  // @phc/format serializes parameters in insertion order; PHC requires m,t,p.
  /** @type {{ m: number, p: number, t: number, data?: Buffer }} */
  // oxlint-disable-next-line eslint/sort-keys
  const params = { m: memoryCost, t: timeCost, p: parallelism };
  if (associatedData.byteLength > 0) {
    params.data = associatedData;
  }

  return serialize({ hash: derivedKey, id: type, params, salt: nonce, version: 0x13 });
}

/**
 * @param {string} digest The digest to be checked
 * @param {Object} [options] The current parameters for Argon2
 * @param {number} [options.timeCost=3]
 * @param {number} [options.memoryCost=65536]
 * @param {number} [options.parallelism=4]
 * @param {number} [options.hashLength=32]
 * @param {import("node:crypto").Argon2Algorithm} [options.type=argon2id]
 * @returns {boolean} `true` if the digest parameters do not match the parameters in `options`, otherwise `false`
 */
export function needsRehash(digest, options = {}) {
  const { hashLength, memoryCost, timeCost, parallelism, type } = {
    ...defaults,
    ...options,
  };

  const {
    id,
    version: v,
    params: { m, t, p },
    hash: actual,
  } = deserialize(digest);

  return (
    id !== type ||
    actual.byteLength !== hashLength ||
    v !== 0x13 ||
    m !== memoryCost ||
    t !== timeCost ||
    p !== parallelism
  );
}

/**
 * @param {string} digest The digest to be checked
 * @param {Buffer | string} password The plaintext password to be verified
 * @param {Object} [options] The current parameters for Argon2
 * @param {Buffer} [options.secret]
 * @returns {Promise<boolean>} `true` if the digest parameters matches the hash generated from `password`, otherwise `false`
 * @throws {RangeError} If the digest uses an Argon2 version other than 0x13 (19)
 */
export async function verify(digest, password, options = {}) {
  const { id, ...rest } = deserialize(digest);
  if (!types.has(id)) {
    return false;
  }

  const {
    version,
    params: { m, t, p, data = "" },
    salt,
    hash: actual,
  } = rest;

  if (version !== 0x13) {
    throw new RangeError(
      `Argon2 version ${version ?? 0x10} is not supported by node:crypto, use argon2@0.x to verify this hash`,
    );
  }

  const { secret = Buffer.alloc(0) } = options;

  const derivedKey = await fn(id, {
    // @phc/format turns all-digit values into numbers; its regex rejects leading zeros, so String() round-trips.
    associatedData: Buffer.from(String(data), "base64"),
    memory: Number(m),
    message: password,
    nonce: salt,
    parallelism: Number(p),
    passes: Number(t),
    secret,
    tagLength: actual.byteLength,
  });

  return timingSafeEqual(derivedKey, actual);
}
