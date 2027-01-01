const { randomBytes, timingSafeEqual } = require("node:crypto");
const { promisify } = require("node:util");
const { deserialize, serialize } = require("@phc/format");
const gypBuild = require("node-gyp-build");

const { hash: bindingsHash } = gypBuild(__dirname);

/** @type {(size: number) => Promise<Buffer>} */
const generateSalt = promisify(randomBytes);

const argon2d = 0;
const argon2i = 1;
const argon2id = 2;

module.exports.argon2d = argon2d;
module.exports.argon2i = argon2i;
module.exports.argon2id = argon2id;

/** @enum {argon2i | argon2d | argon2id} */
const types = Object.freeze({ argon2d, argon2i, argon2id });

/** @enum {'argon2d' | 'argon2i' | 'argon2id'} */
const names = Object.freeze({
  [types.argon2d]: "argon2d",
  [types.argon2i]: "argon2i",
  [types.argon2id]: "argon2id",
});

const defaults = {
  hashLength: 32,
  memoryCost: 1 << 16,
  parallelism: 4,
  timeCost: 3,
  type: argon2id,
  version: 0x13,
};

/**
 * @typedef {Object} HashOptions
 * @property {number} [hashLength=32]
 * @property {number} [timeCost=3]
 * @property {number} [memoryCost=65536]
 * @property {number} [parallelism=4]
 * @property {keyof typeof names} [type=argon2id]
 * @property {number} [version=19]
 * @property {Buffer} [salt]
 * @property {Buffer} [associatedData]
 * @property {Buffer} [secret]
 */

/**
 * Fills in the defaults, treating options explicitly set to `undefined` as omitted
 *
 * @template {object} T
 * @param {T | undefined} options
 * @returns {typeof defaults & T}
 */
function withDefaults(options) {
  /** @type {T} */
  const given = Object.fromEntries(
    Object.entries({ ...options }).filter(([, value]) => value !== undefined),
  );
  return { ...defaults, ...given };
}

/**
 * Rejects numbers that the native addon would wrap around or truncate. Numeric strings are allowed
 *
 * @param {string} name
 * @param {unknown} value
 * @param {number} max
 */
function assertUnsigned(name, value, max) {
  const number = Number(value);

  if (number > max) {
    throw new RangeError(`${name} is too large`);
  }

  if (number < 0) {
    throw new RangeError(`${name} is too small`);
  }

  // Number() turns other types, such as null, into integers
  if (!["number", "string"].includes(typeof value) || !Number.isInteger(number)) {
    throw new RangeError(`${name} must be an integer`);
  }
}

/**
 * Validates the parameters that are given as options to `hash` and read from the digest by `verify`
 *
 * @param {{ memoryCost: unknown, timeCost: unknown, parallelism: unknown, version: unknown }} costs
 */
function assertCosts({ memoryCost, timeCost, parallelism, version }) {
  assertUnsigned("Memory cost", memoryCost, 2 ** 32 - 1);
  assertUnsigned("Time cost", timeCost, 2 ** 32 - 1);
  assertUnsigned("Parallelism", parallelism, 2 ** 24 - 1);
  assertUnsigned("Version", version, 2 ** 32 - 1);
}

/**
 * Hashes a password with Argon2, producing a raw hash
 *
 * @overload
 * @param {Buffer | string} password The plaintext password to be hashed
 * @param {HashOptions & { raw: true }} options The parameters for Argon2
 * @returns {Promise<Buffer>} The raw hash generated from `password`
 */
/**
 * Hashes a password with Argon2, producing an encoded hash
 *
 * @overload
 * @param {Buffer | string} password The plaintext password to be hashed
 * @param {HashOptions & { raw?: boolean }} [options] The parameters for Argon2
 * @returns {Promise<string>} The encoded hash generated from `password`
 */
/**
 * @param {Buffer | string} password The plaintext password to be hashed
 * @param {HashOptions & { raw?: boolean }} [options] The parameters for Argon2
 */
async function hash(password, options) {
  const { raw, salt: _salt, ...rest } = withDefaults(options);

  assertUnsigned("Hash length", rest.hashLength, 2 ** 32 - 1);
  assertUnsigned("Type", rest.type, argon2id);
  assertCosts(rest);

  const salt = _salt ?? (await generateSalt(16));

  const {
    hashLength,
    secret = Buffer.alloc(0),
    type,
    version,
    memoryCost: m,
    timeCost: t,
    parallelism: p,
    associatedData: data = Buffer.alloc(0),
  } = rest;

  const result = await bindingsHash({
    data,
    hashLength,
    m,
    p,
    password: Buffer.from(password),
    salt,
    secret,
    t,
    type,
    version,
  });
  if (raw) {
    return result;
  }

  // @phc/format serializes parameters in insertion order; PHC requires m,t,p.
  // oxlint-disable-next-line eslint/sort-keys
  const params = { m, t, p };
  if (data.byteLength > 0) {
    params.data = data;
  }

  return serialize({
    hash: result,
    id: names[type],
    params,
    salt,
    version,
  });
}
module.exports.hash = hash;

/**
 * @param {string} digest The digest to be checked
 * @param {Object} [options] The current parameters for Argon2
 * @param {number} [options.timeCost=3]
 * @param {number} [options.memoryCost=65536]
 * @param {number} [options.parallelism=4]
 * @param {number} [options.version=0x13]
 * @param {number} [options.hashLength=32]
 * @param {keyof typeof names} [options.type=argon2id]
 * @returns {boolean} `true` if the digest parameters do not match the parameters in `options`, otherwise `false`
 */
function needsRehash(digest, options = {}) {
  const { hashLength, memoryCost, timeCost, parallelism, type, version } = withDefaults(options);

  const {
    id,
    version: v,
    params: { m, t, p },
    hash: actual,
  } = deserialize(digest);

  return (
    id !== names[type] ||
    actual.byteLength !== hashLength ||
    Number(v) !== Number(version) ||
    Number(m) !== Number(memoryCost) ||
    Number(t) !== Number(timeCost) ||
    Number(p) !== Number(parallelism)
  );
}
module.exports.needsRehash = needsRehash;

/**
 * @typedef {Object} VerifyOptions
 * @property {Buffer} [secret]
 */

/**
 * @param {string} digest The digest to be checked
 * @param {Buffer | string} password The plaintext password to be verified
 * @param {VerifyOptions} [options] The current parameters for Argon2
 * @returns {Promise<boolean>} `true` if the digest parameters matches the hash generated from `password`, otherwise `false`
 */
async function verify(digest, password, options = {}) {
  const { id, ...rest } = deserialize(digest);
  if (!(id in types)) {
    return false;
  }

  const {
    version = 0x10,
    params: { m, t, p, data = "" },
    salt,
    hash: actual,
  } = rest;

  // Older versions of `hash` truncated fractional costs, but wrote them as given to the digest
  const memoryCost = Math.trunc(Number(m));
  const parallelism = Math.trunc(Number(p));
  const timeCost = Math.trunc(Number(t));

  assertCosts({ memoryCost, parallelism, timeCost, version });

  const { secret = Buffer.alloc(0) } = options;

  const expected = await bindingsHash({
    // @phc/format turns all-digit values into numbers; its regex rejects leading zeros, so String() round-trips.
    data: Buffer.from(String(data), "base64"),
    hashLength: actual.byteLength,
    m: memoryCost,
    p: parallelism,
    password: Buffer.from(password),
    salt,
    secret,
    t: timeCost,
    type: types[id],
    version: Number(version),
  });

  return timingSafeEqual(expected, actual);
}
module.exports.verify = verify;
