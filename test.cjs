/* oxlint-disable eslint/max-lines */
const assert = require("node:assert/strict");
const { describe, it } = require("node:test");
const argon2 = require("./argon2.cjs");

const { argon2i, argon2d, argon2id } = argon2;

const password = "password";
const salt = Buffer.alloc(16, "salt");
const associatedData = Buffer.alloc(16, "ad");
const secret = Buffer.alloc(16, "secret");

// Options explicitly set to undefined, which must fall back to the defaults
const undefinedOptions = {
  hashLength: undefined,
  memoryCost: undefined,
  parallelism: undefined,
  timeCost: undefined,
  type: undefined,
  version: undefined,
};

// Hashes for argon2i and argon2d with default options
const hashes = {
  argon2d:
    "$argon2d$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$VtxJNl5Jr/yZ2UIhvfvL4sGPdDQyGCcy45Cs7rIdFq8",
  argon2i:
    "$argon2i$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$1Ccmp7ECb+Rb5XPjqRwEuAjCufY1xQDOJwnHrB+orZ4",
  argon2id:
    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$rBWULD5jOGpQy32rLvGcmvQMVqIVNAmrCtekWvUA8bw",
  oldFormat:
    "$argon2i$m=4096,p=1,t=3$tbagT6b1YH33niCo9lVzuA$htv/k+OqWk1V9zD9k5DOBi2kcfcZ6Xu3tWmwEPV3/nc",
  rawArgon2d: Buffer.from(
    "56dc49365e49affc99d94221bdfbcbe2c18f743432182732e390aceeb21d16af",
    "hex",
  ),
  rawArgon2i: Buffer.from(
    "d42726a7b1026fe45be573e3a91c04b808c2b9f635c500ce2709c7ac1fa8ad9e",
    "hex",
  ),
  rawArgon2id: Buffer.from(
    "ac15942c3e63386a50cb7dab2ef19c9af40c56a2153409ab0ad7a45af500f1bc",
    "hex",
  ),
  rawWithNull: Buffer.from(
    "36a7210cec7059b701cc0fb482db02b72b29110c6a2857f8fcf3bf02822fa3e4",
    "hex",
  ),
  withAd:
    "$argon2id$v=19$m=65536,t=3,p=4,data=YWRhZGFkYWRhZGFkYWRhZA$c2FsdHNhbHRzYWx0c2FsdA$TEIIM4GBSUxvMLolL9ePXYP5G/qcr0vywQqqm/ILvsM",
  withNull:
    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$NqchDOxwWbcBzA+0gtsCtyspEQxqKFf4/PO/AoIvo+Q",
  withSecret:
    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$8dZyo1MdHgdzBm+VU7+tyW06dUO7B9FyaPImH5ejVOU",
};

describe("hash", () => {
  it("hash with argon2i", async () => {
    assert.equal(hashes.argon2i, await argon2.hash(password, { salt, type: argon2i }));
  });

  it("argon2i with raw hash", async () => {
    assert(
      hashes.rawArgon2i.equals(await argon2.hash(password, { raw: true, salt, type: argon2i })),
    );
  });

  it("hash with argon2d", async () => {
    assert.equal(hashes.argon2d, await argon2.hash(password, { salt, type: argon2d }));
  });

  it("argon2d with raw hash", async () => {
    assert(
      hashes.rawArgon2d.equals(await argon2.hash(password, { raw: true, salt, type: argon2d })),
    );
  });

  it("hash with argon2id", async () => {
    assert.equal(hashes.argon2id, await argon2.hash(password, { salt, type: argon2id }));
  });

  it("argon2id with raw hash", async () => {
    assert(
      hashes.rawArgon2id.equals(await argon2.hash(password, { raw: true, salt, type: argon2id })),
    );
  });

  it("with null in password", async () => {
    assert.equal(hashes.withNull, await argon2.hash("pass\0word", { salt }));
  });

  it("with raw hash, null in password", async () => {
    assert(hashes.rawWithNull.equals(await argon2.hash("pass\0word", { raw: true, salt })));
  });

  it("with associated data", async () => {
    assert.equal(hashes.withAd, await argon2.hash(password, { associatedData, salt }));
  });

  it("with secret", async () => {
    assert.equal(hashes.withSecret, await argon2.hash(password, { salt, secret }));
  });
});

describe("set options", () => {
  // Negative values would wrap around to huge unsigned integers in the native addon
  for (const [option, message] of [
    ["hashLength", "Hash length is too small"],
    ["memoryCost", "Memory cost is too small"],
    ["parallelism", "Parallelism is too small"],
    ["timeCost", "Time cost is too small"],
  ]) {
    it(`hash with negative ${option}`, async () => {
      await assert.rejects(argon2.hash(password, { [option]: -1 }), {
        message,
        name: "RangeError",
      });
    });
  }

  for (const [option, message] of [
    ["hashLength", "Hash length must be an integer"],
    ["memoryCost", "Memory cost must be an integer"],
    ["parallelism", "Parallelism must be an integer"],
    ["timeCost", "Time cost must be an integer"],
    ["type", "Type must be an integer"],
    ["version", "Version must be an integer"],
  ]) {
    it(`hash with non-integer ${option}`, async () => {
      // oxlint-disable-next-line unicorn/no-null
      const values = [1.5, "1.5", Number.NaN, null];
      await Promise.all(
        values.map((value) =>
          assert.rejects(argon2.hash(password, { [option]: value, raw: true }), {
            message,
            name: "RangeError",
          }),
        ),
      );
    });
  }

  for (const [option, value, message] of [
    ["type", -1, "Type is too small"],
    ["type", 3, "Type is too large"],
    // Would wrap around to argon2id in the native addon
    ["type", 2 ** 32 + argon2id, "Type is too large"],
    ["version", -1, "Version is too small"],
    ["version", 2 ** 32 + 0x13, "Version is too large"],
  ]) {
    it(`hash with ${option} ${value}`, async () => {
      await assert.rejects(argon2.hash(password, { [option]: value, raw: true }), {
        message,
        name: "RangeError",
      });
    });
  }

  it("hash with numeric string options", async () => {
    assert.match(
      await argon2.hash(password, { memoryCost: "8192", parallelism: "2", timeCost: "4" }),
      /m=8192,t=4,p=2/u,
    );
  });

  it("hash with time cost", async () => {
    assert.match(await argon2.hash(password, { timeCost: 4 }), /t=4/u);
  });

  it("hash with high time cost", async () => {
    await assert.rejects(
      argon2.hash(password, { timeCost: Number.MAX_SAFE_INTEGER }),
      RangeError,
      "Time cost is too large",
    );
  });

  it("hash with hash length", async () => {
    // 4 bytes ascii == 6 bytes base64
    assert.match(await argon2.hash(password, { hashLength: 4 }), /\$[^$]{6}$/u);
  });

  it("hash with high hash length", async () => {
    await assert.rejects(
      argon2.hash(password, { hashLength: Number.MAX_SAFE_INTEGER }),
      RangeError,
      "Hash length is too large",
    );
  });

  it("hash with memory cost", async () => {
    assert.match(await argon2.hash(password, { memoryCost: 1 << 13 }), /m=8192/u);
  });

  it("hash with high memory cost", async () => {
    await assert.rejects(
      argon2.hash(password, { memoryCost: Number.MAX_SAFE_INTEGER }),
      RangeError,
      "Memory cost is too large",
    );
  });

  it("hash with parallelism", async () => {
    assert.match(await argon2.hash(password, { parallelism: 2 }), /p=2/u);
  });

  it("hash with high parallelism", async () => {
    await assert.rejects(
      argon2.hash(password, { parallelism: Number.MAX_SAFE_INTEGER }),
      RangeError,
      "Parallelism is too large",
    );
  });

  it("hash with undefined options uses the defaults", async () => {
    assert.equal(hashes.argon2id, await argon2.hash(password, { ...undefinedOptions, salt }));
    assert(
      hashes.rawArgon2id.equals(await argon2.hash(password, { raw: true, salt, type: undefined })),
    );
  });

  it("hash with undefined version can be verified", async () => {
    assert(await argon2.verify(await argon2.hash(password, { version: undefined }), password));
  });

  it("hash with all options", async () => {
    assert.match(
      await argon2.hash(password, {
        memoryCost: 1 << 13,
        parallelism: 2,
        timeCost: 4,
      }),
      /m=8192,t=4,p=2/u,
    );
  });
});

describe("needsRehash", () => {
  it("needs rehash old version", async () => {
    const hash = await argon2.hash(password, { version: 0x10 });
    assert(argon2.needsRehash(hash));
    assert(!argon2.needsRehash(hash, { version: 0x10 }));
  });

  it("needs rehash low memory cost", async () => {
    const hash = await argon2.hash(password, { memoryCost: 1 << 15 });
    assert(argon2.needsRehash(hash));
    assert(!argon2.needsRehash(hash, { memoryCost: 1 << 15 }));
  });

  it("needs rehash low time cost", async () => {
    const hash = await argon2.hash(password, { timeCost: 2 });
    assert(argon2.needsRehash(hash));
    assert(!argon2.needsRehash(hash, { timeCost: 2 }));
  });

  it("needs rehash different type", () => {
    assert(argon2.needsRehash(hashes.argon2i));
    assert(!argon2.needsRehash(hashes.argon2i, { type: argon2.argon2i }));
  });

  it("does not need rehash with undefined options", () => {
    for (const option of Object.keys(undefinedOptions)) {
      assert(!argon2.needsRehash(hashes.argon2id, { [option]: undefined }), option);
    }
  });

  it("needs rehash different hash length", async () => {
    const hash = await argon2.hash(password, { hashLength: 16 });
    assert(argon2.needsRehash(hash));
    assert(!argon2.needsRehash(hash, { hashLength: 16 }));
  });
});

describe("verify", () => {
  it("verify correct password", async () => {
    assert(await argon2.verify(await argon2.hash(password), password));
  });

  it("verify wrong password", async () => {
    assert(!(await argon2.verify(await argon2.hash(password), "passworld")));
  });

  it("verify with null in password", async () => {
    assert(await argon2.verify(await argon2.hash("pass\0word"), "pass\0word"));
  });

  it("verify with associated data", async () => {
    assert(await argon2.verify(await argon2.hash(password, { associatedData }), "password"));
  });

  it("verify with all-digit associated data", async () => {
    // @phc/format parses an all-digit data= value as a number
    const digits = Buffer.from("1234", "base64");
    const hash = await argon2.hash(password, { associatedData: digits });
    assert.match(hash, /data=1234\$/u);
    assert(await argon2.verify(hash, password));
  });

  it("verify with secret", async () => {
    assert(
      await argon2.verify(await argon2.hash(password, { secret }), "password", {
        secret,
      }),
    );
  });

  it("verify with options without secret", async () => {
    // https://github.com/ranisalt/node-argon2/issues/407
    await assert.doesNotReject(
      argon2.verify(await argon2.hash(password, { secret }), "password", {}),
    );
  });

  it("verify argon2d correct password", async () => {
    assert(await argon2.verify(await argon2.hash(password, { type: argon2d }), password));
  });

  it("verify argon2d wrong password", async () => {
    assert(!(await argon2.verify(await argon2.hash(password, { type: argon2d }), "passworld")));
  });

  it("verify argon2id correct password", async () => {
    assert(await argon2.verify(await argon2.hash(password, { type: argon2id }), password));
  });

  it("verify argon2id wrong password", async () => {
    assert(!(await argon2.verify(await argon2.hash(password, { type: argon2id }), "passworld")));
  });

  it("verify old hash format", async () => {
    // Older hashes did not contain the v (version) parameter
    assert(await argon2.verify(hashes.oldFormat, "password"));
  });

  // Each digest has a single invalid parameter, the others are cheap to compute
  for (const [params, message] of [
    ["v=19$m=-1,t=3,p=1", "Memory cost is too small"],
    ["v=19$m=64,t=-1,p=1", "Time cost is too small"],
    ["v=19$m=64,t=3,p=-1", "Parallelism is too small"],
    ["v=19$m=4294967360,t=3,p=1", "Memory cost is too large"],
    ["v=19$m=64,t=4294967299,p=1", "Time cost is too large"],
    ["v=19$m=64,t=3,p=16777216", "Parallelism is too large"],
    ["v=4294967315$m=64,t=3,p=1", "Version is too large"],
    ["v=19$m=64,p=1", "Time cost must be an integer"],
  ]) {
    it(`verify digest with ${params}`, async () => {
      const digest = `$argon2id$${params}$c2FsdHNhbHRzYWx0c2FsdA$rBWULD5jOGpQy32rLvGcmvQMVqIVNAmrCtekWvUA8bw`;
      await assert.rejects(argon2.verify(digest, password), { message, name: "RangeError" });
    });
  }

  it("verify digest with fractional parameters", async () => {
    // Older versions truncated the costs to hash, but wrote them as given to the digest
    const hash = await argon2.hash(password, { memoryCost: 64, parallelism: 1, timeCost: 3 });
    const digest = hash.replace("m=64,t=3,p=1", "m=64.5,t=3.5,p=1.5");
    assert.match(digest, /m=64\.5,t=3\.5,p=1\.5/u);
    assert(await argon2.verify(digest, password));
    assert(!(await argon2.verify(digest, "passworld")));
  });

  it("verify invalid hash function", async () => {
    assert(
      !(await argon2.verify(
        "$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW",
        "abc123xyz",
      )),
    );
  });
});
