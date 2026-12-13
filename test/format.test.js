const test = require('node:test')
const assert = require('node:assert')
const crypto = require('crypto')
const cryptoCore = require('../src/crypto-core')
const container = require('../src/container')
const { FAST_KDF } = require('./_helpers')

const SMALL = { chunkLog2: 10 }

async function encryptKey(plaintext, extra) {
  const result = await cryptoCore.encryptBuffer(plaintext, { rawKey: true, ...SMALL, ...(extra || {}) })
  return { output: result.output, key: result.generatedRawKey }
}

test('round trips across every chunk boundary size', async () => {
  for (const size of [0, 1, 1023, 1024, 1025, 2047, 2048, 2049, 5000]) {
    const plaintext = crypto.randomBytes(size)
    const { output, key } = await encryptKey(plaintext)
    const decrypted = await cryptoCore.decryptBuffer(output, { rawKey: key })
    assert.ok(decrypted.equals(plaintext), `size ${size} should round trip`)
  }
})

test('a file whose size is an exact multiple of the chunk size is not mistaken for truncated', async () => {
  const plaintext = crypto.randomBytes(3072)
  const { output, key } = await encryptKey(plaintext)
  assert.ok((await cryptoCore.decryptBuffer(output, { rawKey: key })).equals(plaintext))
})

test('removing the final chunk is detected', async () => {
  const { output, key } = await encryptKey(crypto.randomBytes(3000))
  const header = container.parseHeader(output).headerLength
  const full = 1024 + 16
  const truncated = output.subarray(0, header + full * 2)
  await assert.rejects(cryptoCore.decryptBuffer(truncated, { rawKey: key }))
})

test('truncating inside the final chunk is detected', async () => {
  const { output, key } = await encryptKey(crypto.randomBytes(3000))
  await assert.rejects(cryptoCore.decryptBuffer(output.subarray(0, output.length - 5), { rawKey: key }))
})

test('appending bytes is detected', async () => {
  const { output, key } = await encryptKey(crypto.randomBytes(3000))
  await assert.rejects(cryptoCore.decryptBuffer(Buffer.concat([output, Buffer.from([1, 2, 3])]), { rawKey: key }))
})

test('reordering chunks is detected', async () => {
  const { output, key } = await encryptKey(crypto.randomBytes(4000))
  const header = container.parseHeader(output).headerLength
  const full = 1024 + 16
  const swapped = Buffer.concat([
    output.subarray(0, header),
    output.subarray(header + full, header + full * 2),
    output.subarray(header, header + full),
    output.subarray(header + full * 2)
  ])
  await assert.rejects(cryptoCore.decryptBuffer(swapped, { rawKey: key }))
})

test('chunks cannot be spliced in from another file with the same key', async () => {
  const key = crypto.randomBytes(32)
  const a = (await cryptoCore.encryptBuffer(crypto.randomBytes(3000), { rawKey: key, ...SMALL })).output
  const b = (await cryptoCore.encryptBuffer(crypto.randomBytes(3000), { rawKey: key, ...SMALL })).output
  const headerA = container.parseHeader(a).headerLength
  const full = 1024 + 16
  const spliced = Buffer.concat([a.subarray(0, headerA), b.subarray(container.parseHeader(b).headerLength, container.parseHeader(b).headerLength + full), a.subarray(headerA + full)])
  await assert.rejects(cryptoCore.decryptBuffer(spliced, { rawKey: key }))
})

test('every header byte is authenticated for the unlock path that depends on it', async () => {
  const key = crypto.randomBytes(32)
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('header integrity'), { rawKey: key, password: 'pw', kdf: FAST_KDF, ...SMALL })
  const parsed = container.parseHeader(output)
  const prefixEnd = parsed.slotAad.length
  const keySlotEnd = prefixEnd + 60

  async function works(buffer, credentials) {
    try {
      await cryptoCore.decryptBuffer(buffer, credentials)
      return true
    } catch {
      return false
    }
  }

  for (let i = 0; i < parsed.headerLength; i++) {
    const tampered = Buffer.from(output)
    tampered[i] ^= 0x01
    const viaKey = await works(tampered, { rawKey: key })
    const viaPassword = await works(tampered, { password: 'pw' })

    if (i < prefixEnd) {
      assert.ok(!viaKey && !viaPassword, `byte ${i} is in the authenticated prefix, both paths must fail`)
    } else if (i < keySlotEnd) {
      assert.ok(!viaKey, `byte ${i} is in the key slot, the key path must fail`)
    } else {
      assert.ok(!viaPassword, `byte ${i} is in the password slot, the password path must fail`)
    }
  }
})

test('flags cannot be rewritten to hide the named-payload bit', async () => {
  const key = crypto.randomBytes(32)
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('x'), { rawKey: key, named: true, ...SMALL })
  const tampered = Buffer.from(output)
  tampered[5] &= ~container.FLAG_NAMED_PAYLOAD
  await assert.rejects(cryptoCore.decryptBuffer(tampered, { rawKey: key }))
})

test('unknown flag bits and unknown versions are rejected', async () => {
  const { output } = await encryptKey(Buffer.from('x'))
  const flagged = Buffer.from(output)
  flagged[5] |= 0x80
  assert.throws(() => container.parseHeader(flagged), /newer fkobf/)

  const future = Buffer.from(output)
  future[4] = 9
  assert.throws(() => container.parseHeader(future), /Unsupported fkobf format version/)
})

test('argon2 parameters in a header are bounded so a hostile file cannot demand huge memory', async () => {
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('x'), { password: 'pw', kdf: FAST_KDF, ...SMALL })
  const hostile = Buffer.from(output)
  hostile.writeUInt32BE(0xffffffff, 14)
  assert.throws(() => container.parseHeader(hostile), /Argon2 memory/)

  const slow = Buffer.from(output)
  slow.writeUInt32BE(1000, 18)
  assert.throws(() => container.parseHeader(slow), /Argon2 iterations/)
})

test('chunk size exponent in a header is bounded', async () => {
  const { output } = await encryptKey(Buffer.from('x'))
  const bad = Buffer.from(output)
  bad[6] = 40
  assert.throws(() => container.parseHeader(bad), /Chunk size exponent/)
})

test('argon2 parameters are stored in the header and used on decrypt', async () => {
  const kdf = { memoryKiB: 9216, iterations: 2, parallelism: 1 }
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('params'), { password: 'pw', kdf, ...SMALL })
  const parsed = container.parseHeader(output)
  assert.deepStrictEqual({ ...parsed.kdf }, kdf)
  assert.strictEqual((await cryptoCore.decryptBuffer(output, { password: 'pw' })).toString(), 'params')
})

test('out of range kdf settings are refused at encrypt time', async () => {
  await assert.rejects(cryptoCore.encryptBuffer(Buffer.from('x'), { password: 'pw', kdf: { memoryKiB: 16 } }), /Argon2 memory/)
  await assert.rejects(cryptoCore.encryptBuffer(Buffer.from('x'), { password: 'pw', kdf: { iterations: 0 } }), /Argon2 iterations/)
})

test('a wrong raw key falls back to the password when both are supplied', async () => {
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('both'), { rawKey: true, password: 'pw', kdf: FAST_KDF, ...SMALL })
  const decrypted = await cryptoCore.decryptBuffer(output, { rawKey: cryptoCore.generateRawKey(), password: 'pw' })
  assert.strictEqual(decrypted.toString(), 'both')
})

test('a wrong raw key and a wrong password both fail', async () => {
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('both'), { rawKey: true, password: 'pw', kdf: FAST_KDF, ...SMALL })
  await assert.rejects(cryptoCore.decryptBuffer(output, { rawKey: cryptoCore.generateRawKey(), password: 'nope' }), { code: 'FKOB_AUTH' })
})

test('credential mismatches report which mode the file uses', async () => {
  const keyOnly = (await cryptoCore.encryptBuffer(Buffer.from('x'), { rawKey: true, ...SMALL })).output
  await assert.rejects(cryptoCore.decryptBuffer(keyOnly, { password: 'pw' }), /not encrypted with password mode/)
  const pwOnly = (await cryptoCore.encryptBuffer(Buffer.from('x'), { password: 'pw', kdf: FAST_KDF, ...SMALL })).output
  await assert.rejects(cryptoCore.decryptBuffer(pwOnly, { rawKey: cryptoCore.generateRawKey() }), /not encrypted with key mode/)
})

test('a session derives the password key once and reuses it for every file', async () => {
  const session = cryptoCore.createSession({ password: 'shared', kdf: FAST_KDF })
  const first = (await cryptoCore.encryptBuffer(Buffer.from('one'), { session, ...SMALL })).output
  const second = (await cryptoCore.encryptBuffer(Buffer.from('two'), { session, ...SMALL })).output

  const a = container.parseHeader(first)
  const b = container.parseHeader(second)
  assert.ok(a.passwordSlot.salt.equals(b.passwordSlot.salt), 'same salt means one derivation')
  assert.ok(!a.passwordSlot.wrapped.equals(b.passwordSlot.wrapped), 'each file still gets its own random data key')
  assert.ok(!a.noncePrefix.equals(b.noncePrefix))

  const reader = cryptoCore.createSession({ password: 'shared' })
  assert.strictEqual((await cryptoCore.decryptBuffer(first, { session: reader })).toString(), 'one')
  assert.strictEqual((await cryptoCore.decryptBuffer(second, { session: reader })).toString(), 'two')
  assert.strictEqual(reader._derived.size, 1, 'decrypt side caches the derivation too')
})

test('a rawKey of the wrong length is rejected', () => {
  assert.throws(() => cryptoCore.createSession({ rawKey: Buffer.alloc(16) }), /32 byte/)
})

test('rekeyBuffer changes the unlock method without touching the content', async () => {
  const plaintext = crypto.randomBytes(3500)
  const original = await cryptoCore.encryptBuffer(plaintext, { rawKey: true, ...SMALL })
  const result = await cryptoCore.rekeyBuffer(original.output, { rawKey: original.generatedRawKey }, { password: 'new-pass', kdf: FAST_KDF })

  const body = (buf) => buf.subarray(container.parseHeader(buf).headerLength)
  assert.ok(body(result.output).equals(body(original.output)), 'ciphertext body is byte for byte identical')
  assert.strictEqual(container.parseHeader(result.output).hasKeySlot, false)
  assert.ok((await cryptoCore.decryptBuffer(result.output, { password: 'new-pass' })).equals(plaintext))
  await assert.rejects(cryptoCore.decryptBuffer(result.output, { rawKey: original.generatedRawKey }))
})
