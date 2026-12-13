const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { Readable, PassThrough } = require('stream')
const streamCore = require('../src/stream-core')
const cryptoCore = require('../src/crypto-core')
const container = require('../src/container')
const { tmp, FAST_KDF } = require('./_helpers')

async function collect(stream) {
  const parts = []
  for await (const chunk of stream) parts.push(chunk)
  return Buffer.concat(parts)
}

test('encryptFile and decryptFile round trip a multi chunk file', async () => {
  const dir = tmp()
  const src = path.join(dir, 'big.bin')
  fs.writeFileSync(src, crypto.randomBytes(3 * 1024 * 1024 + 77))

  const result = await streamCore.encryptFile(src, src + '.fkob', { rawKey: true })
  await streamCore.decryptFile(src + '.fkob', path.join(dir, 'out.bin'), { rawKey: result.generatedRawKey })
  assert.ok(fs.readFileSync(src).equals(fs.readFileSync(path.join(dir, 'out.bin'))))
})

test('zero byte files round trip', async () => {
  const dir = tmp()
  const src = path.join(dir, 'empty')
  fs.writeFileSync(src, '')
  const result = await streamCore.encryptFile(src, src + '.fkob', { rawKey: true })
  await streamCore.decryptFile(src + '.fkob', path.join(dir, 'out'), { rawKey: result.generatedRawKey })
  assert.strictEqual(fs.statSync(path.join(dir, 'out')).size, 0)
})

test('files written by the streaming API decrypt with the buffer API and the other way round', async () => {
  const dir = tmp()
  const src = path.join(dir, 'f.bin')
  const data = crypto.randomBytes(200000)
  fs.writeFileSync(src, data)

  const key = cryptoCore.generateRawKey()
  await streamCore.encryptFile(src, src + '.fkob', { rawKey: key, chunkLog2: 12 })
  assert.ok((await cryptoCore.decryptBuffer(fs.readFileSync(src + '.fkob'), { rawKey: key })).equals(data))

  const buffered = await cryptoCore.encryptBuffer(data, { rawKey: key, chunkLog2: 12 })
  fs.writeFileSync(path.join(dir, 'b.fkob'), buffered.output)
  await streamCore.decryptFile(path.join(dir, 'b.fkob'), path.join(dir, 'b.out'), { rawKey: key })
  assert.ok(fs.readFileSync(path.join(dir, 'b.out')).equals(data))
})

test('a failed decrypt leaves no partial output and no temp file, and keeps an existing destination', async () => {
  const dir = tmp()
  const src = path.join(dir, 'f.bin')
  fs.writeFileSync(src, crypto.randomBytes(300000))
  const result = await streamCore.encryptFile(src, src + '.fkob', { rawKey: true, chunkLog2: 12 })

  const tampered = Buffer.from(fs.readFileSync(src + '.fkob'))
  tampered[tampered.length - 50000] ^= 0xff
  fs.writeFileSync(path.join(dir, 't.fkob'), tampered)

  const dest = path.join(dir, 'existing.txt')
  fs.writeFileSync(dest, 'keep me')
  await assert.rejects(streamCore.decryptFile(path.join(dir, 't.fkob'), dest, { rawKey: result.generatedRawKey }), { code: 'FKOB_AUTH' })

  assert.strictEqual(fs.readFileSync(dest, 'utf8'), 'keep me')
  assert.ok(!fs.readdirSync(dir).some((name) => name.endsWith(streamCore.TMP_SUFFIX)), 'no temp files left behind')

  await assert.rejects(streamCore.decryptFile(src + '.fkob', path.join(dir, 'new.out'), { rawKey: cryptoCore.generateRawKey() }))
  assert.ok(!fs.existsSync(path.join(dir, 'new.out')))
})

test('a failed encrypt of a missing file leaves nothing behind', async () => {
  const dir = tmp()
  await assert.rejects(streamCore.encryptFile(path.join(dir, 'missing'), path.join(dir, 'missing.fkob'), { rawKey: true }))
  assert.deepStrictEqual(fs.readdirSync(dir), [])
})

test('encryptFile with verify decrypts the output and compares it', async () => {
  const dir = tmp()
  const src = path.join(dir, 'v.bin')
  fs.writeFileSync(src, crypto.randomBytes(100000))
  const result = await streamCore.encryptFile(src, src + '.fkob', { password: 'pw', kdf: FAST_KDF, verify: true })
  assert.strictEqual(result.generatedRawKey, null)
  assert.ok(fs.existsSync(src + '.fkob'))
})

test('encryptStream and decryptStream work on generic streams', async () => {
  const data = crypto.randomBytes(150000)
  const key = cryptoCore.generateRawKey()
  const encrypted = new PassThrough()
  const collected = collect(encrypted)
  await streamCore.encryptStream(Readable.from([data.subarray(0, 1000), data.subarray(1000)]), encrypted, { rawKey: key, chunkLog2: 11 })
  const encryptedBytes = await collected

  const decrypted = new PassThrough()
  const plain = collect(decrypted)
  const info = await streamCore.decryptStream(Readable.from([encryptedBytes.subarray(0, 7), encryptedBytes.subarray(7, 100), encryptedBytes.subarray(100)]), decrypted, { rawKey: key })
  assert.ok((await plain).equals(data))
  assert.strictEqual(info.version, 2)
})

test('decryptStream rejects input that is too short to hold a header', async () => {
  await assert.rejects(streamCore.decryptStream(Readable.from([Buffer.from('FKOB')]), new PassThrough(), { rawKey: cryptoCore.generateRawKey() }))
  await assert.rejects(streamCore.decryptStream(Readable.from([]), new PassThrough(), { rawKey: cryptoCore.generateRawKey() }))
  await assert.rejects(streamCore.decryptStream(Readable.from([Buffer.from('not an fkobf file at all, just text')]), new PassThrough(), { rawKey: cryptoCore.generateRawKey() }), /magic bytes/)
})

test('rekeyFile rewrites only the header of a version 2 file', async () => {
  const dir = tmp()
  const src = path.join(dir, 'r.bin')
  const data = crypto.randomBytes(500000)
  fs.writeFileSync(src, data)
  const first = await streamCore.encryptFile(src, src + '.fkob', { rawKey: true })

  const before = fs.readFileSync(src + '.fkob')
  const rekeyed = await streamCore.rekeyFile(src + '.fkob', { rawKey: first.generatedRawKey }, { rawKey: true, password: 'added', kdf: FAST_KDF })
  const after = fs.readFileSync(src + '.fkob')

  const body = (buf) => buf.subarray(container.parseHeader(buf).headerLength)
  assert.ok(body(before).equals(body(after)), 'content bytes untouched')

  await streamCore.decryptFile(src + '.fkob', path.join(dir, 'a.out'), { rawKey: rekeyed.generatedRawKey })
  await streamCore.decryptFile(src + '.fkob', path.join(dir, 'b.out'), { password: 'added' })
  assert.ok(fs.readFileSync(path.join(dir, 'a.out')).equals(data))
  assert.ok(fs.readFileSync(path.join(dir, 'b.out')).equals(data))
  await assert.rejects(streamCore.decryptFile(src + '.fkob', path.join(dir, 'c.out'), { rawKey: first.generatedRawKey }))
})

test('rekeyFile with the wrong current key leaves the file untouched', async () => {
  const dir = tmp()
  const src = path.join(dir, 'r.bin')
  fs.writeFileSync(src, 'content')
  await streamCore.encryptFile(src, src + '.fkob', { rawKey: true })
  const before = fs.readFileSync(src + '.fkob')
  await assert.rejects(streamCore.rekeyFile(src + '.fkob', { rawKey: cryptoCore.generateRawKey() }, { password: 'x', kdf: FAST_KDF }))
  assert.ok(fs.readFileSync(src + '.fkob').equals(before))
  assert.ok(!fs.readdirSync(dir).some((name) => name.endsWith(streamCore.TMP_SUFFIX)))
})

test('inspectFile reports header details without any key', async () => {
  const dir = tmp()
  const src = path.join(dir, 'i.bin')
  fs.writeFileSync(src, 'x')
  await streamCore.encryptFile(src, src + '.fkob', { rawKey: true, password: 'pw', kdf: FAST_KDF, chunkLog2: 12 })
  const info = await streamCore.inspectFile(src + '.fkob')
  assert.strictEqual(info.version, 2)
  assert.strictEqual(info.hasKeySlot, true)
  assert.strictEqual(info.hasPasswordSlot, true)
  assert.strictEqual(info.chunkSize, 4096)
  assert.deepStrictEqual(info.kdf, FAST_KDF)
})

test('atomicWriteBuffer replaces a file in one step', async () => {
  const dir = tmp()
  const target = path.join(dir, 'a.txt')
  fs.writeFileSync(target, 'old')
  await streamCore.atomicWriteBuffer(target, Buffer.from('new'))
  assert.strictEqual(fs.readFileSync(target, 'utf8'), 'new')
  assert.deepStrictEqual(fs.readdirSync(dir), ['a.txt'])
})
