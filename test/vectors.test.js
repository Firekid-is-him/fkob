const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const cryptoCore = require('../src/crypto-core')
const streamCore = require('../src/stream-core')
const container = require('../src/container')
const { tmp } = require('./_helpers')

const dir = path.join(__dirname, 'vectors')
const vectors = JSON.parse(fs.readFileSync(path.join(dir, 'vectors.json'), 'utf8'))

function v2Plaintext() {
  return Buffer.from(Array.from({ length: vectors.v2.length }, (_, i) => i % 251))
}

test('known answer: version 1 files written by 0.1.0 still decrypt (key and password)', async () => {
  const data = fs.readFileSync(path.join(dir, vectors.v1.file))
  assert.strictEqual(container.parseHeader(data).version, 1)
  const key = Buffer.from(vectors.v1.keyHex, 'hex')
  assert.strictEqual((await cryptoCore.decryptBuffer(data, { rawKey: key })).toString(), vectors.v1.plaintextUtf8)
  assert.strictEqual((await cryptoCore.decryptBuffer(data, { password: vectors.v1.password })).toString(), vectors.v1.plaintextUtf8)
})

test('known answer: version 1 files decrypt through the streaming file API', async () => {
  const dest = path.join(tmp(), 'legacy.txt')
  const info = await streamCore.decryptFile(path.join(dir, vectors.v1.file), dest, { rawKey: Buffer.from(vectors.v1.keyHex, 'hex') })
  assert.strictEqual(info.version, 1)
  assert.strictEqual(fs.readFileSync(dest, 'utf8'), vectors.v1.plaintextUtf8)
})

test('known answer: version 2 vector decrypts with the key and with the password', async () => {
  const data = fs.readFileSync(path.join(dir, vectors.v2.file))
  const parsed = container.parseHeader(data)
  assert.strictEqual(parsed.version, 2)
  assert.strictEqual(parsed.chunkLog2, vectors.v2.chunkLog2)
  assert.deepStrictEqual({ ...parsed.kdf }, vectors.v2.kdf)

  const expected = v2Plaintext()
  assert.ok((await cryptoCore.decryptBuffer(data, { rawKey: Buffer.from(vectors.v2.keyHex, 'hex') })).equals(expected))
  assert.ok((await cryptoCore.decryptBuffer(data, { password: vectors.v2.password })).equals(expected))
})

test('known answer: version 2 vector decrypts through the streaming file API', async () => {
  const dest = path.join(tmp(), 'v2.bin')
  await streamCore.decryptFile(path.join(dir, vectors.v2.file), dest, { password: vectors.v2.password })
  assert.ok(fs.readFileSync(dest).equals(v2Plaintext()))
})

test('legacy files can be rekeyed, which upgrades them to version 2', async () => {
  const work = tmp()
  const file = path.join(work, 'legacy.fkob')
  fs.copyFileSync(path.join(dir, vectors.v1.file), file)
  await streamCore.rekeyFile(file, { rawKey: Buffer.from(vectors.v1.keyHex, 'hex') }, { password: 'upgraded', kdf: { memoryKiB: 8192, iterations: 1 } })
  const upgraded = fs.readFileSync(file)
  assert.strictEqual(container.parseHeader(upgraded).version, 2)
  assert.strictEqual((await cryptoCore.decryptBuffer(upgraded, { password: 'upgraded' })).toString(), vectors.v1.plaintextUtf8)
})
