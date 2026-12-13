const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const AdmZip = require('adm-zip')
const zipHandler = require('../src/zip-handler')
const cryptoCore = require('../src/crypto-core')
const { tmp, FAST_KDF } = require('./_helpers')

function makeZip(entries) {
  const dir = tmp()
  const zipPath = path.join(dir, 'in.zip')
  const zip = new AdmZip()
  for (const [name, data] of Object.entries(entries)) zip.addFile(name, data)
  zip.writeZip(zipPath)
  return { dir, zipPath }
}

test('regression: a normal entry that starts with the filename marker is not rewritten on decrypt', async () => {
  const name = Buffer.from('renamed.txt')
  const length = Buffer.alloc(2)
  length.writeUInt16BE(name.length)
  const content = Buffer.concat([Buffer.from('FKNM'), length, name, Buffer.from('REAL DATA')])

  const { dir, zipPath } = makeZip({ 'orig.bin': content })
  const encPath = await zipHandler.encryptZip(zipPath, { rawKey: true, onKeyGenerated: (k) => { zipHandler._key = k } })
  const out = await zipHandler.decryptZip(encPath, { rawKey: zipHandler._key, outPath: path.join(dir, 'out.zip') })
  const entry = new AdmZip(out).getEntries()[0]
  assert.strictEqual(entry.entryName, 'orig.bin')
  assert.ok(entry.getData().equals(content))
})

test('hidden names are stored in the authenticated payload and restored by the header flag', async () => {
  const { dir, zipPath } = makeZip({ 'secret/plan.txt': Buffer.from('plan'), 'b.txt': Buffer.from('b') })
  let key
  const encPath = await zipHandler.encryptZip(zipPath, { rawKey: true, hideNames: true, onKeyGenerated: (k) => { key = k } })
  const names = new AdmZip(encPath).getEntries().map((e) => e.entryName).sort()
  assert.deepStrictEqual(names, ['0001.fkob', '0002.fkob'])

  const out = await zipHandler.decryptZip(encPath, { rawKey: key, outPath: path.join(dir, 'out.zip') })
  const restored = new AdmZip(out).getEntries().map((e) => e.entryName).sort()
  assert.deepStrictEqual(restored, ['b.txt', 'secret/plan.txt'])
})

test('a hidden-name payload with a path traversal name is rejected', async () => {
  const key = cryptoCore.generateRawKey()
  const payload = zipHandler.encodeNamedPayload('../../evil.txt', Buffer.from('x'))
  const { output } = await cryptoCore.encryptBuffer(payload, { rawKey: key, named: true })
  const dir = tmp()
  const zipPath = path.join(dir, 'evil.fkob.zip')
  const zip = new AdmZip()
  zip.addFile('0001.fkob', output)
  zip.writeZip(zipPath)
  await assert.rejects(zipHandler.decryptZip(zipPath, { rawKey: key, outPath: path.join(dir, 'o.zip') }), /Unsafe entry name/)
})

test('safeEntryName rejects traversal, drive letters, empty names and null bytes', () => {
  for (const bad of ['../x', 'a/../../x', 'C:/x', 'C:\\x', '', '/', 'a\0b']) {
    assert.throws(() => zipHandler.safeEntryName(bad), /Unsafe entry name/, JSON.stringify(bad))
  }
  assert.strictEqual(zipHandler.safeEntryName('/abs/path.txt'), 'abs/path.txt')
  assert.strictEqual(zipHandler.safeEntryName('dir\\file.txt'), 'dir/file.txt')
})

test('zip bomb guard: an entry that declares more than the limit is rejected before it is inflated', async () => {
  const { zipPath } = makeZip({ 'zeros.bin': Buffer.alloc(20 * 1024 * 1024) })
  assert.ok(fs.statSync(zipPath).size < 100000, 'the zip is tiny but inflates to 20 MB')
  await assert.rejects(
    zipHandler.encryptZip(zipPath, { rawKey: true, limits: { maxEntrySize: 1024 * 1024 } }),
    { code: 'FKOB_ZIP_LIMIT' }
  )
})

test('total size and entry count limits are enforced', async () => {
  const { zipPath } = makeZip({ 'a.bin': Buffer.alloc(600), 'b.bin': Buffer.alloc(600) })
  await assert.rejects(zipHandler.encryptZip(zipPath, { rawKey: true, limits: { maxTotalSize: 1000 } }), { code: 'FKOB_ZIP_LIMIT' })
  await assert.rejects(zipHandler.encryptZip(zipPath, { rawKey: true, limits: { maxEntries: 1 } }), { code: 'FKOB_ZIP_LIMIT' })
})

test('entries within the limits are processed normally', async () => {
  const { dir, zipPath } = makeZip({ 'a.bin': Buffer.alloc(600, 1) })
  const out = await zipHandler.encryptZip(zipPath, { password: 'pw', kdf: FAST_KDF, limits: { maxEntrySize: 1000 }, outPath: path.join(dir, 'x.fkob.zip') })
  assert.ok(fs.existsSync(out))
})

test('non-fkob entries are skipped and reported through onSkip', async () => {
  const key = cryptoCore.generateRawKey()
  const { output } = await cryptoCore.encryptBuffer(Buffer.from('real'), { rawKey: key })
  const dir = tmp()
  const zipPath = path.join(dir, 'mixed.fkob.zip')
  const zip = new AdmZip()
  zip.addFile('good.txt.fkob', output)
  zip.addFile('readme.txt', Buffer.from('plain'))
  zip.writeZip(zipPath)

  const skipped = []
  const out = await zipHandler.decryptZip(zipPath, { rawKey: key, outPath: path.join(dir, 'o.zip'), onSkip: (n) => skipped.push(n) })
  assert.deepStrictEqual(skipped, ['readme.txt'])
  assert.deepStrictEqual(new AdmZip(out).getEntries().map((e) => e.entryName), ['good.txt'])
})

test('verify option round trips every entry before writing the output', async () => {
  const { dir, zipPath } = makeZip({ 'a.txt': Buffer.from('a'), 'b.txt': Buffer.from('b') })
  const out = await zipHandler.encryptZip(zipPath, { password: 'pw', kdf: FAST_KDF, verify: true, outPath: path.join(dir, 'v.fkob.zip') })
  assert.strictEqual(new AdmZip(out).getEntries().length, 2)
})

test('one password derivation is shared across all zip entries', async () => {
  const { dir, zipPath } = makeZip({ 'a.txt': Buffer.from('a'), 'b.txt': Buffer.from('b'), 'c.txt': Buffer.from('c') })
  const out = await zipHandler.encryptZip(zipPath, { password: 'pw', kdf: FAST_KDF, outPath: path.join(dir, 's.fkob.zip') })
  const container = require('../src/container')
  const salts = new AdmZip(out).getEntries().map((e) => container.parseHeader(e.getData()).passwordSlot.salt.toString('hex'))
  assert.strictEqual(new Set(salts).size, 1)
})
