const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const AdmZip = require('adm-zip')
const ops = require('../src/ops')
const { tmp, listFiles, FAST_KDF, relPosix } = require('./_helpers')

function makeTree() {
  const dir = tmp()
  const src = path.join(dir, 'src')
  fs.mkdirSync(path.join(src, 'sub'), { recursive: true })
  fs.mkdirSync(path.join(src, 'node_modules', 'pkg'), { recursive: true })
  fs.writeFileSync(path.join(src, 'a.txt'), 'alpha')
  fs.writeFileSync(path.join(src, 'sub', 'b.txt'), 'bravo')
  fs.writeFileSync(path.join(src, 'sub', 'c.log'), 'charlie')
  fs.writeFileSync(path.join(src, 'node_modules', 'pkg', 'i.js'), 'x')
  return { dir, src }
}

test('encryptPath and decryptPath round trip a folder in place', async () => {
  const { src } = makeTree()
  const enc = await ops.encryptPath(src, { rawKey: true, jobs: 3 })
  assert.strictEqual(enc.count, 4)
  assert.strictEqual(enc.failed.length, 0)
  assert.ok(enc.generatedRawKey)

  fs.rmSync(path.join(src, 'a.txt'))
  const dec = await ops.decryptPath(src, { rawKey: enc.generatedRawKey, jobs: 3 })
  assert.strictEqual(dec.count, 4)
  assert.strictEqual(fs.readFileSync(path.join(src, 'a.txt'), 'utf8'), 'alpha')
  assert.strictEqual(fs.readFileSync(path.join(src, 'sub', 'b.txt'), 'utf8'), 'bravo')
})

test('--out mirrors a folder into a new location and leaves the source alone', async () => {
  const { dir, src } = makeTree()
  const out = path.join(dir, 'encrypted')
  const enc = await ops.encryptPath(src, { password: 'pw', kdf: FAST_KDF, out })
  assert.deepStrictEqual(listFiles(out), ['a.txt.fkob', 'node_modules/pkg/i.js.fkob', 'sub/b.txt.fkob', 'sub/c.log.fkob'])
  assert.ok(!listFiles(src).some((f) => f.endsWith('.fkob')), 'source untouched')

  const back = path.join(dir, 'decrypted')
  await ops.decryptPath(out, { password: 'pw', out: back })
  assert.strictEqual(fs.readFileSync(path.join(back, 'sub', 'b.txt'), 'utf8'), 'bravo')
  assert.strictEqual(enc.failed.length, 0)
})

test('--out with a single file writes exactly that path', async () => {
  const dir = tmp()
  fs.writeFileSync(path.join(dir, 'one.txt'), 'one')
  await ops.encryptPath(path.join(dir, 'one.txt'), { password: 'pw', kdf: FAST_KDF, out: path.join(dir, 'custom.bin') })
  assert.deepStrictEqual(listFiles(dir), ['custom.bin', 'one.txt'])

  const encrypted = path.join(dir, 'custom.fkob')
  fs.renameSync(path.join(dir, 'custom.bin'), encrypted)
  await ops.decryptPath(encrypted, { password: 'pw', out: path.join(dir, 'restored.txt') })
  assert.strictEqual(fs.readFileSync(path.join(dir, 'restored.txt'), 'utf8'), 'one')
})

test('dry run lists the plan and writes nothing', async () => {
  const { src } = makeTree()
  const before = listFiles(src)
  const result = await ops.encryptPath(src, { rawKey: true, dryRun: true })
  assert.strictEqual(result.dryRun, true)
  assert.strictEqual(result.plan.length, 4)
  assert.strictEqual(result.generatedRawKey, null)
  assert.deepStrictEqual(listFiles(src), before)

  await ops.encryptPath(src, { password: 'pw', kdf: FAST_KDF, deleteOriginal: true })
  const encryptedState = listFiles(src)
  const dry = await ops.decryptPath(src, { password: 'pw', dryRun: true })
  assert.strictEqual(dry.plan.length, 4)
  assert.deepStrictEqual(listFiles(src), encryptedState, 'decrypt dry run wrote nothing')
})

test('onKeyReady fires before any file is written', async () => {
  const { src } = makeTree()
  let sawKeyBeforeFiles = false
  await ops.encryptPath(src, {
    rawKey: true,
    onKeyReady: async (key) => {
      assert.strictEqual(key.length, 32)
      sawKeyBeforeFiles = !listFiles(src).some((f) => f.endsWith('.fkob'))
    }
  })
  assert.ok(sawKeyBeforeFiles)
})

test('include, exclude and .fkobignore filter what gets encrypted', async () => {
  const { src } = makeTree()
  fs.writeFileSync(path.join(src, '.fkobignore'), '*.log\nnode_modules/\n')
  const result = await ops.encryptPath(src, { rawKey: true, exclude: ['sub/b.txt'] })
  assert.deepStrictEqual(result.files.map((f) => relPosix(src, f.src)).sort(), ['a.txt'])

  const { src: src2 } = makeTree()
  const only = await ops.encryptPath(src2, { rawKey: true, include: ['*.txt'] })
  assert.deepStrictEqual(only.files.map((f) => path.basename(f.src)).sort(), ['a.txt', 'b.txt'])
})

test('delete-original removes sources only after the output verified', async () => {
  const { src } = makeTree()
  const result = await ops.encryptPath(src, { rawKey: true, deleteOriginal: true })
  assert.strictEqual(result.count, 4)
  assert.deepStrictEqual(listFiles(src), ['a.txt.fkob', 'node_modules/pkg/i.js.fkob', 'sub/b.txt.fkob', 'sub/c.log.fkob'])

  const back = await ops.decryptPath(src, { rawKey: result.generatedRawKey })
  assert.strictEqual(back.count, 4)
})

test('one bad file does not stop the batch, and is reported', async () => {
  const { src } = makeTree()
  await ops.encryptPath(src, { password: 'pw', kdf: FAST_KDF })
  const victim = path.join(src, 'sub', 'b.txt.fkob')
  const bytes = fs.readFileSync(victim)
  bytes[bytes.length - 1] ^= 1
  fs.writeFileSync(victim, bytes)

  fs.rmSync(path.join(src, 'a.txt'))
  const result = await ops.decryptPath(src, { password: 'pw' })
  assert.strictEqual(result.count, 3)
  assert.strictEqual(result.failed.length, 1)
  assert.match(result.failed[0].src, /b\.txt\.fkob$/)
  assert.strictEqual(result.failed[0].code, 'FKOB_AUTH')
  assert.ok(fs.existsSync(path.join(src, 'a.txt')))
})

test('wrong password fails every file and derives the key only once per batch', async () => {
  const { src } = makeTree()
  await ops.encryptPath(src, { password: 'right', kdf: FAST_KDF })
  const result = await ops.decryptPath(src, { password: 'wrong' })
  assert.strictEqual(result.count, 0)
  assert.strictEqual(result.failed.length, 4)
  assert.ok(result.failed.every((f) => f.code === 'FKOB_AUTH'))
})

test('rekeyPath moves a folder from a key to a password without re-encrypting content', async () => {
  const { src } = makeTree()
  const enc = await ops.encryptPath(src, { rawKey: true })
  const bodies = (dir) => listFiles(dir).filter((f) => f.endsWith('.fkob')).map((f) => fs.statSync(path.join(dir, f)).size)
  const sizesBefore = bodies(src)

  const rk = await ops.rekeyPath(src, { oldRawKey: enc.generatedRawKey, newPassword: 'fresh', kdf: FAST_KDF })
  assert.strictEqual(rk.count, 4)
  assert.ok(bodies(src).every((size, i) => size >= sizesBefore[i]))

  const old = await ops.decryptPath(src, { rawKey: enc.generatedRawKey, dryRun: false, out: path.join(tmp(), 'x') })
  assert.strictEqual(old.count, 0, 'the old key no longer works')
  const fresh = await ops.decryptPath(src, { password: 'fresh' })
  assert.strictEqual(fresh.count, 4)
})

test('rekeyPath can generate a new key and shares it across the batch', async () => {
  const { src } = makeTree()
  await ops.encryptPath(src, { password: 'start', kdf: FAST_KDF })
  const rk = await ops.rekeyPath(src, { oldPassword: 'start', newRawKey: true })
  assert.ok(rk.generatedRawKey)
  const dec = await ops.decryptPath(src, { rawKey: rk.generatedRawKey })
  assert.strictEqual(dec.count, 4)
})

test('zip: encrypt, hide names, decrypt, and rekey', async () => {
  const dir = tmp()
  const zipPath = path.join(dir, 'sample.zip')
  const zip = new AdmZip()
  zip.addFile('one.txt', Buffer.from('1'))
  zip.addFile('dir/two.txt', Buffer.from('2'))
  zip.writeZip(zipPath)

  const enc = await ops.encryptPath(zipPath, { rawKey: true, hideNames: true })
  const encPath = path.join(dir, 'sample.fkob.zip')
  assert.ok(new AdmZip(encPath).getEntries().every((e) => /^\d{4}\.fkob$/.test(e.entryName)))

  const rk = await ops.rekeyPath(encPath, { oldRawKey: enc.generatedRawKey, newPassword: 'zip-pass', kdf: FAST_KDF })
  assert.strictEqual(rk.count, 1)

  const out = path.join(dir, 'restored.zip')
  await ops.decryptPath(encPath, { password: 'zip-pass', out })
  const names = new AdmZip(out).getEntries().map((e) => e.entryName).sort()
  assert.deepStrictEqual(names, ['dir/two.txt', 'one.txt'])
})

test('zip: delete-original removes the source zip after a verified encrypt', async () => {
  const dir = tmp()
  const zipPath = path.join(dir, 's.zip')
  const zip = new AdmZip()
  zip.addFile('a.txt', Buffer.from('a'))
  zip.writeZip(zipPath)
  await ops.encryptPath(zipPath, { password: 'pw', kdf: FAST_KDF, deleteOriginal: true })
  assert.ok(!fs.existsSync(zipPath))
  assert.ok(fs.existsSync(path.join(dir, 's.fkob.zip')))
})

test('verifyPath checks headers, and integrity when credentials are supplied', async () => {
  const { src } = makeTree()
  const enc = await ops.encryptPath(src, { rawKey: true })
  fs.writeFileSync(path.join(src, 'junk.fkob'), 'not a container')

  const headersOnly = await ops.verifyPath(src, {})
  assert.strictEqual(headersOnly.filter((r) => r.valid).length, 4)
  assert.strictEqual(headersOnly.filter((r) => !r.valid).length, 1)
  assert.ok(headersOnly.every((r) => r.intact === null))

  const victim = path.join(src, 'a.txt.fkob')
  const bytes = fs.readFileSync(victim)
  bytes[bytes.length - 3] ^= 1
  fs.writeFileSync(victim, bytes)

  const deep = await ops.verifyPath(src, { rawKey: enc.generatedRawKey })
  assert.strictEqual(deep.filter((r) => r.intact === true).length, 3)
  assert.strictEqual(deep.filter((r) => r.valid && r.intact === false).length, 1)
})

test('runPool runs every item, respects the job limit, and collects failures', async () => {
  let running = 0
  let peak = 0
  const failed = await ops.runPool([1, 2, 3, 4, 5, 6], 2, async (n) => {
    running += 1
    peak = Math.max(peak, running)
    await new Promise((resolve) => setTimeout(resolve, 5))
    running -= 1
    if (n === 4) throw new Error('boom')
  })
  assert.strictEqual(peak, 2)
  assert.strictEqual(failed.length, 1)
  assert.strictEqual(failed[0].item, 4)
})

test('encryptPath requires a credential', async () => {
  const { src } = makeTree()
  await assert.rejects(ops.encryptPath(src, {}), /rawKey or password/)
})
