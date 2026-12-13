const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const { execFileSync } = require('child_process')
const obf = require('../src/obfuscate-core')
const { tmp, listFiles, relPosix } = require('./_helpers')

function run(file) {
  return execFileSync(process.execPath, [file], { encoding: 'utf8' }).trim()
}

test('the same seed gives the same output, a different seed does not', () => {
  const source = 'function add(a,b){return a+b}\nconsole.log(add(1,2))'
  const a = obf.obfuscateCode(source, 'medium', undefined, { seed: 7 })
  const b = obf.obfuscateCode(source, 'medium', undefined, { seed: 7 })
  const c = obf.obfuscateCode(source, 'medium', undefined, { seed: 8 })
  assert.strictEqual(a, b)
  assert.notStrictEqual(a, c)
})

test('without a seed every run differs', () => {
  const source = 'function add(a,b){return a+b}\nconsole.log(add(1,2))'
  assert.notStrictEqual(obf.obfuscateCode(source, 'medium'), obf.obfuscateCode(source, 'medium'))
})

test('a non integer seed is rejected', () => {
  assert.throws(() => obf.obfuscateCode('1', 'light', undefined, { seed: 'abc' }), /Seed must be an integer/)
})

test('reserved names survive renaming', () => {
  const out = obf.obfuscateCode('function publicApi(){return 1}\nfunction internal(){return 2}\nconsole.log(publicApi()+internal())', 'light', undefined, { reserve: ['publicApi'] })
  assert.ok(out.includes('publicApi'))
  assert.ok(!out.includes('internal'))
})

test('ES module source is handled by the automatic source type fallback', () => {
  const source = "import { join } from 'node:path'\nexport function joinAll(a,b){return join(a,b)}\n"
  const out = obf.obfuscateCode(source, 'light')
  assert.ok(out.includes('import'))
  assert.ok(out.includes('export'))
})

test('.mjs files are obfuscated as modules and .cjs files as scripts', () => {
  const dir = tmp()
  fs.writeFileSync(path.join(dir, 'm.mjs'), "export const answer = () => 42\nconsole.log(answer())\n")
  fs.writeFileSync(path.join(dir, 'c.cjs'), "const answer = () => 42\nconsole.log(answer())\n")
  obf.obfuscateFile(path.join(dir, 'm.mjs'), path.join(dir, 'm.out.mjs'), 'light')
  obf.obfuscateFile(path.join(dir, 'c.cjs'), path.join(dir, 'c.out.cjs'), 'light')
  assert.strictEqual(run(path.join(dir, 'm.out.mjs')), '42')
  assert.strictEqual(run(path.join(dir, 'c.out.cjs')), '42')
})

test('a source with a syntax error throws and leaves an existing output file untouched', () => {
  const dir = tmp()
  fs.writeFileSync(path.join(dir, 'bad.js'), 'function (((')
  fs.writeFileSync(path.join(dir, 'out.js'), 'ORIGINAL')
  assert.throws(() => obf.obfuscateFile(path.join(dir, 'bad.js'), path.join(dir, 'out.js'), 'light'))
  assert.strictEqual(fs.readFileSync(path.join(dir, 'out.js'), 'utf8'), 'ORIGINAL')
  assert.deepStrictEqual(listFiles(dir), ['bad.js', 'out.js'], 'no temp files left')
})

test('a shebang line survives and the output still runs', () => {
  const dir = tmp()
  fs.writeFileSync(path.join(dir, 's.js'), "#!/usr/bin/env node\nconsole.log('shebang ok')\n")
  obf.obfuscateFile(path.join(dir, 's.js'), path.join(dir, 's.out.js'), 'light')
  assert.strictEqual(run(path.join(dir, 's.out.js')), 'shebang ok')
})

test('obfuscateFile in place keeps the file mode', { skip: process.platform === 'win32' }, () => {
  const dir = tmp()
  const file = path.join(dir, 'x.js')
  fs.writeFileSync(file, 'console.log(1)', { mode: 0o755 })
  fs.chmodSync(file, 0o755)
  obf.obfuscateFile(file, file, 'light')
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o755)
})

test('parseAdvancedFlagList understands booleans and rejects unknown names', () => {
  assert.deepStrictEqual(obf.parseAdvancedFlagList(['controlFlow', 'deadCode=false', 'rename=0', 'compact=true']), { controlFlow: true, deadCode: false, rename: false, compact: true })
  assert.throws(() => obf.parseAdvancedFlagList(['nope']), /Unknown obfuscation flag/)
})

test('renameGlobals can be turned off so top level names stay callable from other scripts', () => {
  const out = obf.obfuscateCode('function sharedHelper(){return 1}', 'light', { renameGlobals: false })
  assert.ok(out.includes('sharedHelper'))
})

test('target and source type are validated', () => {
  assert.throws(() => obf.obfuscateCode('1', 'light', undefined, { target: 'mars' }), /Unknown target/)
  assert.throws(() => obf.obfuscateCode('1', 'light', undefined, { sourceType: 'weird' }), /Unknown source type/)
  const nodeOut = obf.obfuscateCode('console.log(1)', 'light', undefined, { target: 'node' })
  assert.ok(nodeOut.length > 0)
})

test('obfuscatePath plans without writing, skips node_modules, and copies other files', () => {
  const dir = tmp()
  const src = path.join(dir, 'p')
  fs.mkdirSync(path.join(src, 'node_modules', 'd'), { recursive: true })
  fs.mkdirSync(path.join(src, 'lib'))
  fs.writeFileSync(path.join(src, 'lib', 'a.js'), 'console.log(1)')
  fs.writeFileSync(path.join(src, 'node_modules', 'd', 'i.js'), 'x')
  fs.writeFileSync(path.join(src, 'README.md'), '# hi')

  const dry = obf.obfuscatePath(src, { preset: 'light', dryRun: true })
  assert.deepStrictEqual(dry.plan.map((p) => `${p.type}:${relPosix(src, p.src)}`).sort(), ['copy:README.md', 'obfuscate:lib/a.js'])
  assert.deepStrictEqual(listFiles(dir), ['p/README.md', 'p/lib/a.js', 'p/node_modules/d/i.js'])

  const res = obf.obfuscatePath(src, { preset: 'light', out: path.join(dir, 'dist'), copyOthers: false })
  assert.deepStrictEqual(listFiles(path.join(dir, 'dist')), ['lib/a.js'])
  assert.strictEqual(res.failed.length, 0)
})

test('obfuscatePath never re-processes its own output folder', () => {
  const dir = tmp()
  fs.writeFileSync(path.join(dir, 'a.js'), 'console.log(1)')
  obf.obfuscatePath(dir, { preset: 'light', out: path.join(dir, 'dist') })
  const again = obf.obfuscatePath(dir, { preset: 'light', out: path.join(dir, 'dist') })
  assert.deepStrictEqual(again.plan.map((p) => relPosix(dir, p.src)), ['a.js'])
})
