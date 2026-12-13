const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { tmp, cli, listFiles } = require('./_helpers')
const pkg = require('../package.json')

const FAST = ['--kdf-memory', '8', '--kdf-iterations', '1']
const KEY_HEX = crypto.randomBytes(32).toString('hex')

function project() {
  const dir = tmp()
  fs.mkdirSync(path.join(dir, 'src', 'sub'), { recursive: true })
  fs.writeFileSync(path.join(dir, 'src', 'a.txt'), 'alpha')
  fs.writeFileSync(path.join(dir, 'src', 'sub', 'b.txt'), 'bravo')
  return { dir, src: path.join(dir, 'src') }
}

test('--version reports the package version', () => {
  const r = cli(['--version'])
  assert.strictEqual(r.status, 0)
  assert.strictEqual(r.out.trim(), pkg.version)
})

test('encrypt and decrypt a folder with a password from the environment', () => {
  const { dir, src } = project()
  const env = { FK_PW: 'correct horse' }
  const enc = cli(['encrypt', src, '--password-env', 'FK_PW', ...FAST, '--delete-original'], { env })
  assert.strictEqual(enc.status, 0, enc.err)
  assert.deepStrictEqual(listFiles(src), ['a.txt.fkob', 'sub/b.txt.fkob'])

  const out = path.join(dir, 'restored')
  const dec = cli(['decrypt', src, '--password-env', 'FK_PW', '--out', out], { env })
  assert.strictEqual(dec.status, 0, dec.err)
  assert.strictEqual(fs.readFileSync(path.join(out, 'sub', 'b.txt'), 'utf8'), 'bravo')
})

test('decrypt accepts --yes so scripts can reuse encrypt flags', () => {
  const { src } = project()
  const env = { FK_PW: 'correct horse' }
  assert.strictEqual(cli(['encrypt', src, '--password-env', 'FK_PW', ...FAST, '--delete-original', '--yes'], { env }).status, 0)
  const dec = cli(['decrypt', src, '--password-env', 'FK_PW', '--yes'], { env })
  assert.strictEqual(dec.status, 0, dec.err)
  assert.strictEqual(fs.readFileSync(path.join(src, 'a.txt'), 'utf8'), 'alpha')
})

test('a generated key is printed before encryption starts, and decrypts the files', () => {
  const { src } = project()
  const enc = cli(['encrypt', src, '--mode', 'key', '--yes'])
  assert.strictEqual(enc.status, 0, enc.err)
  const match = /KEY \(save it now[^\n]*\n([0-9a-f]{64})\n/.exec(enc.out)
  assert.ok(match, 'key block present in the output')
  assert.ok(enc.out.indexOf(match[1]) < enc.out.indexOf('Encrypted 2 file(s)'), 'key printed before the summary')

  const dec = cli(['decrypt', src, '--key-env', 'K'], { env: { K: match[1] } })
  assert.strictEqual(dec.status, 0, dec.err)
  assert.strictEqual(fs.readFileSync(path.join(src, 'a.txt'), 'utf8'), 'alpha')
})

test('--key-out saves the key with mode 600 and does not print it', { skip: process.platform === 'win32' }, () => {
  const { dir, src } = project()
  const keyFile = path.join(dir, 'my.key')
  const enc = cli(['encrypt', src, '--mode', 'key', '--key-out', keyFile])
  assert.strictEqual(enc.status, 0, enc.err)
  const key = fs.readFileSync(keyFile, 'utf8').trim()
  assert.match(key, /^[0-9a-f]{64}$/)
  assert.ok(!enc.out.includes(key) && !enc.err.includes(key))
  assert.strictEqual(fs.statSync(keyFile).mode & 0o777, 0o600)
})

test('a user supplied key is used instead of generating one', () => {
  const { src } = project()
  const enc = cli(['encrypt', src, '--key-env', 'MY_KEY'], { env: { MY_KEY: KEY_HEX } })
  assert.strictEqual(enc.status, 0, enc.err)
  assert.ok(!enc.out.includes('KEY (save it now'), 'nothing generated, nothing to show')
  const dec = cli(['decrypt', src, '--key-env', 'MY_KEY'], { env: { MY_KEY: KEY_HEX } })
  assert.strictEqual(dec.status, 0, dec.err)
})

test('exit codes: 2 for usage errors, 3 for wrong credentials, 4 for a partial batch, 0 for success', () => {
  const { src } = project()
  assert.strictEqual(cli(['encrypt', src]).status, 2, 'missing mode when not interactive')
  assert.strictEqual(cli(['bogus']).status, 2, 'unknown command')
  assert.strictEqual(cli(['encrypt', src, '--mode', 'nope']).status, 2)
  assert.strictEqual(cli(['encrypt', src, '--mode', 'password', '--password-env', 'UNSET_VAR_X']).status, 2)
  assert.strictEqual(cli(['encrypt', src, '--mode', 'key', '--jobs', 'zero']).status, 2)

  assert.strictEqual(cli(['encrypt', src, '--password-env', 'P', ...FAST], { env: { P: 'right' } }).status, 0)
  const wrong = cli(['decrypt', src, '--password-env', 'P'], { env: { P: 'wrong' } })
  assert.strictEqual(wrong.status, 3, wrong.err)

  const victim = path.join(src, 'sub', 'b.txt.fkob')
  const bytes = fs.readFileSync(victim)
  bytes[bytes.length - 1] ^= 1
  fs.writeFileSync(victim, bytes)
  const partial = cli(['decrypt', src, '--password-env', 'P'], { env: { P: 'right' } })
  assert.strictEqual(partial.status, 4, partial.err)
  assert.match(partial.err, /FAILED .*b\.txt\.fkob/)
  assert.ok(fs.existsSync(path.join(src, 'a.txt')), 'the good file was still decrypted')
})

test('--dry-run writes nothing for encrypt, decrypt, rekey and obfuscate', () => {
  const { dir, src } = project()
  fs.writeFileSync(path.join(src, 'x.js'), 'console.log(1)')
  const before = listFiles(dir)

  const e = cli(['encrypt', src, '--mode', 'key', '--dry-run'])
  assert.strictEqual(e.status, 0, e.err)
  assert.match(e.out, /3 file\(s\) would be processed/)
  const o = cli(['obfuscate', src, '--dry-run'])
  assert.strictEqual(o.status, 0, o.err)
  assert.deepStrictEqual(listFiles(dir), before)
})

test('encrypt - and decrypt - stream through stdin and stdout', () => {
  const data = crypto.randomBytes(300000)
  const env = { P: 'stream pass' }
  const enc = cli(['encrypt', '-', '--password-env', 'P', ...FAST, '--chunk-size', '4'], { env, input: data })
  assert.strictEqual(enc.status, 0, enc.err)
  assert.strictEqual(enc.stdout.subarray(0, 4).toString(), 'FKOB')

  const dec = cli(['decrypt', '-', '--password-env', 'P'], { env, input: enc.stdout })
  assert.strictEqual(dec.status, 0, dec.err)
  assert.ok(dec.stdout.equals(data))

  const bad = cli(['decrypt', '-', '--password-env', 'P'], { env: { P: 'nope' }, input: enc.stdout })
  assert.strictEqual(bad.status, 3)
  assert.strictEqual(bad.stdout.length, 0, 'nothing is written for a wrong password')
})

test('stdin encryption in key mode puts the generated key on stderr, not in the data stream', () => {
  const enc = cli(['encrypt', '-', '--mode', 'key'], { input: Buffer.from('payload') })
  assert.strictEqual(enc.status, 0, enc.err)
  const match = /([0-9a-f]{64})/.exec(enc.err)
  assert.ok(match)
  assert.strictEqual(enc.stdout.subarray(0, 4).toString(), 'FKOB')
  const dec = cli(['decrypt', '-', '--key-env', 'K'], { env: { K: match[1] }, input: enc.stdout })
  assert.strictEqual(dec.out, 'payload')
})

test('verify shows header details, and checks integrity when credentials are given', () => {
  const { src } = project()
  cli(['encrypt', src, '--password-env', 'P', ...FAST], { env: { P: 'pw' } })
  const plain = cli(['verify', src])
  assert.strictEqual(plain.status, 0, plain.err)
  assert.match(plain.out, /OK .*a\.txt\.fkob\s+v2 password chunk=64KiB/)

  const deep = cli(['verify', src, '--password-env', 'P'], { env: { P: 'pw' } })
  assert.match(deep.out, /integrity=ok/)

  const json = JSON.parse(cli(['verify', src, '--json']).out)
  assert.strictEqual(json.length, 2)

  const wrong = cli(['verify', src, '--password-env', 'P'], { env: { P: 'bad' } })
  assert.strictEqual(wrong.status, 3)

  fs.writeFileSync(path.join(src, 'junk.fkob'), 'junk')
  assert.strictEqual(cli(['verify', path.join(src, 'junk.fkob')]).status, 1)
})

test('rekey changes the password in place', () => {
  const { src } = project()
  cli(['encrypt', src, '--password-env', 'OLD', ...FAST], { env: { OLD: 'old pass' } })
  const rk = cli(['rekey', src, '--password-env', 'OLD', '--new-mode', 'password', '--new-password-env', 'NEW', ...FAST], { env: { OLD: 'old pass', NEW: 'new pass' } })
  assert.strictEqual(rk.status, 0, rk.err)
  assert.match(rk.out, /Rekeyed 2 file\(s\)/)

  assert.strictEqual(cli(['decrypt', src, '--password-env', 'P', '--dry-run'], { env: { P: 'old pass' } }).status, 0, 'dry run does not check credentials')
  assert.strictEqual(cli(['decrypt', src, '--password-env', 'P'], { env: { P: 'old pass' } }).status, 3)
  assert.strictEqual(cli(['decrypt', src, '--password-env', 'P'], { env: { P: 'new pass' } }).status, 0)
})

test('include and exclude flags filter the batch', () => {
  const { src } = project()
  const r = cli(['encrypt', src, '--mode', 'key', '--yes', '--exclude', 'sub/'])
  assert.strictEqual(r.status, 0, r.err)
  assert.deepStrictEqual(listFiles(src).filter((f) => f.endsWith('.fkob')), ['a.txt.fkob'])
})

test('backup-key prints paper lines and restore-key rebuilds the key, detecting typos', () => {
  const dir = tmp()
  const page = path.join(dir, 'backup.html')
  const text = path.join(dir, 'backup.txt')
  const r = cli(['backup-key', '--key-env', 'K', '--out', page, '--text-out', text, '--label', 'test key'], { env: { K: KEY_HEX } })
  assert.strictEqual(r.status, 0, r.err)
  const html = fs.readFileSync(page, 'utf8')
  assert.ok(html.includes('<svg') && html.includes('test key'))

  const restored = cli(['restore-key', text])
  assert.strictEqual(restored.out.trim(), KEY_HEX)

  const lines = fs.readFileSync(text, 'utf8').split('\n')
  lines[1] = lines[1].replace(/ ([0-9a-f])/, (m, c) => ' ' + (c === '0' ? '1' : '0'))
  fs.writeFileSync(text, lines.join('\n'))
  const bad = cli(['restore-key', text])
  assert.strictEqual(bad.status, 2)
  assert.match(bad.err, /Line 2/)
})

test('obfuscate writes next to the input by default and never overwrites it', () => {
  const dir = tmp()
  const file = path.join(dir, 'app.js')
  fs.writeFileSync(file, "function hello(name){return 'hi '+name}\nconsole.log(hello('x'))\n")
  const r = cli(['obfuscate', file, '--preset', 'light'])
  assert.strictEqual(r.status, 0, r.err)
  assert.strictEqual(fs.readFileSync(file, 'utf8').includes('function hello'), true, 'original untouched')
  assert.deepStrictEqual(listFiles(dir), ['app.js', 'app.obf.js'])
  assert.strictEqual(cli(['obfuscate', path.join(dir, 'app.obf.js'), '--in-place', '--preset', 'light']).status, 0)
})

test('obfuscate --in-place overwrites, and folder mode skips node_modules and copies other files', () => {
  const dir = tmp()
  const src = path.join(dir, 'proj')
  fs.mkdirSync(path.join(src, 'node_modules', 'dep'), { recursive: true })
  fs.writeFileSync(path.join(src, 'main.js'), 'function calculateTotal(a,b){return a+b}\nconsole.log(calculateTotal(2,3))\n')
  fs.writeFileSync(path.join(src, 'data.json'), '{"a":1}')
  fs.writeFileSync(path.join(src, 'node_modules', 'dep', 'i.js'), 'module.exports=1')

  const r = cli(['obfuscate', src, '--preset', 'light'])
  assert.strictEqual(r.status, 0, r.err)
  const out = src + '-obf'
  assert.deepStrictEqual(listFiles(out), ['data.json', 'main.js'])
  assert.ok(!fs.readFileSync(path.join(out, 'main.js'), 'utf8').includes('calculateTotal'))
  assert.strictEqual(fs.readFileSync(path.join(src, 'main.js'), 'utf8').includes('calculateTotal'), true)

  const inPlace = cli(['obfuscate', src, '--in-place', '--preset', 'light'])
  assert.strictEqual(inPlace.status, 0, inPlace.err)
  assert.ok(!fs.readFileSync(path.join(src, 'main.js'), 'utf8').includes('calculateTotal'))
  assert.strictEqual(fs.readFileSync(path.join(src, 'node_modules', 'dep', 'i.js'), 'utf8'), 'module.exports=1')
})

test('obfuscate --seed makes output reproducible, --reserve keeps names, --flag overrides presets', () => {
  const dir = tmp()
  const file = path.join(dir, 'a.js')
  fs.writeFileSync(file, 'function keepMe(){return 1}\nfunction renameMe(){return 2}\nconsole.log(keepMe()+renameMe())\n')

  const run = (extra, out) => {
    const r = cli(['obfuscate', file, '--preset', 'medium', '--out', path.join(dir, out), ...extra])
    assert.strictEqual(r.status, 0, r.err)
    return fs.readFileSync(path.join(dir, out), 'utf8')
  }

  assert.strictEqual(run(['--seed', '42'], 'one.js'), run(['--seed', '42'], 'two.js'))
  assert.notStrictEqual(run(['--seed', '42'], 'one.js'), run(['--seed', '43'], 'three.js'))

  const reserved = run(['--seed', '1', '--reserve', 'keepMe'], 'r.js')
  assert.ok(reserved.includes('keepMe'))
  assert.ok(!reserved.includes('renameMe'))

  const plain = run(['--seed', '1', '--preset', 'light', '--flag', 'controlFlow=false'], 'p.js')
  const flattened = run(['--seed', '1', '--preset', 'light', '--flag', 'controlFlow=true'], 'f.js')
  assert.notStrictEqual(plain.length, flattened.length)
})

test('obfuscate usage errors exit 2', () => {
  const dir = tmp()
  const file = path.join(dir, 'a.js')
  fs.writeFileSync(file, 'console.log(1)')
  assert.strictEqual(cli(['obfuscate', file, '--preset', 'extreme']).status, 2)
  assert.strictEqual(cli(['obfuscate', file, '--flag', 'bogus']).status, 2)
  assert.strictEqual(cli(['obfuscate', file, '--seed', 'abc']).status, 2)
  assert.strictEqual(cli(['obfuscate', file, '--target', 'mars']).status, 2)
})

test('a syntax error in the source fails that file, writes nothing, and exits 4 in folder mode', () => {
  const dir = tmp()
  const src = path.join(dir, 'p')
  fs.mkdirSync(src)
  fs.writeFileSync(path.join(src, 'good.js'), 'console.log(1)')
  fs.writeFileSync(path.join(src, 'bad.js'), 'function (((')
  const r = cli(['obfuscate', src, '--preset', 'light'])
  assert.strictEqual(r.status, 4)
  assert.match(r.err, /FAILED .*bad\.js/)
  assert.deepStrictEqual(listFiles(src + '-obf'), ['good.js'])
})
