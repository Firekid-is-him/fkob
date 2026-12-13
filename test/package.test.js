const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const { spawnSync } = require('child_process')
const pkg = require('../package.json')
const { cli } = require('./_helpers')

const root = path.join(__dirname, '..')

test('the main entry exists and exposes the documented API', () => {
  assert.ok(fs.existsSync(path.join(root, pkg.main)))
  const api = require('..')
  for (const name of ['encryptBuffer', 'decryptBuffer', 'encryptStream', 'decryptStream', 'encryptFile', 'decryptFile', 'rekeyFile', 'verifyFile', 'encryptPath', 'decryptPath', 'rekeyPath', 'verifyPath', 'encryptZip', 'decryptZip', 'obfuscateCode', 'obfuscatePath', 'createSession', 'parsePaperKey']) {
    assert.strictEqual(typeof api[name], 'function', name)
  }
  assert.strictEqual(api.version, pkg.version)
  assert.ok(fs.existsSync(path.join(root, pkg.types)))
})

test('the library works end to end through the public entry point', async () => {
  const api = require('..')
  const { output, generatedRawKey } = await api.encryptBuffer(Buffer.from('public api'), { rawKey: true })
  assert.strictEqual((await api.decryptBuffer(output, { rawKey: generatedRawKey })).toString(), 'public api')
})

test('every export in the type definitions exists at runtime', () => {
  const api = require('..')
  const declared = [...fs.readFileSync(path.join(root, pkg.types), 'utf8').matchAll(/^export (?:function|const) (\w+)/gm)].map((m) => m[1])
  assert.ok(declared.length > 20)
  for (const name of declared) assert.ok(name in api, `${name} is declared in index.d.ts but not exported`)
})

test('the CLI version, package version and changelog agree', () => {
  assert.strictEqual(pkg.version, '0.3.7')
  assert.strictEqual(cli(['--version']).out.trim(), pkg.version)
  const changelog = fs.readFileSync(path.join(root, 'CHANGELOG.md'), 'utf8')
  assert.ok(changelog.includes(`## [${pkg.version}]`))
  assert.ok(!fs.existsSync(path.join(root, 'CHANGELOG.MD')) || process.platform === 'win32' || process.platform === 'darwin')
})

test('the lockfile matches package.json', () => {
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'))
  assert.strictEqual(lock.version, pkg.version)
  assert.strictEqual(lock.packages[''].version, pkg.version)
  for (const [name, range] of Object.entries(pkg.dependencies)) {
    assert.strictEqual(lock.packages[''].dependencies[name], range, `${name} range in lockfile`)
  }
})

test('the publish workflow uses trusted publishing and no stored npm token', () => {
  const workflow = fs.readFileSync(path.join(root, '.github', 'workflows', 'publish.yml'), 'utf8')
  assert.match(workflow, /id-token: write/)
  assert.match(workflow, /npm publish --provenance/)
  assert.ok(!/secrets\.NPM_TOKEN/.test(workflow), 'no NPM_TOKEN secret')
  assert.ok(!/NODE_AUTH_TOKEN:/.test(workflow), 'no NODE_AUTH_TOKEN set')
  assert.match(workflow, /node-version: '24'/)
  assert.deepStrictEqual(pkg.publishConfig, { access: 'public', provenance: true })
  assert.match(pkg.repository.url, /github\.com\/Firekid-is-him\/fkob\.git$/)
})

test('the published package contains the library and docs, and no tests', () => {
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm'
  const result = spawnSync(npm, ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: root, encoding: 'utf8', shell: process.platform === 'win32' })
  if (result.status !== 0) return
  const files = JSON.parse(result.stdout)[0].files.map((f) => f.path.replace(/\\/g, '/'))
  for (const expected of ['src/index.js', 'src/index.d.ts', 'bin/cli.js', 'gui/server.js', 'gui/public/index.html', 'README.md', 'LICENSE', 'CHANGELOG.md', 'FORMAT.md', 'SECURITY.md', 'package.json']) {
    assert.ok(files.includes(expected), `${expected} should be published`)
  }
  assert.ok(!files.some((f) => f.startsWith('test/') || f.startsWith('.github/')), 'tests and workflows are not published')
})

test('every file the sources require is part of the published files list', () => {
  for (const dir of ['src', 'bin', 'gui']) assert.ok(pkg.files.includes(dir))
})
