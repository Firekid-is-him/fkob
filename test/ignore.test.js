const test = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const ignore = require('../src/ignore')
const archive = require('../src/archive')
const { tmp, listFiles, relPosix } = require('./_helpers')

test('plain names match at any depth, anchored patterns only at the root', () => {
  const filter = ignore.createFilter({ exclude: ['secret.txt', '/rootonly.txt'] })
  assert.strictEqual(filter.acceptsFile('secret.txt'), false)
  assert.strictEqual(filter.acceptsFile('a/b/secret.txt'), false)
  assert.strictEqual(filter.acceptsFile('rootonly.txt'), false)
  assert.strictEqual(filter.acceptsFile('a/rootonly.txt'), true)
})

test('directory patterns prune whole trees', () => {
  const filter = ignore.createFilter({ exclude: ['node_modules/', 'build/cache/'] })
  assert.strictEqual(filter.acceptsDir('node_modules'), false)
  assert.strictEqual(filter.acceptsDir('pkg/node_modules'), false)
  assert.strictEqual(filter.acceptsFile('node_modules/x/y.js'), false)
  assert.strictEqual(filter.acceptsFile('build/cache/z'), false)
  assert.strictEqual(filter.acceptsFile('build/out/z'), true)
  assert.strictEqual(filter.acceptsFile('node_modules'), true, 'a file named like a dir-only pattern is not pruned')
})

test('globs support *, ?, and **', () => {
  const filter = ignore.createFilter({ exclude: ['*.log', 'tmp/**/*.bak', 'file?.txt'] })
  assert.strictEqual(filter.acceptsFile('a.log'), false)
  assert.strictEqual(filter.acceptsFile('deep/dir/a.log'), false)
  assert.strictEqual(filter.acceptsFile('tmp/x/y/z.bak'), false)
  assert.strictEqual(filter.acceptsFile('tmp/z.bak'), false)
  assert.strictEqual(filter.acceptsFile('other/z.bak'), true)
  assert.strictEqual(filter.acceptsFile('file1.txt'), false)
  assert.strictEqual(filter.acceptsFile('file12.txt'), true)
})

test('negation re-includes a file excluded by an earlier pattern', () => {
  const filter = ignore.createFilter({ exclude: ['*.txt', '!keep.txt'] })
  assert.strictEqual(filter.acceptsFile('drop.txt'), false)
  assert.strictEqual(filter.acceptsFile('keep.txt'), true)
})

test('include limits files to matching patterns', () => {
  const filter = ignore.createFilter({ include: ['*.js', 'docs/**'] })
  assert.strictEqual(filter.acceptsFile('a.js'), true)
  assert.strictEqual(filter.acceptsFile('src/a.js'), true)
  assert.strictEqual(filter.acceptsFile('docs/readme.md'), true)
  assert.strictEqual(filter.acceptsFile('a.txt'), false)
})

test('comments and blank lines are ignored, regex characters are literal', () => {
  const filter = ignore.createFilter({ ignoreLines: ['# comment', '', 'a+b(1).txt'] })
  assert.strictEqual(filter.acceptsFile('a+b(1).txt'), false)
  assert.strictEqual(filter.acceptsFile('aab(1).txt'), true)
})

test('.fkobignore in the target folder is honoured and is never itself processed', () => {
  const dir = tmp()
  fs.mkdirSync(path.join(dir, 'private'))
  fs.writeFileSync(path.join(dir, 'private', 'x.txt'), 'x')
  fs.writeFileSync(path.join(dir, 'keep.txt'), 'k')
  fs.writeFileSync(path.join(dir, 'skip.log'), 's')
  fs.writeFileSync(path.join(dir, ignore.IGNORE_FILE_NAME), 'private/\n*.log\n')

  assert.deepStrictEqual(listFiles(dir).filter((f) => f !== '.fkobignore'), ['keep.txt', 'private/x.txt', 'skip.log'])
  const targets = archive.collectTargetsForEncrypt(dir).map((f) => relPosix(dir, f))
  assert.deepStrictEqual(targets, ['keep.txt'])

  const all = archive.collectTargetsForEncrypt(dir, { useIgnoreFile: false }).map((f) => relPosix(dir, f)).sort()
  assert.deepStrictEqual(all, ['keep.txt', 'private/x.txt', 'skip.log'])
})

test('temp artifacts from interrupted runs are never picked up', () => {
  const dir = tmp()
  fs.writeFileSync(path.join(dir, 'a.txt'), 'a')
  fs.writeFileSync(path.join(dir, '.a.txt.deadbeef.fkobtmp'), 'partial')
  assert.deepStrictEqual(archive.collectTargetsForEncrypt(dir).map((f) => path.basename(f)), ['a.txt'])
})
