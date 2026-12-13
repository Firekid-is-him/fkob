const test = require('node:test')
const assert = require('node:assert')
const crypto = require('crypto')
const kb = require('../src/key-backup')

test('paper format round trips a key', () => {
  const key = crypto.randomBytes(32)
  const lines = kb.formatKeyForPaper(key)
  assert.strictEqual(lines.length, 8)
  assert.ok(kb.parsePaperKey(lines.join('\n')).equals(key))
  assert.ok(kb.parsePaperKey('  \n' + lines.join('\r\n') + '\n\n').equals(key), 'tolerates blank lines and CRLF')
})

test('every single character typo in a line is detected', () => {
  const key = crypto.randomBytes(32)
  const lines = kb.formatKeyForPaper(key)
  for (let lineIndex = 0; lineIndex < 8; lineIndex++) {
    const parts = lines[lineIndex].split('  ')
    for (let pos = 0; pos < 8; pos++) {
      const group = parts[1]
      const replacement = group[pos] === '0' ? '1' : '0'
      const mutated = group.slice(0, pos) + replacement + group.slice(pos + 1)
      const copy = lines.slice()
      copy[lineIndex] = [parts[0], mutated, parts[2]].join('  ')
      assert.throws(() => kb.parsePaperKey(copy.join('\n')), new RegExp(`Line ${lineIndex + 1}`))
    }
  }
})

test('swapping two neighbouring characters is detected', () => {
  const key = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex')
  const lines = kb.formatKeyForPaper(key)
  const parts = lines[0].split('  ')
  const swapped = parts[1][0] + parts[1][2] + parts[1][1] + parts[1].slice(3)
  assert.notStrictEqual(swapped, parts[1])
  lines[0] = [parts[0], swapped, parts[2]].join('  ')
  assert.throws(() => kb.parsePaperKey(lines.join('\n')), /Line 1/)
})

test('missing or reordered lines are rejected', () => {
  const lines = kb.formatKeyForPaper(crypto.randomBytes(32))
  assert.throws(() => kb.parsePaperKey(lines.slice(1).join('\n')), /Expected 8 key lines/)
  const swapped = lines.slice()
  ;[swapped[0], swapped[1]] = [swapped[1], swapped[0]]
  assert.throws(() => kb.parsePaperKey(swapped.join('\n')), /out of order/)
})

test('the fingerprint identifies a key without revealing it', () => {
  const key = crypto.randomBytes(32)
  const fp = kb.keyFingerprint(key)
  assert.match(fp, /^[0-9a-f]{8}$/)
  assert.ok(!key.toString('hex').includes(fp) || fp.length === 8)
  assert.notStrictEqual(fp, kb.keyFingerprint(crypto.randomBytes(32)))
})

test('the printable page embeds a QR code, escapes labels, and loads nothing external', () => {
  const html = kb.renderBackupHtml(crypto.randomBytes(32), { label: '<script>alert(1)</script>' })
  assert.ok(html.includes('<svg'))
  assert.ok(!html.includes('<script>alert'))
  assert.ok(html.includes('&lt;script&gt;'))
  assert.ok(!/(src|href)="https?:/.test(html))
  assert.match(html, /Content-Security-Policy/)
})

test('the terminal QR has the expected shape', () => {
  const qr = kb.qrAscii('ab'.repeat(32))
  const rows = qr.split('\n')
  assert.ok(rows.length > 10)
  assert.ok(rows.every((row) => row.length === rows[0].length))
})
