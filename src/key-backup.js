const crypto = require('crypto')
const qrcode = require('qrcode-generator')

const GROUP_COUNT = 8
const GROUP_LENGTH = 8

// Four hex characters per line. The first two are a weighted sum modulo 17, which is
// guaranteed to catch any single wrong character and any swap of two neighbouring
// characters. The last two come from a hash and catch most other mistakes.
function checkValue(index, group) {
  let sum = 0
  for (let i = 0; i < group.length; i++) {
    sum += (i + 1) * parseInt(group[i], 16)
  }
  const algebraic = (sum % 17).toString(16).padStart(2, '0')
  const hashed = crypto.createHash('sha256').update(`fkobf-key-backup:${index}:${group}`).digest('hex').slice(0, 2)
  return algebraic + hashed
}

function keyFingerprint(rawKey) {
  return crypto.createHash('sha256').update(rawKey).digest('hex').slice(0, 8)
}

function formatKeyForPaper(rawKey) {
  const hex = rawKey.toString('hex')
  const lines = []
  for (let i = 0; i < GROUP_COUNT; i++) {
    const group = hex.slice(i * GROUP_LENGTH, (i + 1) * GROUP_LENGTH)
    lines.push(`${i + 1}  ${group}  ${checkValue(i + 1, group)}`)
  }
  return lines
}

function parsePaperKey(text) {
  const lines = String(text)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /^\d+\s+[0-9a-fA-F]{8}\s+[0-9a-fA-F]{4}$/.test(line))

  if (lines.length !== GROUP_COUNT) {
    throw new Error(`Expected ${GROUP_COUNT} key lines, found ${lines.length}`)
  }

  let hex = ''
  lines.forEach((line, position) => {
    const [indexText, groupRaw, checkRaw] = line.split(/\s+/)
    const index = Number(indexText)
    const group = groupRaw.toLowerCase()
    if (index !== position + 1) {
      throw new Error(`Line ${position + 1}: lines are out of order`)
    }
    if (checkValue(index, group) !== checkRaw.toLowerCase()) {
      throw new Error(`Line ${index}: check value does not match, one of the characters was copied wrongly`)
    }
    hex += group
  })

  return Buffer.from(hex, 'hex')
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char])
}

function qrSvg(text) {
  const qr = qrcode(0, 'M')
  qr.addData(text)
  qr.make()
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true })
}

function qrAscii(text) {
  const qr = qrcode(0, 'M')
  qr.addData(text)
  qr.make()
  const size = qr.getModuleCount()
  const lines = []
  for (let row = 0; row < size; row += 2) {
    let line = ''
    for (let col = 0; col < size; col++) {
      const top = qr.isDark(row, col)
      const bottom = row + 1 < size ? qr.isDark(row + 1, col) : false
      line += top && bottom ? '\u2588' : top ? '\u2580' : bottom ? '\u2584' : ' '
    }
    lines.push(line)
  }
  return lines.join('\n')
}

function renderBackupHtml(rawKey, options) {
  const opts = options || {}
  const hex = rawKey.toString('hex')
  const title = escapeHtml(opts.title || 'fkobf key backup')
  const label = opts.label ? `<p class="label">${escapeHtml(opts.label)}</p>` : ''
  const lines = formatKeyForPaper(rawKey).map((line) => `<div>${escapeHtml(line)}</div>`).join('')

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<title>${title}</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 640px; margin: 2rem auto; padding: 0 1rem; color: #111; }
h1 { font-size: 1.3rem; }
.qr { width: 260px; height: 260px; }
.keybox { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 1.15rem; line-height: 1.7; border: 2px solid #111; padding: 1rem; margin: 1rem 0; }
.label, .meta { color: #444; font-size: 0.9rem; }
.warn { border-left: 4px solid #b00; padding-left: 0.75rem; margin: 1rem 0; }
@media print { body { margin: 0; } }
</style>
</head>
<body>
<h1>${title}</h1>
${label}
<div class="warn"><strong>Anyone who holds this page can decrypt your files.</strong> Print it, store it somewhere physically safe, then delete the digital copy.</div>
<div class="qr">${qrSvg(hex)}</div>
<div class="keybox">${lines}</div>
<p class="meta">Fingerprint: ${keyFingerprint(rawKey)} (identifies the key, does not reveal it). Restore with: fkobf restore-key backup.txt</p>
</body>
</html>
`
}

module.exports = {
  keyFingerprint,
  formatKeyForPaper,
  parsePaperKey,
  qrAscii,
  renderBackupHtml
}
