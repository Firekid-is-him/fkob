function createProgress(options) {
  const opts = options || {}
  const stream = opts.stream || process.stderr
  const enabled = Boolean(opts.enabled) && Boolean(stream.isTTY)
  let lastLength = 0

  function clear() {
    if (lastLength > 0) {
      stream.write('\r' + ' '.repeat(lastLength) + '\r')
      lastLength = 0
    }
  }

  return {
    update(done, total, label) {
      if (!enabled || total === 0) return
      const width = 24
      const filled = Math.round((done / total) * width)
      const bar = '#'.repeat(filled) + '-'.repeat(width - filled)
      const columns = stream.columns || 80
      const prefix = `[${bar}] ${done}/${total} `
      const room = Math.max(0, columns - prefix.length - 1)
      const name = label ? (label.length > room ? '...' + label.slice(label.length - room + 3) : label) : ''
      const line = prefix + name
      stream.write('\r' + line + ' '.repeat(Math.max(0, lastLength - line.length)))
      lastLength = line.length
    },
    finish() {
      if (enabled) clear()
    }
  }
}

module.exports = { createProgress }
