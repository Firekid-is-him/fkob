const fs = require('fs')
const os = require('os')
const path = require('path')
const { spawnSync } = require('child_process')

const CLI = path.join(__dirname, '..', 'bin', 'cli.js')
const FAST_KDF = { memoryKiB: 8192, iterations: 1, parallelism: 1 }

const createdTempDirs = []

function tmp(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix || 'fkobf-t-'))
  createdTempDirs.push(dir)
  return dir
}

function cleanupTempDirs() {
  while (createdTempDirs.length > 0) {
    const dir = createdTempDirs.pop()
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
    } catch {}
  }
}

process.on('exit', cleanupTempDirs)

// path.relative with forward slashes on every platform, for stable assertions
function relPosix(from, to) {
  return path.relative(from, to).split(path.sep).join('/')
}

function cli(args, options) {
  const opts = options || {}
  const result = spawnSync(process.execPath, [CLI, ...args], {
    input: opts.input,
    cwd: opts.cwd,
    env: { ...process.env, ...(opts.env || {}) },
    maxBuffer: 256 * 1024 * 1024
  })
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
    out: result.stdout.toString(),
    err: result.stderr.toString()
  }
}

function listFiles(dir) {
  const results = []
  function walk(current) {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name)
      if (entry.isDirectory()) walk(full)
      else results.push(path.relative(dir, full).split(path.sep).join('/'))
    }
  }
  walk(dir)
  return results.sort()
}

module.exports = { CLI, FAST_KDF, tmp, cli, listFiles, relPosix, cleanupTempDirs }
