const fs = require('fs')
const path = require('path')

const cryptoCore = require('./crypto-core')
const streamCore = require('./stream-core')
const zipHandler = require('./zip-handler')
const archive = require('./archive')

function isZipPath(filePath) {
  return filePath.toLowerCase().endsWith('.zip') && !filePath.toLowerCase().endsWith('.fkob.zip')
}

function isFkobZipPath(filePath) {
  return filePath.toLowerCase().endsWith('.fkob.zip')
}

function defaultJobs() {
  return Math.max(1, Math.min(4, require('os').cpus().length))
}

async function runPool(items, jobs, worker) {
  const workerCount = Math.max(1, Math.min(jobs || 1, items.length || 1))
  const failed = []
  let next = 0

  async function loop() {
    while (next < items.length) {
      const index = next
      next += 1
      try {
        await worker(items[index], index)
      } catch (error) {
        failed.push({ item: items[index], error })
      }
    }
  }

  await Promise.all(Array.from({ length: workerCount }, loop))
  return failed
}

function relativeOrBase(root, file, rootIsDir) {
  return rootIsDir ? path.relative(root, file) : path.basename(file)
}

function filterOptions(opts) {
  return {
    include: opts.include,
    exclude: opts.exclude,
    useIgnoreFile: opts.useIgnoreFile
  }
}

function summarizeFailures(failed) {
  return failed.map(({ item, error }) => ({ src: item.src || item, error: error.message, code: error.code }))
}

async function encryptPath(inputPath, options) {
  const opts = options || {}
  const resolved = path.resolve(inputPath)
  const stat = fs.statSync(resolved)
  const isDir = stat.isDirectory()
  const outBase = opts.out ? path.resolve(opts.out) : null

  const session = cryptoCore.createSession({ rawKey: opts.rawKey, password: opts.password, kdf: opts.kdf })
  if (!session.hasCredentials()) {
    throw new Error('At least one of rawKey or password must be provided')
  }

  const verify = Boolean(opts.verify || opts.deleteOriginal)

  if (!isDir && isZipPath(resolved)) {
    const dest = outBase || resolved.replace(/\.zip$/i, '') + '.fkob.zip'
    if (opts.dryRun) {
      return { dryRun: true, plan: [{ src: resolved, dest }], files: [], failed: [], count: 0, generatedRawKey: null }
    }
    if (session.generatedRawKey && opts.onKeyReady) await opts.onKeyReady(session.generatedRawKey)
    await zipHandler.encryptZip(resolved, {
      session,
      hideNames: opts.hideNames,
      outPath: dest,
      limits: opts.limits,
      verify,
      chunkLog2: opts.chunkLog2
    })
    if (opts.deleteOriginal) fs.unlinkSync(resolved)
    return { dryRun: false, plan: [], files: [{ src: resolved, dest }], failed: [], count: 1, generatedRawKey: session.generatedRawKey }
  }

  const targets = archive.collectTargetsForEncrypt(resolved, filterOptions(opts))
  const plan = targets.map((src) => {
    let dest
    if (!outBase) dest = archive.toEncryptedPath(src)
    else if (isDir) dest = archive.toEncryptedPath(path.join(outBase, relativeOrBase(resolved, src, true)))
    else dest = outBase
    return { src, dest }
  })

  if (opts.dryRun) {
    return { dryRun: true, plan, files: [], failed: [], count: 0, generatedRawKey: null }
  }

  if (session.generatedRawKey && opts.onKeyReady) await opts.onKeyReady(session.generatedRawKey)

  const done = []
  let finished = 0

  const failed = await runPool(plan, opts.jobs || defaultJobs(), async (item) => {
    await streamCore.encryptFile(item.src, item.dest, { session, chunkLog2: opts.chunkLog2, verify })
    if (opts.deleteOriginal) await fs.promises.unlink(item.src)
    done.push(item)
    finished += 1
    if (opts.onProgress) opts.onProgress({ done: finished, total: plan.length, file: item.src })
  })

  return { dryRun: false, plan: [], files: done, failed: summarizeFailures(failed), count: done.length, generatedRawKey: session.generatedRawKey }
}

async function decryptPath(inputPath, options) {
  const opts = options || {}
  const resolved = path.resolve(inputPath)
  const stat = fs.statSync(resolved)
  const isDir = stat.isDirectory()
  const outBase = opts.out ? path.resolve(opts.out) : null

  const session = cryptoCore.createSession({ rawKey: opts.rawKey, password: opts.password })
  if (!session.hasCredentials()) {
    throw new Error('At least one of rawKey or password must be provided')
  }

  if (!isDir && isFkobZipPath(resolved)) {
    const dest = outBase || resolved.replace(/\.fkob\.zip$/i, '') + '.zip'
    if (opts.dryRun) {
      return { dryRun: true, plan: [{ src: resolved, dest }], files: [], failed: [], count: 0, skipped: [] }
    }
    const skipped = []
    await zipHandler.decryptZip(resolved, { session, outPath: dest, limits: opts.limits, onSkip: (name) => skipped.push(name) })
    return { dryRun: false, plan: [], files: [{ src: resolved, dest }], failed: [], count: 1, skipped }
  }

  const targets = archive.collectTargetsForDecrypt(resolved, filterOptions(opts))
  const plan = targets.map((src) => {
    let dest
    if (!outBase) dest = archive.toDecryptedPath(src)
    else if (isDir) dest = archive.toDecryptedPath(path.join(outBase, relativeOrBase(resolved, src, true)))
    else dest = outBase
    return { src, dest }
  })

  if (opts.dryRun) {
    return { dryRun: true, plan, files: [], failed: [], count: 0, skipped: [] }
  }

  const done = []
  let finished = 0

  const failed = await runPool(plan, opts.jobs || defaultJobs(), async (item) => {
    await streamCore.decryptFile(item.src, item.dest, { session })
    done.push(item)
    finished += 1
    if (opts.onProgress) opts.onProgress({ done: finished, total: plan.length, file: item.src })
  })

  return { dryRun: false, plan: [], files: done, failed: summarizeFailures(failed), count: done.length, skipped: [] }
}

async function rekeyPath(inputPath, options) {
  const opts = options || {}
  const resolved = path.resolve(inputPath)
  const stat = fs.statSync(resolved)
  const isDir = stat.isDirectory()
  const outBase = opts.out ? path.resolve(opts.out) : null

  const oldSession = cryptoCore.createSession({ rawKey: opts.oldRawKey, password: opts.oldPassword })
  const newSession = cryptoCore.createSession({ rawKey: opts.newRawKey, password: opts.newPassword, kdf: opts.kdf })

  if (!oldSession.hasCredentials()) throw new Error('Current key or password is required')
  if (!newSession.hasCredentials()) throw new Error('A new key or password is required')

  if (!isDir && isFkobZipPath(resolved)) {
    const dest = outBase || resolved
    if (opts.dryRun) {
      return { dryRun: true, plan: [{ src: resolved, dest }], files: [], failed: [], count: 0, generatedRawKey: null }
    }
    if (newSession.generatedRawKey && opts.onKeyReady) await opts.onKeyReady(newSession.generatedRawKey)
    await zipHandler.rekeyZip(resolved, { session: oldSession }, { session: newSession }, { outPath: dest, limits: opts.limits })
    return { dryRun: false, plan: [], files: [{ src: resolved, dest }], failed: [], count: 1, generatedRawKey: newSession.generatedRawKey }
  }

  const targets = archive.collectTargetsForDecrypt(resolved, filterOptions(opts))
  const plan = targets.map((src) => {
    let dest
    if (!outBase) dest = src
    else if (isDir) dest = path.join(outBase, relativeOrBase(resolved, src, true))
    else dest = outBase
    return { src, dest }
  })

  if (opts.dryRun) {
    return { dryRun: true, plan, files: [], failed: [], count: 0, generatedRawKey: null }
  }

  if (newSession.generatedRawKey && opts.onKeyReady) await opts.onKeyReady(newSession.generatedRawKey)

  const done = []
  let finished = 0

  const failed = await runPool(plan, opts.jobs || defaultJobs(), async (item) => {
    await streamCore.rekeyFile(item.src, { session: oldSession }, { session: newSession }, item.dest)
    done.push(item)
    finished += 1
    if (opts.onProgress) opts.onProgress({ done: finished, total: plan.length, file: item.src })
  })

  return { dryRun: false, plan: [], files: done, failed: summarizeFailures(failed), count: done.length, generatedRawKey: newSession.generatedRawKey }
}

async function verifyPath(inputPath, options) {
  const opts = options || {}
  const resolved = path.resolve(inputPath)
  const stat = fs.statSync(resolved)
  const targets = stat.isDirectory()
    ? archive.collectTargetsForDecrypt(resolved, filterOptions(opts))
    : [resolved]

  const hasCreds = Boolean(opts.rawKey || opts.password)
  const session = hasCreds ? cryptoCore.createSession({ rawKey: opts.rawKey, password: opts.password }) : null
  const results = []

  for (const file of targets) {
    const entry = { file, valid: false, header: null, intact: null, error: null }
    try {
      entry.header = await streamCore.inspectFile(file)
      entry.valid = true
      if (session) {
        await streamCore.verifyFile(file, { session })
        entry.intact = true
      }
    } catch (error) {
      entry.error = error.message
      entry.code = error.code
      if (entry.valid && session) entry.intact = false
    }
    results.push(entry)
  }

  return results
}

module.exports = {
  runPool,
  defaultJobs,
  isZipPath,
  isFkobZipPath,
  encryptPath,
  decryptPath,
  rekeyPath,
  verifyPath
}
