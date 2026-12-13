const AdmZip = require('adm-zip')
const cryptoCore = require('./crypto-core')
const streamCore = require('./stream-core')

const NAME_HEADER_MAGIC = Buffer.from('FKNM', 'ascii')
const HIDDEN_NAME_PATTERN = /^\d{4,}\.fkob$/

const DEFAULT_LIMITS = Object.freeze({
  maxEntries: 100000,
  maxEntrySize: 512 * 1024 * 1024,
  maxTotalSize: 2 * 1024 * 1024 * 1024
})

class ZipLimitError extends Error {
  constructor(message) {
    super(message)
    this.code = 'FKOB_ZIP_LIMIT'
  }
}

function encodeNamedPayload(originalName, content) {
  const nameBuffer = Buffer.from(originalName, 'utf8')
  if (nameBuffer.length > 0xffff) {
    throw new Error('Filename is too long to hide inside the payload')
  }
  const nameLength = Buffer.alloc(2)
  nameLength.writeUInt16BE(nameBuffer.length, 0)
  return Buffer.concat([NAME_HEADER_MAGIC, nameLength, nameBuffer, content])
}

function decodeNamedPayload(buffer) {
  if (buffer.length < 6 || !buffer.subarray(0, 4).equals(NAME_HEADER_MAGIC)) {
    throw new Error('Entry does not contain an embedded filename')
  }
  const nameLength = buffer.readUInt16BE(4)
  const nameStart = 6
  const nameEnd = nameStart + nameLength
  if (nameEnd > buffer.length) {
    throw new Error('Embedded filename is truncated')
  }
  const originalName = buffer.subarray(nameStart, nameEnd).toString('utf8')
  const content = buffer.subarray(nameEnd)
  return { originalName, content }
}

function safeEntryName(name) {
  const normalized = String(name).replace(/\\/g, '/').replace(/^\/+/, '')
  const segments = normalized.split('/')
  const unsafe = !normalized
    || /^[a-zA-Z]:/.test(normalized)
    || normalized.includes('\0')
    || segments.some((segment) => segment === '..')
  if (unsafe) {
    throw new Error(`Unsafe entry name in archive: ${name}`)
  }
  return normalized
}

function resolveLimits(limits) {
  return { ...DEFAULT_LIMITS, ...(limits || {}) }
}

function checkEntries(entries, limits) {
  const files = entries.filter((entry) => !entry.isDirectory)

  if (files.length > limits.maxEntries) {
    throw new ZipLimitError(`Zip has ${files.length} entries, limit is ${limits.maxEntries}`)
  }

  const seen = new Set()
  let total = 0

  for (const entry of files) {
    if (seen.has(entry.entryName)) {
      throw new Error(`Zip contains duplicate entry name: ${entry.entryName}`)
    }
    seen.add(entry.entryName)

    const declared = entry.header.size
    if (declared > limits.maxEntrySize) {
      throw new ZipLimitError(`Zip entry ${entry.entryName} declares ${declared} bytes, limit is ${limits.maxEntrySize}`)
    }
    total += declared
    if (total > limits.maxTotalSize) {
      throw new ZipLimitError(`Zip declares more than ${limits.maxTotalSize} bytes in total`)
    }
  }

  return files
}

function readEntry(entry, limits) {
  const data = entry.getData()
  if (data.length > limits.maxEntrySize) {
    throw new ZipLimitError(`Zip entry ${entry.entryName} is larger than the ${limits.maxEntrySize} byte limit`)
  }
  if (data.length !== entry.header.size) {
    throw new Error(`Zip entry ${entry.entryName} size does not match its header`)
  }
  return data
}

async function encryptZip(inputZipPath, options) {
  const opts = options || {}
  const limits = resolveLimits(opts.limits)
  const session = cryptoCore.getSession(opts)
  const sourceZip = new AdmZip(inputZipPath)
  const outputZip = new AdmZip()
  const files = checkEntries(sourceZip.getEntries(), limits)

  if (!session.hasCredentials()) {
    throw new Error('At least one of rawKey or password must be provided')
  }

  if (session.generatedRawKey && opts.onKeyGenerated) {
    opts.onKeyGenerated(session.generatedRawKey)
  }

  let index = 0

  for (const entry of files) {
    const originalData = readEntry(entry, limits)
    const hide = Boolean(opts.hideNames)
    const payload = hide ? encodeNamedPayload(entry.entryName, originalData) : originalData

    let outputEntryName
    if (hide) {
      index += 1
      outputEntryName = `${String(index).padStart(4, '0')}.fkob`
    } else {
      outputEntryName = entry.entryName + '.fkob'
    }

    const result = await cryptoCore.encryptBuffer(payload, {
      session,
      named: hide,
      chunkLog2: opts.chunkLog2
    })

    if (opts.verify) {
      const check = await cryptoCore.decryptBuffer(result.output, { session })
      if (!check.equals(payload)) {
        throw new Error(`Verification failed for zip entry ${entry.entryName}`)
      }
    }

    outputZip.addFile(outputEntryName, result.output)
  }

  const outputPath = opts.outPath || inputZipPath.replace(/\.zip$/i, '') + '.fkob.zip'
  await streamCore.atomicWriteBuffer(outputPath, outputZip.toBuffer())
  return outputPath
}

async function decryptZip(inputZipPath, options) {
  const opts = options || {}
  const limits = resolveLimits(opts.limits)
  const session = cryptoCore.getSession(opts)
  const sourceZip = new AdmZip(inputZipPath)
  const outputZip = new AdmZip()
  const files = checkEntries(sourceZip.getEntries(), limits)

  const seenOutputNames = new Set()

  for (const entry of files) {
    if (!entry.entryName.endsWith('.fkob')) {
      if (opts.onSkip) opts.onSkip(entry.entryName)
      continue
    }

    const encryptedData = readEntry(entry, limits)
    const { plaintext, info } = await cryptoCore.decryptBufferWithInfo(encryptedData, { session })

    let outputEntryName = entry.entryName.slice(0, -('.fkob'.length))
    let outputData = plaintext

    const isNamed = info.version === 2 ? info.named : HIDDEN_NAME_PATTERN.test(entry.entryName)
    if (isNamed) {
      try {
        const named = decodeNamedPayload(plaintext)
        outputEntryName = named.originalName
        outputData = named.content
      } catch (error) {
        if (info.version === 2) throw error
      }
    }

    outputEntryName = safeEntryName(outputEntryName)
    if (seenOutputNames.has(outputEntryName)) {
      throw new Error(`Decrypted archive would contain duplicate entry name: ${outputEntryName}`)
    }
    seenOutputNames.add(outputEntryName)

    outputZip.addFile(outputEntryName, outputData)
  }

  const outputPath = opts.outPath || inputZipPath.replace(/\.fkob\.zip$/i, '') + '.zip'
  await streamCore.atomicWriteBuffer(outputPath, outputZip.toBuffer())
  return outputPath
}

async function rekeyZip(inputZipPath, oldOptions, newOptions, extra) {
  const opts = extra || {}
  const limits = resolveLimits(opts.limits)
  const oldSession = cryptoCore.getSession(oldOptions)
  const newSession = cryptoCore.getSession(newOptions)
  const sourceZip = new AdmZip(inputZipPath)
  const outputZip = new AdmZip()
  const files = checkEntries(sourceZip.getEntries(), limits)

  for (const entry of files) {
    const data = readEntry(entry, limits)
    if (!entry.entryName.endsWith('.fkob')) {
      outputZip.addFile(entry.entryName, data)
      continue
    }
    const result = await cryptoCore.rekeyBuffer(data, { session: oldSession }, { session: newSession })
    outputZip.addFile(entry.entryName, result.output)
  }

  const outputPath = opts.outPath || inputZipPath
  await streamCore.atomicWriteBuffer(outputPath, outputZip.toBuffer())
  return outputPath
}

module.exports = {
  DEFAULT_LIMITS,
  ZipLimitError,
  encryptZip,
  decryptZip,
  rekeyZip,
  encodeNamedPayload,
  decodeNamedPayload,
  safeEntryName
}
