const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const { Readable, Writable } = require('stream')
const { pipeline } = require('stream/promises')

const cryptoCore = require('./crypto-core')
const container = require('./container')

const TMP_SUFFIX = '.fkobtmp'

function tempPathFor(dest) {
  const token = crypto.randomBytes(6).toString('hex')
  return path.join(path.dirname(dest), `.${path.basename(dest)}.${token}${TMP_SUFFIX}`)
}

async function syncFile(filePath) {
  const handle = await fs.promises.open(filePath, 'r+')
  try {
    await handle.sync()
  } finally {
    await handle.close()
  }
}

async function atomicWrite(dest, produce, options) {
  const opts = options || {}
  await fs.promises.mkdir(path.dirname(dest), { recursive: true })
  const tmp = tempPathFor(dest)
  try {
    const out = fs.createWriteStream(tmp, { flags: 'wx', mode: opts.mode })
    await produce(out)
    await syncFile(tmp)
    await fs.promises.rename(tmp, dest)
  } catch (error) {
    await fs.promises.rm(tmp, { force: true })
    throw error
  }
}

async function atomicWriteBuffer(dest, data, options) {
  await atomicWrite(dest, (out) => pipeline(Readable.from([data], { objectMode: false }), out), options)
}

function runPipeline(streams, destination) {
  const isStdio = destination === process.stdout || destination === process.stderr
  return isStdio ? pipeline(...streams, { end: false }) : pipeline(...streams)
}

function makeEncryptor(ctx, hash) {
  return async function* encryptor(source) {
    yield ctx.header

    let pending = Buffer.alloc(0)
    let counter = 0

    for await (const chunk of source) {
      if (hash) hash.update(chunk)
      pending = pending.length === 0 ? Buffer.from(chunk) : Buffer.concat([pending, chunk])
      while (pending.length > ctx.chunkSize) {
        yield cryptoCore.encryptChunk(ctx.dek, ctx.noncePrefix, counter, false, pending.subarray(0, ctx.chunkSize), ctx.aad)
        pending = pending.subarray(ctx.chunkSize)
        counter += 1
      }
    }

    yield cryptoCore.encryptChunk(ctx.dek, ctx.noncePrefix, counter, true, pending, ctx.aad)
  }
}

function makeDecryptor(options, hash, state) {
  return async function* decryptor(source) {
    let headerBuffer = Buffer.alloc(0)
    let parsed = null
    let dek = null
    let pending = Buffer.alloc(0)
    let counter = 0

    async function acquireHeader() {
      try {
        parsed = container.parseHeader(headerBuffer)
      } catch (error) {
        const needMore = error.code === 'FKOB_INCOMPLETE' && headerBuffer.length < container.MAX_HEADER_LENGTH
        if (needMore) return false
        throw error
      }
      const unlocked = await cryptoCore.beginDecrypt(headerBuffer.subarray(0, parsed.headerLength), options)
      dek = unlocked.dek
      pending = headerBuffer.subarray(parsed.headerLength)
      if (state) {
        state.info = { version: parsed.version, named: parsed.named, chunkLog2: parsed.chunkLog2 || null }
      }
      return true
    }

    for await (const chunk of source) {
      if (!parsed) {
        headerBuffer = Buffer.concat([headerBuffer, chunk])
        const ready = await acquireHeader()
        if (!ready) continue
      } else {
        pending = Buffer.concat([pending, chunk])
      }

      if (parsed.version === container.VERSION) {
        const fullChunk = parsed.chunkSize + container.CHUNK_TAG_LENGTH
        while (pending.length > fullChunk) {
          const plain = cryptoCore.decryptChunk(dek, parsed.noncePrefix, counter, false, pending.subarray(0, fullChunk), parsed.contentAad)
          if (hash) hash.update(plain)
          yield plain
          pending = pending.subarray(fullChunk)
          counter += 1
        }
      }
    }

    if (!parsed) {
      const ready = await acquireHeader()
      if (!ready) throw new Error('File too small to contain a valid fkobf header')
    }

    if (parsed.version === container.VERSION_LEGACY) {
      const legacy = container.parseHeader(Buffer.concat([headerBuffer.subarray(0, parsed.headerLength), pending]))
      const plain = cryptoCore.decryptContent(legacy.ciphertext, dek, legacy.contentNonce, legacy.contentTag)
      if (hash) hash.update(plain)
      yield plain
      return
    }

    if (pending.length < container.CHUNK_TAG_LENGTH) {
      throw cryptoCore.authError(cryptoCore.DECRYPT_FAILED)
    }
    const plain = cryptoCore.decryptChunk(dek, parsed.noncePrefix, counter, true, pending, parsed.contentAad)
    if (hash) hash.update(plain)
    yield plain
  }
}

async function encryptStream(source, destination, options) {
  const ctx = await cryptoCore.beginEncrypt(options)
  await runPipeline([source, makeEncryptor(ctx, null), destination], destination)
  return { generatedRawKey: ctx.generatedRawKey }
}

async function decryptStream(source, destination, options) {
  const state = {}
  await runPipeline([source, makeDecryptor(options, null, state), destination], destination)
  return state.info
}

function hashSink(hash) {
  return new Writable({
    write(chunk, encoding, callback) {
      hash.update(chunk)
      callback()
    }
  })
}

async function hashDecryptedFile(encryptedPath, options) {
  const hash = crypto.createHash('sha256')
  const state = {}
  await pipeline(fs.createReadStream(encryptedPath), makeDecryptor(options, null, state), hashSink(hash))
  return { sha256: hash.digest('hex'), info: state.info }
}

async function encryptFile(sourcePath, destPath, options) {
  const opts = options || {}
  const session = cryptoCore.getSession(opts)
  const ctx = await cryptoCore.beginEncrypt({ ...opts, session })
  const hash = opts.verify ? crypto.createHash('sha256') : null

  await atomicWrite(destPath, (out) => pipeline(fs.createReadStream(sourcePath), makeEncryptor(ctx, hash), out), { mode: opts.mode })

  if (opts.verify) {
    try {
      const check = await hashDecryptedFile(destPath, { session })
      if (check.sha256 !== hash.digest('hex')) {
        throw new Error('Verification failed: decrypted output does not match the original')
      }
    } catch (error) {
      await fs.promises.rm(destPath, { force: true })
      throw new Error(`Verification failed for ${sourcePath}: ${error.message}`)
    }
  }

  return { generatedRawKey: ctx.generatedRawKey }
}

async function decryptFile(sourcePath, destPath, options) {
  const state = {}
  await atomicWrite(
    destPath,
    (out) => pipeline(fs.createReadStream(sourcePath), makeDecryptor(options, null, state), out),
    { mode: options && options.mode }
  )
  return state.info
}

async function readHeaderBytes(filePath) {
  const handle = await fs.promises.open(filePath, 'r')
  try {
    const buffer = Buffer.alloc(container.MAX_HEADER_LENGTH)
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0)
    return buffer.subarray(0, bytesRead)
  } finally {
    await handle.close()
  }
}

function describeHeader(parsed) {
  return {
    version: parsed.version,
    hasKeySlot: parsed.hasKeySlot,
    hasPasswordSlot: parsed.hasPasswordSlot,
    namedPayload: parsed.named,
    chunkSize: parsed.version === container.VERSION ? parsed.chunkSize : null,
    kdf: parsed.hasPasswordSlot ? { ...parsed.kdf } : null,
    headerLength: parsed.headerLength
  }
}

async function inspectFile(filePath) {
  const headerBytes = await readHeaderBytes(filePath)
  return describeHeader(container.parseHeader(headerBytes))
}

async function verifyFile(filePath, options) {
  const result = await hashDecryptedFile(filePath, options)
  return result.info
}

async function rekeyFile(filePath, oldOptions, newOptions, outPath) {
  const target = outPath || filePath
  const headerBytes = await readHeaderBytes(filePath)
  const parsed = container.parseHeader(headerBytes)

  if (parsed.version === container.VERSION) {
    const { header, oldHeaderLength, generatedRawKey } = await cryptoCore.rewrapHeader(headerBytes, oldOptions, newOptions)
    await atomicWrite(target, async (out) => {
      async function* withHeader() {
        yield header
        for await (const chunk of fs.createReadStream(filePath, { start: oldHeaderLength })) {
          yield chunk
        }
      }
      await pipeline(withHeader, out)
    })
    return { generatedRawKey }
  }

  const fileBuffer = await fs.promises.readFile(filePath)
  const { output, generatedRawKey } = await cryptoCore.rekeyBuffer(fileBuffer, oldOptions, newOptions)
  await atomicWriteBuffer(target, output)
  return { generatedRawKey }
}

module.exports = {
  TMP_SUFFIX,
  atomicWrite,
  atomicWriteBuffer,
  encryptStream,
  decryptStream,
  encryptFile,
  decryptFile,
  verifyFile,
  hashDecryptedFile,
  rekeyFile,
  inspectFile,
  describeHeader,
  readHeaderBytes,
  makeEncryptor,
  makeDecryptor
}
