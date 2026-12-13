const crypto = require('crypto')
const { argon2id } = require('hash-wasm')
const container = require('./container')

const DEK_LENGTH = 32
const KEY_SLOT_NONCE_LENGTH = 12
const PASSWORD_SALT_LENGTH = 16
const CONTENT_NONCE_LENGTH = 12

const DEFAULT_KDF = Object.freeze({ memoryKiB: 65536, iterations: 3, parallelism: 1 })
const MAX_CHUNK_COUNTER = 0xffffffff

const DECRYPT_FAILED = 'Decryption failed: wrong key, wrong password, or file has been corrupted'

function authError(message) {
  const error = new Error(message)
  error.code = 'FKOB_AUTH'
  return error
}

function generateDEK() {
  return crypto.randomBytes(DEK_LENGTH)
}

function generateRawKey() {
  return crypto.randomBytes(DEK_LENGTH)
}

function rawKeyToHex(rawKey) {
  return rawKey.toString('hex')
}

function hexToRawKey(hex) {
  const trimmed = String(hex).trim().toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(trimmed)) {
    throw new Error('Key must be a 64 character hexadecimal string')
  }
  return Buffer.from(trimmed, 'hex')
}

function normalizeKdf(kdf) {
  const merged = { ...DEFAULT_KDF, ...(kdf || {}) }
  return container.validateKdfParams({
    memoryKiB: merged.memoryKiB,
    iterations: merged.iterations,
    parallelism: merged.parallelism
  })
}

async function deriveKeyFromPassword(password, salt, kdf) {
  const params = normalizeKdf(kdf)
  const derived = await argon2id({
    password,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryKiB,
    hashLength: DEK_LENGTH,
    outputType: 'binary'
  })
  return Buffer.from(derived)
}

function wrapDEK(dek, wrappingKey, aad) {
  const nonce = crypto.randomBytes(KEY_SLOT_NONCE_LENGTH)
  const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, nonce)
  if (aad) cipher.setAAD(aad)
  const wrapped = Buffer.concat([cipher.update(dek), cipher.final()])
  const tag = cipher.getAuthTag()
  return { wrapped, nonce, tag }
}

function unwrapDEK(slot, wrappingKey, aad) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', wrappingKey, slot.nonce)
  decipher.setAuthTag(slot.tag)
  if (aad) decipher.setAAD(aad)
  try {
    return Buffer.concat([decipher.update(slot.wrapped), decipher.final()])
  } catch {
    throw authError('Incorrect key or password')
  }
}

function encryptContent(plaintext, dek) {
  const nonce = crypto.randomBytes(CONTENT_NONCE_LENGTH)
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return { ciphertext, nonce, tag }
}

function decryptContent(ciphertext, dek, nonce, tag) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, nonce)
  decipher.setAuthTag(tag)
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    throw authError(DECRYPT_FAILED)
  }
}

function chunkNonce(noncePrefix, counter, isFinal) {
  if (counter > MAX_CHUNK_COUNTER) {
    throw new Error('File is too large for this chunk size')
  }
  const nonce = Buffer.alloc(12)
  noncePrefix.copy(nonce, 0)
  nonce.writeUInt32BE(counter, 7)
  nonce[11] = isFinal ? 1 : 0
  return nonce
}

function encryptChunk(dek, noncePrefix, counter, isFinal, plaintext, aad) {
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, chunkNonce(noncePrefix, counter, isFinal))
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return Buffer.concat([ciphertext, cipher.getAuthTag()])
}

function decryptChunk(dek, noncePrefix, counter, isFinal, data, aad) {
  if (data.length < container.CHUNK_TAG_LENGTH) {
    throw authError(DECRYPT_FAILED)
  }
  const tag = data.subarray(data.length - container.CHUNK_TAG_LENGTH)
  const ciphertext = data.subarray(0, data.length - container.CHUNK_TAG_LENGTH)
  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, chunkNonce(noncePrefix, counter, isFinal))
  decipher.setAuthTag(tag)
  decipher.setAAD(aad)
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    throw authError(DECRYPT_FAILED)
  }
}

class KeySession {
  constructor(options) {
    const opts = options || {}
    this.password = opts.password || null
    this.kdf = normalizeKdf(opts.kdf)
    this.generatedRawKey = null

    if (opts.rawKey === true) {
      this.rawKey = generateRawKey()
      this.generatedRawKey = this.rawKey
    } else if (opts.rawKey) {
      if (!Buffer.isBuffer(opts.rawKey) || opts.rawKey.length !== DEK_LENGTH) {
        throw new Error('rawKey must be a 32 byte Buffer')
      }
      this.rawKey = opts.rawKey
    } else {
      this.rawKey = null
    }

    this._passwordMaterial = null
    this._derived = new Map()
  }

  hasCredentials() {
    return Boolean(this.rawKey || this.password)
  }

  passwordMaterial() {
    if (!this.password) return Promise.resolve(null)
    if (!this._passwordMaterial) {
      const salt = crypto.randomBytes(PASSWORD_SALT_LENGTH)
      this._passwordMaterial = deriveKeyFromPassword(this.password, salt, this.kdf).then((key) => ({
        salt,
        key,
        kdf: this.kdf
      }))
    }
    return this._passwordMaterial
  }

  deriveForDecrypt(salt, kdf) {
    const cacheKey = `${salt.toString('hex')}:${kdf.memoryKiB}:${kdf.iterations}:${kdf.parallelism}`
    if (!this._derived.has(cacheKey)) {
      this._derived.set(cacheKey, deriveKeyFromPassword(this.password, Buffer.from(salt), kdf))
    }
    return this._derived.get(cacheKey)
  }
}

function createSession(options) {
  return new KeySession(options)
}

function getSession(options) {
  if (options && options.session instanceof KeySession) return options.session
  return new KeySession(options)
}

async function beginEncrypt(options) {
  const opts = options || {}
  const session = getSession(opts)
  if (!session.hasCredentials()) {
    throw new Error('At least one of rawKey or password must be provided')
  }

  const chunkLog2 = container.validateChunkLog2(opts.chunkLog2 === undefined ? container.DEFAULT_CHUNK_LOG2 : opts.chunkLog2)
  const named = Boolean(opts.named)
  const dek = generateDEK()
  const noncePrefix = crypto.randomBytes(container.NONCE_PREFIX_LENGTH)
  const passwordMaterial = await session.passwordMaterial()

  const fixedPrefix = container.buildFixedPrefix({
    hasKeySlot: Boolean(session.rawKey),
    hasPasswordSlot: Boolean(passwordMaterial),
    named,
    chunkLog2,
    noncePrefix,
    kdf: passwordMaterial ? passwordMaterial.kdf : null
  })

  const keySlot = session.rawKey ? wrapDEK(dek, session.rawKey, fixedPrefix) : null
  const passwordSlot = passwordMaterial
    ? { salt: passwordMaterial.salt, ...wrapDEK(dek, passwordMaterial.key, fixedPrefix) }
    : null

  return {
    dek,
    header: container.assembleHeader(fixedPrefix, keySlot, passwordSlot),
    noncePrefix,
    chunkSize: 2 ** chunkLog2,
    aad: container.buildContentAad({ named, chunkLog2, noncePrefix }),
    generatedRawKey: session.generatedRawKey
  }
}

async function unlockDEK(parsed, options) {
  const session = getSession(options)
  if (!session.hasCredentials()) {
    throw new Error('At least one of rawKey or password must be provided')
  }

  const aad = parsed.slotAad
  let lastError = null

  if (session.rawKey && parsed.hasKeySlot) {
    try {
      return unwrapDEK(parsed.keySlot, session.rawKey, aad)
    } catch (error) {
      lastError = error
    }
  }

  if (session.password && parsed.hasPasswordSlot) {
    try {
      const derived = await session.deriveForDecrypt(parsed.passwordSlot.salt, parsed.kdf)
      return unwrapDEK(parsed.passwordSlot, derived, aad)
    } catch (error) {
      lastError = error
    }
  }

  if (lastError) throw lastError

  if (session.rawKey && !session.password) {
    throw authError('This file was not encrypted with key mode')
  }
  if (session.password && !session.rawKey) {
    throw authError('This file was not encrypted with password mode')
  }
  throw authError('None of the supplied credentials match an unlock method in this file')
}

async function beginDecrypt(headerBuffer, options) {
  const parsed = container.parseHeader(headerBuffer)
  const dek = await unlockDEK(parsed, options)
  return { parsed, dek }
}

async function encryptBuffer(plaintext, options) {
  const ctx = await beginEncrypt(options)
  const data = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext)
  const parts = [ctx.header]

  let offset = 0
  let counter = 0
  while (data.length - offset > ctx.chunkSize) {
    parts.push(encryptChunk(ctx.dek, ctx.noncePrefix, counter, false, data.subarray(offset, offset + ctx.chunkSize), ctx.aad))
    offset += ctx.chunkSize
    counter += 1
  }
  parts.push(encryptChunk(ctx.dek, ctx.noncePrefix, counter, true, data.subarray(offset), ctx.aad))

  return { output: Buffer.concat(parts), generatedRawKey: ctx.generatedRawKey }
}

async function decryptBufferWithInfo(fileBuffer, options) {
  const { parsed, dek } = await beginDecrypt(fileBuffer, options)
  const info = { version: parsed.version, named: parsed.named, chunkLog2: parsed.chunkLog2 || null }

  if (parsed.version === container.VERSION_LEGACY) {
    const plaintext = decryptContent(parsed.ciphertext, dek, parsed.contentNonce, parsed.contentTag)
    return { plaintext, info }
  }

  const body = fileBuffer.subarray(parsed.headerLength)
  const fullChunk = parsed.chunkSize + container.CHUNK_TAG_LENGTH
  const parts = []

  let offset = 0
  let counter = 0
  while (body.length - offset > fullChunk) {
    parts.push(decryptChunk(dek, parsed.noncePrefix, counter, false, body.subarray(offset, offset + fullChunk), parsed.contentAad))
    offset += fullChunk
    counter += 1
  }
  parts.push(decryptChunk(dek, parsed.noncePrefix, counter, true, body.subarray(offset), parsed.contentAad))

  return { plaintext: Buffer.concat(parts), info }
}

async function decryptBuffer(fileBuffer, options) {
  const { plaintext } = await decryptBufferWithInfo(fileBuffer, options)
  return plaintext
}

async function rewrapHeader(headerBuffer, oldOptions, newOptions) {
  const { parsed, dek } = await beginDecrypt(headerBuffer, oldOptions)
  if (parsed.version !== container.VERSION) {
    throw new Error('Only version 2 headers can be rewrapped in place')
  }

  const session = getSession(newOptions)
  if (!session.hasCredentials()) {
    throw new Error('At least one of rawKey or password must be provided')
  }

  const passwordMaterial = await session.passwordMaterial()
  const fixedPrefix = container.buildFixedPrefix({
    hasKeySlot: Boolean(session.rawKey),
    hasPasswordSlot: Boolean(passwordMaterial),
    named: parsed.named,
    chunkLog2: parsed.chunkLog2,
    noncePrefix: parsed.noncePrefix,
    kdf: passwordMaterial ? passwordMaterial.kdf : null
  })

  const keySlot = session.rawKey ? wrapDEK(dek, session.rawKey, fixedPrefix) : null
  const passwordSlot = passwordMaterial
    ? { salt: passwordMaterial.salt, ...wrapDEK(dek, passwordMaterial.key, fixedPrefix) }
    : null

  return {
    header: container.assembleHeader(fixedPrefix, keySlot, passwordSlot),
    oldHeaderLength: parsed.headerLength,
    generatedRawKey: session.generatedRawKey
  }
}

async function rekeyBuffer(fileBuffer, oldOptions, newOptions) {
  const parsed = container.parseHeader(fileBuffer)

  if (parsed.version === container.VERSION) {
    const { header, oldHeaderLength, generatedRawKey } = await rewrapHeader(fileBuffer, oldOptions, newOptions)
    return { output: Buffer.concat([header, fileBuffer.subarray(oldHeaderLength)]), generatedRawKey }
  }

  const { plaintext } = await decryptBufferWithInfo(fileBuffer, oldOptions)
  return encryptBuffer(plaintext, newOptions)
}

module.exports = {
  DEK_LENGTH,
  DEFAULT_KDF,
  DECRYPT_FAILED,
  authError,
  KeySession,
  createSession,
  getSession,
  generateDEK,
  generateRawKey,
  rawKeyToHex,
  hexToRawKey,
  normalizeKdf,
  deriveKeyFromPassword,
  wrapDEK,
  unwrapDEK,
  encryptContent,
  decryptContent,
  chunkNonce,
  encryptChunk,
  decryptChunk,
  beginEncrypt,
  beginDecrypt,
  encryptBuffer,
  decryptBuffer,
  decryptBufferWithInfo,
  rewrapHeader,
  rekeyBuffer
}
