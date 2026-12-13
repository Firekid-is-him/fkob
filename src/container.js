const MAGIC = Buffer.from('FKOB', 'ascii')

const VERSION_LEGACY = 1
const VERSION = 2

const FLAG_HAS_KEY_SLOT = 1
const FLAG_HAS_PASSWORD_SLOT = 2
const FLAG_NAMED_PAYLOAD = 4
const KNOWN_FLAGS = FLAG_HAS_KEY_SLOT | FLAG_HAS_PASSWORD_SLOT | FLAG_NAMED_PAYLOAD

const KEY_SLOT_WRAPPED_LENGTH = 32
const KEY_SLOT_NONCE_LENGTH = 12
const KEY_SLOT_TAG_LENGTH = 16
const KEY_SLOT_TOTAL_LENGTH = KEY_SLOT_WRAPPED_LENGTH + KEY_SLOT_NONCE_LENGTH + KEY_SLOT_TAG_LENGTH

const PASSWORD_SALT_LENGTH = 16
const PASSWORD_SLOT_TOTAL_LENGTH = PASSWORD_SALT_LENGTH + KEY_SLOT_TOTAL_LENGTH

const CONTENT_NONCE_LENGTH = 12
const CONTENT_TAG_LENGTH = 16

const NONCE_PREFIX_LENGTH = 7
const CHUNK_TAG_LENGTH = 16
const KDF_PARAMS_LENGTH = 9

const DEFAULT_CHUNK_LOG2 = 16
const MIN_CHUNK_LOG2 = 10
const MAX_CHUNK_LOG2 = 26

const KDF_LIMITS = {
  minMemoryKiB: 8192,
  maxMemoryKiB: 1048576,
  minIterations: 1,
  maxIterations: 16,
  minParallelism: 1,
  maxParallelism: 8
}

const MAX_HEADER_LENGTH = 512

class IncompleteHeaderError extends Error {
  constructor(message) {
    super(message || 'Header is incomplete')
    this.code = 'FKOB_INCOMPLETE'
  }
}

function validateKdfParams(kdf) {
  const { memoryKiB, iterations, parallelism } = kdf
  if (!Number.isInteger(memoryKiB) || memoryKiB < KDF_LIMITS.minMemoryKiB || memoryKiB > KDF_LIMITS.maxMemoryKiB) {
    throw new Error(`Argon2 memory must be between ${KDF_LIMITS.minMemoryKiB} and ${KDF_LIMITS.maxMemoryKiB} KiB`)
  }
  if (!Number.isInteger(iterations) || iterations < KDF_LIMITS.minIterations || iterations > KDF_LIMITS.maxIterations) {
    throw new Error(`Argon2 iterations must be between ${KDF_LIMITS.minIterations} and ${KDF_LIMITS.maxIterations}`)
  }
  if (!Number.isInteger(parallelism) || parallelism < KDF_LIMITS.minParallelism || parallelism > KDF_LIMITS.maxParallelism) {
    throw new Error(`Argon2 parallelism must be between ${KDF_LIMITS.minParallelism} and ${KDF_LIMITS.maxParallelism}`)
  }
  return kdf
}

function validateChunkLog2(chunkLog2) {
  if (!Number.isInteger(chunkLog2) || chunkLog2 < MIN_CHUNK_LOG2 || chunkLog2 > MAX_CHUNK_LOG2) {
    throw new Error(`Chunk size exponent must be between ${MIN_CHUNK_LOG2} and ${MAX_CHUNK_LOG2}`)
  }
  return chunkLog2
}

function buildFixedPrefix(options) {
  const { hasKeySlot, hasPasswordSlot, named, chunkLog2, noncePrefix, kdf } = options
  validateChunkLog2(chunkLog2)
  if (!Buffer.isBuffer(noncePrefix) || noncePrefix.length !== NONCE_PREFIX_LENGTH) {
    throw new Error('Nonce prefix must be 7 bytes')
  }

  let flags = 0
  if (hasKeySlot) flags |= FLAG_HAS_KEY_SLOT
  if (hasPasswordSlot) flags |= FLAG_HAS_PASSWORD_SLOT
  if (named) flags |= FLAG_NAMED_PAYLOAD

  const parts = [MAGIC, Buffer.from([VERSION, flags, chunkLog2]), noncePrefix]

  if (hasPasswordSlot) {
    validateKdfParams(kdf)
    const kdfBuffer = Buffer.alloc(KDF_PARAMS_LENGTH)
    kdfBuffer.writeUInt32BE(kdf.memoryKiB, 0)
    kdfBuffer.writeUInt32BE(kdf.iterations, 4)
    kdfBuffer.writeUInt8(kdf.parallelism, 8)
    parts.push(kdfBuffer)
  }

  return Buffer.concat(parts)
}

function assembleHeader(fixedPrefix, keySlot, passwordSlot) {
  const parts = [fixedPrefix]
  if (keySlot) {
    parts.push(keySlot.wrapped, keySlot.nonce, keySlot.tag)
  }
  if (passwordSlot) {
    parts.push(passwordSlot.salt, passwordSlot.wrapped, passwordSlot.nonce, passwordSlot.tag)
  }
  return Buffer.concat(parts)
}

function buildContentAad(options) {
  const { named, chunkLog2, noncePrefix } = options
  return Buffer.concat([
    MAGIC,
    Buffer.from([VERSION, named ? FLAG_NAMED_PAYLOAD : 0, chunkLog2]),
    noncePrefix
  ])
}

function readSlot(buffer, offset) {
  const wrapped = buffer.subarray(offset, offset + KEY_SLOT_WRAPPED_LENGTH)
  const nonce = buffer.subarray(offset + KEY_SLOT_WRAPPED_LENGTH, offset + KEY_SLOT_WRAPPED_LENGTH + KEY_SLOT_NONCE_LENGTH)
  const tag = buffer.subarray(offset + KEY_SLOT_WRAPPED_LENGTH + KEY_SLOT_NONCE_LENGTH, offset + KEY_SLOT_TOTAL_LENGTH)
  return { wrapped, nonce, tag }
}

function parseHeaderV2(buffer) {
  if (buffer.length < 14) {
    throw new IncompleteHeaderError('File too small to contain a valid fkobf header')
  }

  const flags = buffer.readUInt8(5)
  if (flags & ~KNOWN_FLAGS) {
    throw new Error('Unsupported header flags: file was written by a newer fkobf version')
  }

  const hasKeySlot = Boolean(flags & FLAG_HAS_KEY_SLOT)
  const hasPasswordSlot = Boolean(flags & FLAG_HAS_PASSWORD_SLOT)
  const named = Boolean(flags & FLAG_NAMED_PAYLOAD)

  if (!hasKeySlot && !hasPasswordSlot) {
    throw new Error('Invalid fkobf header: no key slot and no password slot')
  }

  const chunkLog2 = validateChunkLog2(buffer.readUInt8(6))
  const noncePrefix = buffer.subarray(7, 7 + NONCE_PREFIX_LENGTH)
  let offset = 7 + NONCE_PREFIX_LENGTH

  let kdf = null
  if (hasPasswordSlot) {
    if (buffer.length < offset + KDF_PARAMS_LENGTH) {
      throw new IncompleteHeaderError()
    }
    kdf = validateKdfParams({
      memoryKiB: buffer.readUInt32BE(offset),
      iterations: buffer.readUInt32BE(offset + 4),
      parallelism: buffer.readUInt8(offset + 8)
    })
    offset += KDF_PARAMS_LENGTH
  }

  const fixedPrefix = buffer.subarray(0, offset)

  let keySlot = null
  if (hasKeySlot) {
    if (buffer.length < offset + KEY_SLOT_TOTAL_LENGTH) {
      throw new IncompleteHeaderError()
    }
    keySlot = readSlot(buffer, offset)
    offset += KEY_SLOT_TOTAL_LENGTH
  }

  let passwordSlot = null
  if (hasPasswordSlot) {
    if (buffer.length < offset + PASSWORD_SLOT_TOTAL_LENGTH) {
      throw new IncompleteHeaderError()
    }
    const salt = buffer.subarray(offset, offset + PASSWORD_SALT_LENGTH)
    passwordSlot = { salt, ...readSlot(buffer, offset + PASSWORD_SALT_LENGTH) }
    offset += PASSWORD_SLOT_TOTAL_LENGTH
  }

  return {
    version: VERSION,
    hasKeySlot,
    hasPasswordSlot,
    named,
    chunkLog2,
    chunkSize: 2 ** chunkLog2,
    noncePrefix,
    kdf,
    keySlot,
    passwordSlot,
    slotAad: Buffer.from(fixedPrefix),
    contentAad: buildContentAad({ named, chunkLog2, noncePrefix }),
    headerLength: offset
  }
}

function parseHeaderV1(buffer) {
  if (buffer.length < 6) {
    throw new IncompleteHeaderError('File too small to contain a valid fkobf header')
  }

  const flags = buffer.readUInt8(5)
  const hasKeySlot = Boolean(flags & FLAG_HAS_KEY_SLOT)
  const hasPasswordSlot = Boolean(flags & FLAG_HAS_PASSWORD_SLOT)

  let offset = 6
  let keySlot = null
  let passwordSlot = null

  if (hasKeySlot) {
    if (buffer.length < offset + KEY_SLOT_TOTAL_LENGTH) throw new IncompleteHeaderError()
    keySlot = readSlot(buffer, offset)
    offset += KEY_SLOT_TOTAL_LENGTH
  }

  if (hasPasswordSlot) {
    if (buffer.length < offset + PASSWORD_SLOT_TOTAL_LENGTH) throw new IncompleteHeaderError()
    const salt = buffer.subarray(offset, offset + PASSWORD_SALT_LENGTH)
    passwordSlot = { salt, ...readSlot(buffer, offset + PASSWORD_SALT_LENGTH) }
    offset += PASSWORD_SLOT_TOTAL_LENGTH
  }

  if (buffer.length < offset + CONTENT_NONCE_LENGTH + CONTENT_TAG_LENGTH) {
    throw new IncompleteHeaderError()
  }

  const contentNonce = buffer.subarray(offset, offset + CONTENT_NONCE_LENGTH)
  offset += CONTENT_NONCE_LENGTH
  const contentTag = buffer.subarray(offset, offset + CONTENT_TAG_LENGTH)
  offset += CONTENT_TAG_LENGTH

  return {
    version: VERSION_LEGACY,
    hasKeySlot,
    hasPasswordSlot,
    named: false,
    keySlot,
    passwordSlot,
    kdf: { memoryKiB: 65536, iterations: 3, parallelism: 1 },
    slotAad: null,
    contentNonce,
    contentTag,
    ciphertext: buffer.subarray(offset),
    headerLength: offset
  }
}

function parseHeader(buffer) {
  if (buffer.length < 5) {
    throw new IncompleteHeaderError('File too small to contain a valid fkobf header')
  }

  if (!buffer.subarray(0, 4).equals(MAGIC)) {
    throw new Error('Not a valid fkobf file: magic bytes do not match')
  }

  const version = buffer.readUInt8(4)

  if (version === VERSION) return parseHeaderV2(buffer)
  if (version === VERSION_LEGACY) return parseHeaderV1(buffer)

  throw new Error(`Unsupported fkobf format version: ${version}`)
}

function isValidContainer(buffer) {
  try {
    parseHeader(buffer)
    return true
  } catch {
    return false
  }
}

module.exports = {
  MAGIC,
  VERSION,
  VERSION_LEGACY,
  FLAG_HAS_KEY_SLOT,
  FLAG_HAS_PASSWORD_SLOT,
  FLAG_NAMED_PAYLOAD,
  KEY_SLOT_WRAPPED_LENGTH,
  KEY_SLOT_NONCE_LENGTH,
  KEY_SLOT_TAG_LENGTH,
  PASSWORD_SALT_LENGTH,
  CONTENT_NONCE_LENGTH,
  CONTENT_TAG_LENGTH,
  NONCE_PREFIX_LENGTH,
  CHUNK_TAG_LENGTH,
  DEFAULT_CHUNK_LOG2,
  MIN_CHUNK_LOG2,
  MAX_CHUNK_LOG2,
  KDF_LIMITS,
  MAX_HEADER_LENGTH,
  IncompleteHeaderError,
  validateKdfParams,
  validateChunkLog2,
  buildFixedPrefix,
  assembleHeader,
  buildContentAad,
  parseHeader,
  isValidContainer
}
