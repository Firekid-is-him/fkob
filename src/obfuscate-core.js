const fs = require('fs')
const path = require('path')
const vm = require('vm')
const crypto = require('crypto')
const JavaScriptObfuscator = require('javascript-obfuscator')
const archive = require('./archive')

const JS_EXTENSIONS = ['.js', '.mjs', '.cjs']
const DEFAULT_IGNORE = ['node_modules/', '.git/']

const PRESETS = {
  light: {
    compact: true,
    controlFlowFlattening: false,
    deadCodeInjection: false,
    stringArray: true,
    stringArrayEncoding: [],
    selfDefending: false,
    debugProtection: false,
    disableConsoleOutputAt: false,
    identifierNamesGenerator: 'hexadecimal',
    renameGlobals: true
  },
  medium: {
    compact: true,
    controlFlowFlattening: false,
    deadCodeInjection: true,
    deadCodeInjectionThreshold: 0.4,
    stringArray: true,
    stringArrayEncoding: ['base64'],
    stringArrayThreshold: 0.75,
    selfDefending: false,
    debugProtection: false,
    disableConsoleOutputAt: false,
    identifierNamesGenerator: 'hexadecimal',
    renameGlobals: true
  },
  heavy: {
    compact: true,
    controlFlowFlattening: true,
    controlFlowFlatteningThreshold: 0.75,
    deadCodeInjection: true,
    deadCodeInjectionThreshold: 0.4,
    stringArray: true,
    stringArrayEncoding: ['rc4'],
    stringArrayThreshold: 1,
    selfDefending: true,
    debugProtection: true,
    disableConsoleOutputAt: true,
    identifierNamesGenerator: 'hexadecimal',
    renameGlobals: true
  }
}

const ADVANCED_FLAG_MAP = {
  rename: (enabled) => ({ identifierNamesGenerator: enabled ? 'hexadecimal' : 'mangled' }),
  renameGlobals: (enabled) => ({ renameGlobals: enabled }),
  controlFlow: (enabled) => ({ controlFlowFlattening: enabled }),
  deadCode: (enabled) => ({ deadCodeInjection: enabled }),
  stringEncrypt: (enabled) => ({ stringArray: enabled, stringArrayEncoding: enabled ? ['base64'] : [] }),
  selfDefending: (enabled) => ({ selfDefending: enabled }),
  debugProtect: (enabled) => ({ debugProtection: enabled }),
  noConsole: (enabled) => ({ disableConsoleOutputAt: enabled }),
  compact: (enabled) => ({ compact: enabled })
}

const TARGETS = ['browser', 'browser-no-eval', 'node']
const SOURCE_TYPES = ['auto', 'script', 'module']

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function parseAdvancedFlagList(entries) {
  const flags = {}
  for (const entry of entries || []) {
    const [name, rawValue] = String(entry).split('=')
    if (!ADVANCED_FLAG_MAP[name]) {
      throw new Error(`Unknown obfuscation flag: ${name}. Valid flags: ${Object.keys(ADVANCED_FLAG_MAP).join(', ')}`)
    }
    const value = rawValue === undefined ? true : !['false', '0', 'off', 'no'].includes(rawValue.toLowerCase())
    flags[name] = value
  }
  return flags
}

function buildOptions(preset, advancedFlags, extra) {
  const base = PRESETS[preset]
  if (!base) {
    throw new Error(`Unknown obfuscation preset: ${preset}`)
  }

  let options = { ...base }

  if (advancedFlags) {
    for (const [flagName, value] of Object.entries(advancedFlags)) {
      const applier = ADVANCED_FLAG_MAP[flagName]
      if (applier) {
        options = { ...options, ...applier(value) }
      }
    }
  }

  const more = extra || {}

  if (more.seed !== undefined && more.seed !== null && more.seed !== '') {
    const seed = Number(more.seed)
    if (!Number.isInteger(seed)) {
      throw new Error('Seed must be an integer')
    }
    options.seed = seed
  }

  if (more.reserve && more.reserve.length > 0) {
    options.reservedNames = more.reserve.map((name) => `^${escapeRegex(name)}$`)
  }

  if (more.reserveStrings && more.reserveStrings.length > 0) {
    options.reservedStrings = more.reserveStrings.map((text) => `^${escapeRegex(text)}$`)
  }

  if (more.target) {
    if (!TARGETS.includes(more.target)) {
      throw new Error(`Unknown target: ${more.target}. Valid targets: ${TARGETS.join(', ')}`)
    }
    options.target = more.target
  }

  return options
}

function runObfuscator(sourceCode, options, sourceType) {
  return JavaScriptObfuscator.obfuscate(sourceCode, { ...options, sourceType }).getObfuscatedCode()
}

function assertOutputParses(code, sourceType) {
  if (sourceType === 'module') return
  try {
    new vm.Script(code)
  } catch (error) {
    throw new Error(`Obfuscated output failed the syntax check: ${error.message}`)
  }
}

function obfuscateCode(sourceCode, preset, advancedFlags, extra) {
  const options = buildOptions(preset || 'medium', advancedFlags, extra)
  const requested = (extra && extra.sourceType) || 'auto'

  if (!SOURCE_TYPES.includes(requested)) {
    throw new Error(`Unknown source type: ${requested}. Valid source types: ${SOURCE_TYPES.join(', ')}`)
  }

  let output
  let usedType

  if (requested === 'auto') {
    try {
      usedType = 'script'
      output = runObfuscator(sourceCode, options, 'script')
      assertOutputParses(output, 'script')
    } catch (scriptError) {
      try {
        usedType = 'module'
        output = runObfuscator(sourceCode, options, 'module')
      } catch {
        throw scriptError
      }
    }
  } else {
    usedType = requested
    output = runObfuscator(sourceCode, options, requested)
  }

  assertOutputParses(output, usedType)
  return output
}

function writeFileAtomicSync(dest, data, mode) {
  fs.mkdirSync(path.dirname(dest), { recursive: true })
  const tmp = path.join(path.dirname(dest), `.${path.basename(dest)}.${crypto.randomBytes(6).toString('hex')}.fkobtmp`)
  try {
    fs.writeFileSync(tmp, data, { mode })
    fs.renameSync(tmp, dest)
  } catch (error) {
    fs.rmSync(tmp, { force: true })
    throw error
  }
}

function sourceTypeForFile(filePath, requested) {
  if (requested && requested !== 'auto') return requested
  const ext = path.extname(filePath).toLowerCase()
  if (ext === '.mjs') return 'module'
  if (ext === '.cjs') return 'script'
  return 'auto'
}

function obfuscateFile(filePath, outputPath, preset, advancedFlags, extra) {
  const sourceCode = fs.readFileSync(filePath, 'utf8')
  const sourceType = sourceTypeForFile(filePath, extra && extra.sourceType)
  const obfuscated = obfuscateCode(sourceCode, preset, advancedFlags, { ...(extra || {}), sourceType })
  const mode = fs.statSync(filePath).mode & 0o777
  writeFileAtomicSync(outputPath, obfuscated, mode)
  return outputPath
}

function isJavaScriptFile(filePath) {
  return JS_EXTENSIONS.includes(path.extname(filePath).toLowerCase())
}

function defaultOutputPath(inputPath, isDirectory) {
  if (isDirectory) return inputPath.replace(/[\\/]+$/, '') + '-obf'
  const ext = path.extname(inputPath)
  return inputPath.slice(0, inputPath.length - ext.length) + '.obf' + ext
}

function planObfuscation(inputPath, opts) {
  const resolvedInput = path.resolve(inputPath)
  const stat = fs.statSync(resolvedInput)
  const plan = []

  if (stat.isFile()) {
    const dest = opts.inPlace ? resolvedInput : path.resolve(opts.out || defaultOutputPath(resolvedInput, false))
    plan.push({ src: resolvedInput, dest, type: 'obfuscate' })
    return plan
  }

  if (!stat.isDirectory()) {
    throw new Error(`Not a file or directory: ${inputPath}`)
  }

  const outDir = opts.inPlace ? resolvedInput : path.resolve(opts.out || defaultOutputPath(resolvedInput, true))
  const files = archive.collectFiles(
    resolvedInput,
    { defaultIgnore: DEFAULT_IGNORE, include: opts.include, exclude: opts.exclude },
    () => true
  )

  for (const file of files) {
    if (outDir !== resolvedInput && (file === outDir || file.startsWith(outDir + path.sep))) continue
    const dest = path.join(outDir, path.relative(resolvedInput, file))
    if (isJavaScriptFile(file)) {
      plan.push({ src: file, dest, type: 'obfuscate' })
    } else if (outDir !== resolvedInput && opts.copyOthers !== false) {
      plan.push({ src: file, dest, type: 'copy' })
    }
  }

  return plan
}

function obfuscatePath(inputPath, options) {
  const opts = options || {}
  const extra = {
    seed: opts.seed,
    reserve: opts.reserve,
    reserveStrings: opts.reserveStrings,
    target: opts.target,
    sourceType: opts.sourceType
  }

  buildOptions(opts.preset || 'medium', opts.advancedFlags, extra)
  if (extra.sourceType && !SOURCE_TYPES.includes(extra.sourceType)) {
    throw new Error(`Unknown source type: ${extra.sourceType}. Valid source types: ${SOURCE_TYPES.join(', ')}`)
  }

  const plan = planObfuscation(inputPath, opts)

  if (opts.dryRun) {
    return { plan, files: [], failed: [] }
  }

  const files = []
  const failed = []

  for (const item of plan) {
    try {
      if (item.type === 'obfuscate') {
        obfuscateFile(item.src, item.dest, opts.preset || 'medium', opts.advancedFlags, extra)
      } else {
        fs.mkdirSync(path.dirname(item.dest), { recursive: true })
        fs.copyFileSync(item.src, item.dest)
      }
      files.push(item)
    } catch (error) {
      failed.push({ ...item, error: error.message })
    }
  }

  return { plan, files, failed }
}

module.exports = {
  PRESETS,
  TARGETS,
  SOURCE_TYPES,
  ADVANCED_FLAG_MAP,
  parseAdvancedFlagList,
  buildOptions,
  obfuscateCode,
  obfuscateFile,
  obfuscatePath,
  planObfuscation,
  isJavaScriptFile
}
