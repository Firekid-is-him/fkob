const fs = require('fs')
const path = require('path')
const { Command } = require('commander')
const prompts = require('prompts')

const pkg = require('../package.json')
const cryptoCore = require('./crypto-core')
const streamCore = require('./stream-core')
const ops = require('./ops')
const obfuscateCore = require('./obfuscate-core')
const keyBackup = require('./key-backup')
const { createProgress } = require('./progress')

const EXIT = { OK: 0, ERROR: 1, USAGE: 2, AUTH: 3, PARTIAL: 4 }

class UsageError extends Error {
  constructor(message) {
    super(message)
    this.code = 'FKOB_USAGE'
  }
}

function exitCodeFor(error) {
  if (error instanceof UsageError) return EXIT.USAGE
  if (error && error.code === 'FKOB_AUTH') return EXIT.AUTH
  return EXIT.ERROR
}

function collect(value, previous) {
  return previous.concat([value])
}

function isInteractive() {
  return Boolean(process.stdin.isTTY && process.stdout.isTTY)
}

function readEnv(name) {
  const value = process.env[name]
  if (value === undefined || value === '') {
    throw new UsageError(`Environment variable ${name} is not set or is empty`)
  }
  return value
}

async function askSecret(message) {
  const answer = await prompts({ type: 'password', name: 'value', message }, { onCancel: () => { throw new UsageError('Cancelled') } })
  if (!answer.value) throw new UsageError('A value is required')
  return answer.value
}

async function askChoice(message, choices) {
  const answer = await prompts(
    { type: 'select', name: 'value', message, choices: choices.map((c) => ({ title: c.title, value: c.value })) },
    { onCancel: () => { throw new UsageError('Cancelled') } }
  )
  return answer.value
}

function parseInteger(value, name, min, max) {
  const parsed = Number(value)
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new UsageError(`${name} must be an integer between ${min} and ${max}`)
  }
  return parsed
}

function parseKdfOptions(opts) {
  if (opts.kdfMemory === undefined && opts.kdfIterations === undefined) return undefined
  const kdf = {}
  if (opts.kdfMemory !== undefined) kdf.memoryKiB = parseInteger(opts.kdfMemory, '--kdf-memory (MiB)', 8, 1024) * 1024
  if (opts.kdfIterations !== undefined) kdf.iterations = parseInteger(opts.kdfIterations, '--kdf-iterations', 1, 16)
  return kdf
}

function parseChunkSize(opts) {
  if (opts.chunkSize === undefined) return undefined
  const kib = parseInteger(opts.chunkSize, '--chunk-size (KiB)', 1, 65536)
  if ((kib & (kib - 1)) !== 0) throw new UsageError('--chunk-size must be a power of two')
  return Math.log2(kib * 1024)
}

function parseJobs(opts) {
  if (opts.jobs === undefined) return undefined
  return parseInteger(opts.jobs, '--jobs', 1, 64)
}

function parseKeyHex(hex) {
  try {
    return cryptoCore.hexToRawKey(hex)
  } catch (error) {
    throw new UsageError(error.message)
  }
}

async function resolveEncryptSecrets(opts, allowPrompt) {
  let mode = opts.mode

  if (mode && !['key', 'password', 'both'].includes(mode)) {
    throw new UsageError('--mode must be key, password, or both')
  }

  if (!mode) {
    const wantsKey = Boolean(opts.keyEnv)
    const wantsPassword = Boolean(opts.passwordEnv)
    if (wantsKey || wantsPassword) {
      mode = wantsKey && wantsPassword ? 'both' : wantsKey ? 'key' : 'password'
    } else if (allowPrompt) {
      mode = await askChoice('Unlock method', [
        { title: 'Auto-generated key', value: 'key' },
        { title: 'Password', value: 'password' },
        { title: 'Both', value: 'both' }
      ])
    } else {
      throw new UsageError('Specify --mode key|password|both (or --key-env / --password-env) when not running interactively')
    }
  }

  const secrets = {}

  if (mode === 'key' || mode === 'both') {
    secrets.rawKey = opts.keyEnv ? parseKeyHex(readEnv(opts.keyEnv)) : true
  }

  if (mode === 'password' || mode === 'both') {
    if (opts.passwordEnv) {
      secrets.password = readEnv(opts.passwordEnv)
    } else if (allowPrompt) {
      const first = await askSecret('Password')
      const second = await askSecret('Repeat password')
      if (first !== second) throw new UsageError('Passwords do not match')
      secrets.password = first
    } else {
      throw new UsageError('Password mode needs --password-env when not running interactively')
    }
  }

  return secrets
}

async function resolveDecryptSecrets(opts, allowPrompt) {
  const secrets = {}
  if (opts.keyEnv) secrets.rawKey = parseKeyHex(readEnv(opts.keyEnv))
  if (opts.passwordEnv) secrets.password = readEnv(opts.passwordEnv)

  if (!secrets.rawKey && !secrets.password) {
    if (!allowPrompt) {
      throw new UsageError('Provide --key-env or --password-env when not running interactively')
    }
    const method = await askChoice('Unlock with', [
      { title: 'Key', value: 'key' },
      { title: 'Password', value: 'password' }
    ])
    if (method === 'key') secrets.rawKey = parseKeyHex(await askSecret('Key (64 hex characters)'))
    else secrets.password = await askSecret('Password')
  }

  return secrets
}

function keyHandler(opts, toStderr) {
  return async function onKeyReady(rawKey) {
    const hex = cryptoCore.rawKeyToHex(rawKey)
    const fingerprint = keyBackup.keyFingerprint(rawKey)
    const write = (text) => (toStderr ? process.stderr.write(text + '\n') : process.stdout.write(text + '\n'))

    if (opts.keyOut) {
      const target = path.resolve(opts.keyOut)
      await streamCore.atomicWriteBuffer(target, Buffer.from(hex + '\n'), { mode: 0o600 })
      write(`Key saved to ${target} (fingerprint ${fingerprint})`)
    } else {
      write('')
      write('KEY (save it now, it will not be shown again):')
      write(hex)
      write(`fingerprint: ${fingerprint}`)
      write('')
    }

    if (isInteractive() && !opts.yes && !toStderr) {
      const answer = await prompts({ type: 'confirm', name: 'value', message: 'Have you saved the key?', initial: false })
      if (!answer.value) {
        throw new Error('Aborted: key not confirmed, nothing was encrypted')
      }
    }
  }
}

function printFailures(failed) {
  for (const failure of failed) {
    process.stderr.write(`FAILED ${failure.src}: ${failure.error}\n`)
  }
}

function printPlan(plan, verb) {
  for (const item of plan) {
    process.stdout.write(`${verb} ${item.src} -> ${item.dest}\n`)
  }
  process.stdout.write(`${plan.length} file(s) would be processed (dry run, nothing written)\n`)
}

function finishBatch(result, noun, quiet) {
  if (result.failed.length > 0) {
    printFailures(result.failed)
    const onlyAuthFailures = result.count === 0 && result.failed.every((f) => f.code === 'FKOB_AUTH')
    process.exitCode = onlyAuthFailures ? EXIT.AUTH : EXIT.PARTIAL
  }
  if (!quiet) {
    process.stdout.write(`${noun} ${result.count} file(s)${result.failed.length ? `, ${result.failed.length} failed` : ''}\n`)
  }
}

function action(fn) {
  return async (...args) => {
    try {
      await fn(...args)
    } catch (error) {
      process.stderr.write(`fkobf: ${error.message}\n`)
      process.exitCode = exitCodeFor(error)
    }
  }
}

async function withOutput(outPath, produce) {
  if (outPath) {
    await streamCore.atomicWrite(path.resolve(outPath), (out) => produce(out))
  } else {
    await produce(process.stdout)
  }
}

function buildProgram() {
  const program = new Command()
  program
    .name('fkobf')
    .description('Self-hosted local file encryption and code obfuscation tool')
    .version(pkg.version)
    .exitOverride()

  program
    .command('encrypt <path>')
    .description('Encrypt a file, folder, or zip (use - to read stdin and write stdout)')
    .option('--mode <mode>', 'key, password, or both')
    .option('--password-env <var>', 'read password from an environment variable, non interactive')
    .option('--key-env <var>', 'use this 64 hex character key from an environment variable instead of generating one')
    .option('--key-out <file>', 'write the generated key to a file (mode 600) instead of printing it')
    .option('--hide-names', 'for zips, hide original filenames inside the archive')
    .option('--delete-original', 'remove originals after encryption (implies --verify)')
    .option('--verify', 'decrypt each output and compare before finishing')
    .option('--out <path>', 'output file, or output folder when the input is a folder')
    .option('--dry-run', 'list what would be encrypted without writing anything')
    .option('--jobs <n>', 'files to process in parallel')
    .option('--include <glob>', 'only process files matching this glob (repeatable)', collect, [])
    .option('--exclude <glob>', 'skip files matching this glob (repeatable)', collect, [])
    .option('--no-ignore-file', 'do not read .fkobignore from the target folder')
    .option('--kdf-memory <mib>', 'Argon2id memory cost in MiB (default 64)')
    .option('--kdf-iterations <n>', 'Argon2id iterations (default 3)')
    .option('--chunk-size <kib>', 'chunk size in KiB, power of two (default 64)')
    .option('--yes', 'do not ask for confirmation after showing the generated key')
    .option('--quiet', 'no progress or summary output')
    .action(action(async (target, o) => {
      const stdinMode = target === '-'
      const kdf = parseKdfOptions(o)
      const chunkLog2 = parseChunkSize(o)
      const secrets = await resolveEncryptSecrets(o, !stdinMode && isInteractive())

      if (stdinMode) {
        const session = cryptoCore.createSession({ ...secrets, kdf })
        if (session.generatedRawKey) await keyHandler(o, true)(session.generatedRawKey)
        await withOutput(o.out, (out) => streamCore.encryptStream(process.stdin, out, { session, chunkLog2 }))
        return
      }

      const progress = createProgress({ enabled: !o.quiet })
      const result = await ops.encryptPath(target, {
        ...secrets,
        kdf,
        chunkLog2,
        out: o.out,
        dryRun: o.dryRun,
        jobs: parseJobs(o),
        include: o.include,
        exclude: o.exclude,
        useIgnoreFile: o.ignoreFile !== false,
        deleteOriginal: o.deleteOriginal,
        verify: o.verify,
        hideNames: o.hideNames,
        onKeyReady: keyHandler(o, false),
        onProgress: (p) => progress.update(p.done, p.total, p.file)
      })
      progress.finish()

      if (result.dryRun) return printPlan(result.plan, 'encrypt')
      finishBatch(result, 'Encrypted', o.quiet)
    }))

  program
    .command('decrypt <path>')
    .description('Decrypt a file, folder, or zip (use - to read stdin and write stdout)')
    .option('--key-env <var>', 'read the key from an environment variable, non interactive')
    .option('--password-env <var>', 'read the password from an environment variable, non interactive')
    .option('--out <path>', 'output file, or output folder when the input is a folder')
    .option('--dry-run', 'list what would be decrypted without writing anything')
    .option('--jobs <n>', 'files to process in parallel')
    .option('--include <glob>', 'only process files matching this glob (repeatable)', collect, [])
    .option('--exclude <glob>', 'skip files matching this glob (repeatable)', collect, [])
    .option('--no-ignore-file', 'do not read .fkobignore from the target folder')
    .option('--yes', 'accepted so scripts can pass the same flags as encrypt; decrypt never asks for confirmation')
    .option('--quiet', 'no progress or summary output')
    .action(action(async (target, o) => {
      const stdinMode = target === '-'
      const secrets = await resolveDecryptSecrets(o, !stdinMode && isInteractive())

      if (stdinMode) {
        const session = cryptoCore.createSession(secrets)
        await withOutput(o.out, (out) => streamCore.decryptStream(process.stdin, out, { session }))
        return
      }

      const progress = createProgress({ enabled: !o.quiet })
      const result = await ops.decryptPath(target, {
        ...secrets,
        out: o.out,
        dryRun: o.dryRun,
        jobs: parseJobs(o),
        include: o.include,
        exclude: o.exclude,
        useIgnoreFile: o.ignoreFile !== false,
        onProgress: (p) => progress.update(p.done, p.total, p.file)
      })
      progress.finish()

      for (const name of result.skipped || []) {
        process.stderr.write(`skipped non-fkob zip entry: ${name}\n`)
      }
      if (result.dryRun) return printPlan(result.plan, 'decrypt')
      finishBatch(result, 'Decrypted', o.quiet)
    }))

  program
    .command('rekey <path>')
    .description('Change the key or password of encrypted files without re-encrypting their content')
    .option('--key-env <var>', 'current key, from an environment variable')
    .option('--password-env <var>', 'current password, from an environment variable')
    .option('--new-mode <mode>', 'new unlock method: key, password, or both')
    .option('--new-key-env <var>', 'new key (64 hex characters) from an environment variable')
    .option('--new-password-env <var>', 'new password from an environment variable')
    .option('--key-out <file>', 'write a generated new key to a file (mode 600) instead of printing it')
    .option('--out <path>', 'write rekeyed copies here instead of changing files in place')
    .option('--dry-run', 'list what would be rekeyed without writing anything')
    .option('--jobs <n>', 'files to process in parallel')
    .option('--include <glob>', 'only process files matching this glob (repeatable)', collect, [])
    .option('--exclude <glob>', 'skip files matching this glob (repeatable)', collect, [])
    .option('--no-ignore-file', 'do not read .fkobignore from the target folder')
    .option('--kdf-memory <mib>', 'Argon2id memory cost in MiB for the new password')
    .option('--kdf-iterations <n>', 'Argon2id iterations for the new password')
    .option('--yes', 'do not ask for confirmation after showing a generated key')
    .option('--quiet', 'no progress or summary output')
    .action(action(async (target, o) => {
      const interactive = isInteractive()
      const oldSecrets = await resolveDecryptSecrets(o, interactive)
      const newSecrets = await resolveEncryptSecrets(
        { mode: o.newMode, keyEnv: o.newKeyEnv, passwordEnv: o.newPasswordEnv },
        interactive
      )

      const progress = createProgress({ enabled: !o.quiet })
      const result = await ops.rekeyPath(target, {
        oldRawKey: oldSecrets.rawKey,
        oldPassword: oldSecrets.password,
        newRawKey: newSecrets.rawKey,
        newPassword: newSecrets.password,
        kdf: parseKdfOptions(o),
        out: o.out,
        dryRun: o.dryRun,
        jobs: parseJobs(o),
        include: o.include,
        exclude: o.exclude,
        useIgnoreFile: o.ignoreFile !== false,
        onKeyReady: keyHandler(o, false),
        onProgress: (p) => progress.update(p.done, p.total, p.file)
      })
      progress.finish()

      if (result.dryRun) return printPlan(result.plan, 'rekey')
      finishBatch(result, 'Rekeyed', o.quiet)
    }))

  program
    .command('obfuscate <path>')
    .description('Obfuscate JavaScript source code, output still runs directly')
    .option('--preset <preset>', 'light, medium, or heavy', 'medium')
    .option('--out <path>', 'output file or folder (default: <name>.obf.js or <folder>-obf)')
    .option('--in-place', 'overwrite the original files')
    .option('--seed <number>', 'integer seed for reproducible output')
    .option('--reserve <names>', 'comma separated identifier names that must not be renamed')
    .option('--reserve-strings <strings>', 'comma separated strings that must not be touched')
    .option('--target <target>', 'browser, browser-no-eval, or node')
    .option('--source-type <type>', 'auto, script, or module (default auto)')
    .option('--flag <name[=bool]>', `advanced flag: ${Object.keys(obfuscateCore.ADVANCED_FLAG_MAP).join(', ')} (repeatable)`, collect, [])
    .option('--include <glob>', 'only process files matching this glob (repeatable)', collect, [])
    .option('--exclude <glob>', 'skip files matching this glob (repeatable)', collect, [])
    .option('--no-copy-others', 'when writing to a new folder, do not copy non-JavaScript files')
    .option('--dry-run', 'list what would be written without writing anything')
    .option('--quiet', 'no summary output')
    .action(action(async (target, o) => {
      if (!obfuscateCore.PRESETS[o.preset]) {
        throw new UsageError('--preset must be light, medium, or heavy')
      }

      let advancedFlags
      try {
        advancedFlags = obfuscateCore.parseAdvancedFlagList(o.flag)
      } catch (error) {
        throw new UsageError(error.message)
      }

      const list = (text) => (text ? text.split(',').map((s) => s.trim()).filter(Boolean) : undefined)

      let result
      try {
        result = obfuscateCore.obfuscatePath(target, {
          preset: o.preset,
          advancedFlags,
          seed: o.seed,
          reserve: list(o.reserve),
          reserveStrings: list(o.reserveStrings),
          target: o.target,
          sourceType: o.sourceType,
          out: o.out,
          inPlace: o.inPlace,
          include: o.include,
          exclude: o.exclude,
          copyOthers: o.copyOthers,
          dryRun: o.dryRun
        })
      } catch (error) {
        if (/Unknown (target|source type|obfuscation preset)|Seed must/.test(error.message)) throw new UsageError(error.message)
        throw error
      }

      if (o.dryRun) {
        for (const item of result.plan) process.stdout.write(`${item.type} ${item.src} -> ${item.dest}\n`)
        process.stdout.write(`${result.plan.length} file(s) would be written (dry run, nothing written)\n`)
        return
      }

      for (const failure of result.failed) process.stderr.write(`FAILED ${failure.src}: ${failure.error}\n`)
      if (result.failed.length > 0) process.exitCode = EXIT.PARTIAL

      const obfuscated = result.files.filter((f) => f.type === 'obfuscate').length
      if (!o.quiet) {
        process.stdout.write(`Obfuscated ${obfuscated} file(s) using the ${o.preset} preset\n`)
        for (const item of result.files.filter((f) => f.type === 'obfuscate')) {
          process.stdout.write(`  ${item.dest}\n`)
        }
      }
    }))

  program
    .command('verify <path>')
    .description('Check that files are valid fkobf containers; with a key or password, also check integrity')
    .option('--key-env <var>', 'key from an environment variable, enables the full integrity check')
    .option('--password-env <var>', 'password from an environment variable, enables the full integrity check')
    .option('--json', 'machine readable output')
    .action(action(async (target, o) => {
      const secrets = {}
      if (o.keyEnv) secrets.rawKey = parseKeyHex(readEnv(o.keyEnv))
      if (o.passwordEnv) secrets.password = readEnv(o.passwordEnv)

      const results = await ops.verifyPath(target, secrets)

      if (o.json) {
        process.stdout.write(JSON.stringify(results, null, 2) + '\n')
      } else {
        for (const r of results) {
          if (!r.valid) {
            process.stdout.write(`INVALID  ${r.file}  (${r.error})\n`)
            continue
          }
          const unlock = [r.header.hasKeySlot ? 'key' : null, r.header.hasPasswordSlot ? 'password' : null].filter(Boolean).join('+')
          const detail = `v${r.header.version} ${unlock}${r.header.chunkSize ? ` chunk=${r.header.chunkSize / 1024}KiB` : ''}`
          const integrity = r.intact === null ? '' : r.intact ? '  integrity=ok' : `  integrity=FAILED (${r.error})`
          process.stdout.write(`OK       ${r.file}  ${detail}${integrity}\n`)
        }
      }

      const authFailure = results.find((r) => r.code === 'FKOB_AUTH')
      const bad = results.some((r) => !r.valid || r.intact === false)
      if (authFailure) process.exitCode = EXIT.AUTH
      else if (bad) process.exitCode = EXIT.ERROR
    }))

  program
    .command('backup-key')
    .description('Make a printable paper backup (with QR code) of a key')
    .option('--key-env <var>', 'read the key from an environment variable (otherwise prompted)')
    .option('--out <file>', 'write a printable HTML page (mode 600)')
    .option('--text-out <file>', 'write the paper text lines to a file (mode 600)')
    .option('--label <text>', 'note printed on the page, for example what the key protects')
    .option('--qr', 'also print the QR code in the terminal')
    .action(action(async (o) => {
      let rawKey
      if (o.keyEnv) rawKey = parseKeyHex(readEnv(o.keyEnv))
      else if (isInteractive()) rawKey = parseKeyHex(await askSecret('Key (64 hex characters)'))
      else throw new UsageError('Provide --key-env when not running interactively')

      const lines = keyBackup.formatKeyForPaper(rawKey)
      process.stdout.write(lines.join('\n') + '\n')
      process.stdout.write(`fingerprint: ${keyBackup.keyFingerprint(rawKey)}\n`)

      if (o.qr) process.stdout.write('\n' + keyBackup.qrAscii(rawKey.toString('hex')) + '\n')

      if (o.out) {
        const html = keyBackup.renderBackupHtml(rawKey, { label: o.label })
        await streamCore.atomicWriteBuffer(path.resolve(o.out), Buffer.from(html), { mode: 0o600 })
        process.stdout.write(`Printable page written to ${path.resolve(o.out)}\n`)
      }
      if (o.textOut) {
        await streamCore.atomicWriteBuffer(path.resolve(o.textOut), Buffer.from(lines.join('\n') + '\n'), { mode: 0o600 })
        process.stdout.write(`Text backup written to ${path.resolve(o.textOut)}\n`)
      }
    }))

  program
    .command('restore-key <file>')
    .description('Rebuild a key from its paper backup text (use - for stdin); typos are detected')
    .action(action(async (file) => {
      const text = file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8')
      let rawKey
      try {
        rawKey = keyBackup.parsePaperKey(text)
      } catch (error) {
        throw new UsageError(error.message)
      }
      process.stdout.write(cryptoCore.rawKeyToHex(rawKey) + '\n')
    }))

  program
    .command('gui')
    .description('Start the local web GUI')
    .option('--port <number>', 'port to run on', '7331')
    .option('--host <address>', 'address to bind (default 127.0.0.1)', '127.0.0.1')
    .option('--max-upload <mb>', 'largest upload accepted, in MB', '256')
    .option('--no-open', 'do not open the browser automatically')
    .action(action(async (o) => {
      const { createGuiServer, openBrowser } = require('../gui/server')
      const port = parseInteger(o.port, '--port', 0, 65535)
      const maxMb = parseInteger(o.maxUpload, '--max-upload (MB)', 1, 8192)

      const gui = createGuiServer({ host: o.host, port, maxUploadBytes: maxMb * 1024 * 1024 })
      const address = await gui.listen()
      const url = `http://${address.host}:${address.port}/#token=${gui.token}`

      process.stdout.write(`fkobf GUI running at ${url}\n`)
      if (!['127.0.0.1', '::1', 'localhost'].includes(o.host)) {
        process.stderr.write(`warning: listening on ${o.host}, anyone who can reach this address and has the link can use the tool\n`)
      }
      if (o.open !== false) openBrowser(url)

      const stop = () => gui.close().finally(() => process.exit(0))
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
    }))

  return program
}

async function main(argv) {
  const program = buildProgram()
  try {
    await program.parseAsync(argv || process.argv)
  } catch (error) {
    if (error.code === 'commander.helpDisplayed' || error.code === 'commander.version' || error.code === 'commander.help') {
      return
    }
    if (error.code && String(error.code).startsWith('commander.')) {
      process.exitCode = EXIT.USAGE
      return
    }
    process.stderr.write(`fkobf: ${error.message}\n`)
    process.exitCode = exitCodeFor(error)
  }
}

module.exports = { main, buildProgram, EXIT, UsageError }
