const http = require('http')
const fs = require('fs')
const path = require('path')
const os = require('os')
const crypto = require('crypto')
const { spawn } = require('child_process')

const pkg = require('../package.json')
const cryptoCore = require('../src/crypto-core')
const zipHandler = require('../src/zip-handler')
const obfuscateCore = require('../src/obfuscate-core')
const keyBackup = require('../src/key-backup')

const PUBLIC_DIR = path.join(__dirname, 'public')
const DEFAULT_MAX_UPLOAD = 256 * 1024 * 1024
const TICKET_TTL_MS = 10 * 60 * 1000
const LOOPBACK_HOSTS = ['127.0.0.1', '::1', 'localhost']

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8'
}

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store'
}

class HttpError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

function sendJSON(res, statusCode, data) {
  const body = JSON.stringify(data)
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  })
  res.end(body)
}

function digest(value) {
  return crypto.createHash('sha256').update(String(value)).digest()
}

function safeEqual(a, b) {
  return crypto.timingSafeEqual(digest(a), digest(b))
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length'])
    if (Number.isFinite(declared) && declared > maxBytes) {
      reject(new HttpError(413, `Upload is larger than the ${Math.floor(maxBytes / (1024 * 1024))} MB limit`))
      return
    }

    const chunks = []
    let total = 0
    let rejected = false

    req.on('data', (chunk) => {
      if (rejected) return
      total += chunk.length
      if (total > maxBytes) {
        rejected = true
        reject(new HttpError(413, `Upload is larger than the ${Math.floor(maxBytes / (1024 * 1024))} MB limit`))
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (!rejected) resolve(Buffer.concat(chunks))
    })
    req.on('error', reject)
  })
}

function parseMultipart(buffer, contentType) {
  const boundaryMatch = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType || '')
  if (!boundaryMatch) throw new HttpError(400, 'No multipart boundary found')

  const boundary = Buffer.from('--' + (boundaryMatch[1] || boundaryMatch[2].trim()))
  const parts = []
  let position = buffer.indexOf(boundary)

  while (position !== -1) {
    const afterBoundary = position + boundary.length
    if (buffer.subarray(afterBoundary, afterBoundary + 2).toString() === '--') break

    const headerStart = afterBoundary + 2
    const headerEnd = buffer.indexOf('\r\n\r\n', headerStart)
    if (headerEnd === -1) break

    const headerText = buffer.subarray(headerStart, headerEnd).toString('utf8')
    const contentStart = headerEnd + 4
    const next = buffer.indexOf(boundary, contentStart)
    if (next === -1) break

    const nameMatch = /name="([^"]*)"/.exec(headerText)
    const filenameMatch = /filename="([^"]*)"/.exec(headerText)

    parts.push({
      name: nameMatch ? nameMatch[1] : null,
      filename: filenameMatch ? filenameMatch[1] : null,
      content: buffer.subarray(contentStart, next - 2)
    })

    position = next
  }

  return parts
}

function parseRequestParts(parts) {
  const fields = {}
  const files = []
  for (const part of parts) {
    if (part.filename !== null) files.push(part)
    else if (part.name) fields[part.name] = part.content.toString('utf8')
  }

  let paths = []
  if (fields.relativePaths) {
    try {
      paths = JSON.parse(fields.relativePaths)
    } catch {
      throw new HttpError(400, 'relativePaths is not valid JSON')
    }
    if (!Array.isArray(paths) || paths.some((p) => typeof p !== 'string')) {
      throw new HttpError(400, 'relativePaths must be a list of strings')
    }
  }

  const names = files.map((file, index) => {
    try {
      return zipHandler.safeEntryName(paths[index] || file.filename || `file-${index + 1}`)
    } catch {
      throw new HttpError(400, `Unsafe file name: ${paths[index] || file.filename}`)
    }
  })

  return { fields, files, names }
}

function asciiFallback(name) {
  return name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_')
}

function createGuiServer(options) {
  const opts = options || {}
  const host = opts.host || '127.0.0.1'
  const requestedPort = opts.port === undefined ? 7331 : opts.port
  const maxUploadBytes = opts.maxUploadBytes || DEFAULT_MAX_UPLOAD
  const token = opts.token || crypto.randomBytes(32).toString('hex')
  const extraHosts = (opts.allowedHosts || []).map((h) => h.toLowerCase())

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fkobf-gui-'))
  const tickets = new Map()
  const activeStreams = new Set()
  let allowedHostHeaders = new Set()

  // Windows refuses to delete a file that is still open (EPERM/EBUSY), so
  // retry briefly and never let a cleanup problem crash the server.
  function removeQuietly(target, recursive) {
    try {
      fs.rmSync(target, { recursive: Boolean(recursive), force: true, maxRetries: 10, retryDelay: 50 })
    } catch {}
  }

  function registerDownload(name, data) {
    const id = crypto.randomBytes(24).toString('hex')
    const file = path.join(tempDir, id)
    fs.writeFileSync(file, data, { mode: 0o600 })

    const timer = setTimeout(() => dropTicket(id), TICKET_TTL_MS)
    timer.unref()
    tickets.set(id, { file, name, size: data.length, timer })

    return { name, size: data.length, url: `/api/download/${id}` }
  }

  function dropTicket(id) {
    const ticket = tickets.get(id)
    if (!ticket) return
    clearTimeout(ticket.timer)
    tickets.delete(id)
    removeQuietly(ticket.file)
  }

  function checkHost(req) {
    const hostHeader = String(req.headers.host || '').toLowerCase()
    if (!allowedHostHeaders.has(hostHeader)) {
      throw new HttpError(403, 'Forbidden: unexpected Host header')
    }
  }

  function checkToken(req) {
    const supplied = req.headers['x-fkobf-token']
    if (typeof supplied !== 'string' || !safeEqual(supplied, token)) {
      throw new HttpError(401, 'Missing or invalid session token. Open the link printed by fkobf gui.')
    }
  }

  function checkOrigin(req) {
    const origin = req.headers.origin
    if (origin && origin !== `http://${req.headers.host}`) {
      throw new HttpError(403, 'Forbidden: cross-origin request')
    }
  }

  async function readUpload(req) {
    const contentType = req.headers['content-type'] || ''
    if (!contentType.toLowerCase().startsWith('multipart/form-data')) {
      throw new HttpError(415, 'Expected multipart/form-data')
    }
    const body = await readBody(req, maxUploadBytes)
    return parseRequestParts(parseMultipart(body, contentType))
  }

  async function handleEncrypt(req, res) {
    const { fields, files, names } = await readUpload(req)
    if (files.length === 0) throw new HttpError(400, 'No files uploaded')

    const mode = fields.mode
    if (!['key', 'password', 'both'].includes(mode)) throw new HttpError(400, 'mode must be key, password, or both')
    const wantsPassword = mode === 'password' || mode === 'both'
    if (wantsPassword && !fields.password) throw new HttpError(400, 'A password is required for this mode')

    const session = cryptoCore.createSession({
      rawKey: mode === 'key' || mode === 'both' ? true : undefined,
      password: wantsPassword ? fields.password : undefined
    })

    const outputs = []

    if (files.length === 1 && names[0].toLowerCase().endsWith('.zip')) {
      const inPath = path.join(tempDir, `in-${crypto.randomBytes(8).toString('hex')}.zip`)
      const outPath = inPath + '.out'
      fs.writeFileSync(inPath, files[0].content, { mode: 0o600 })
      try {
        await zipHandler.encryptZip(inPath, { session, hideNames: fields.hideNames === 'true', outPath })
        outputs.push(registerDownload(path.basename(names[0]).replace(/\.zip$/i, '') + '.fkob.zip', fs.readFileSync(outPath)))
      } finally {
        removeQuietly(inPath)
        removeQuietly(outPath)
      }
    } else {
      for (let i = 0; i < files.length; i++) {
        const result = await cryptoCore.encryptBuffer(files[i].content, { session })
        outputs.push(registerDownload(names[i] + '.fkob', result.output))
      }
    }

    const payload = { files: outputs }
    if (session.generatedRawKey) {
      payload.key = cryptoCore.rawKeyToHex(session.generatedRawKey)
      payload.fingerprint = keyBackup.keyFingerprint(session.generatedRawKey)
    }
    sendJSON(res, 200, payload)
  }

  async function handleDecrypt(req, res) {
    const { fields, files, names } = await readUpload(req)
    if (files.length === 0) throw new HttpError(400, 'No files uploaded')

    let rawKey
    if (fields.key) {
      try {
        rawKey = cryptoCore.hexToRawKey(fields.key)
      } catch (error) {
        throw new HttpError(400, error.message)
      }
    }
    if (!rawKey && !fields.password) throw new HttpError(400, 'Provide the key or the password')

    const session = cryptoCore.createSession({ rawKey, password: fields.password || undefined })
    const outputs = []

    if (files.length === 1 && names[0].toLowerCase().endsWith('.fkob.zip')) {
      const inPath = path.join(tempDir, `in-${crypto.randomBytes(8).toString('hex')}.fkob.zip`)
      const outPath = inPath + '.out'
      fs.writeFileSync(inPath, files[0].content, { mode: 0o600 })
      try {
        await zipHandler.decryptZip(inPath, { session, outPath })
        outputs.push(registerDownload(path.basename(names[0]).replace(/\.fkob\.zip$/i, '') + '.zip', fs.readFileSync(outPath)))
      } finally {
        removeQuietly(inPath)
        removeQuietly(outPath)
      }
    } else {
      for (let i = 0; i < files.length; i++) {
        if (!names[i].endsWith('.fkob')) throw new HttpError(400, `${names[i]} is not a .fkob file`)
        const plaintext = await cryptoCore.decryptBuffer(files[i].content, { session })
        outputs.push(registerDownload(names[i].slice(0, -5), plaintext))
      }
    }

    sendJSON(res, 200, { files: outputs })
  }

  async function handleObfuscate(req, res) {
    const { fields, files, names } = await readUpload(req)
    if (files.length === 0) throw new HttpError(400, 'No files uploaded')

    const preset = fields.preset || 'medium'
    if (!obfuscateCore.PRESETS[preset]) throw new HttpError(400, 'preset must be light, medium, or heavy')

    let advancedFlags
    if (fields.flags) {
      try {
        advancedFlags = JSON.parse(fields.flags)
      } catch {
        throw new HttpError(400, 'flags is not valid JSON')
      }
    }

    const extra = {
      seed: fields.seed || undefined,
      reserve: fields.reserve ? fields.reserve.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
      target: fields.target || undefined
    }

    const outputs = []
    for (let i = 0; i < files.length; i++) {
      if (!obfuscateCore.isJavaScriptFile(names[i])) throw new HttpError(400, `${names[i]} is not a JavaScript file`)
      const ext = path.extname(names[i]).toLowerCase()
      const sourceType = ext === '.mjs' ? 'module' : ext === '.cjs' ? 'script' : 'auto'
      let code
      try {
        code = obfuscateCore.obfuscateCode(files[i].content.toString('utf8'), preset, advancedFlags, { ...extra, sourceType })
      } catch (error) {
        throw new HttpError(400, `${names[i]}: ${error.message}`)
      }
      outputs.push(registerDownload(names[i], Buffer.from(code, 'utf8')))
    }

    sendJSON(res, 200, { files: outputs })
  }

  async function handleBackupKey(req, res) {
    const body = await readBody(req, 4096)
    let rawKey
    try {
      rawKey = cryptoCore.hexToRawKey(JSON.parse(body.toString('utf8')).key)
    } catch (error) {
      throw new HttpError(400, 'Body must be JSON with a 64 character hex key')
    }
    const html = keyBackup.renderBackupHtml(rawKey, { label: 'Created with the fkobf GUI' })
    sendJSON(res, 200, { files: [registerDownload('fkobf-key-backup.html', Buffer.from(html, 'utf8'))] })
  }

  function handleDownload(req, res, id) {
    const ticket = tickets.get(id)
    if (!ticket) throw new HttpError(404, 'Download not found or already used')

    const fileName = ticket.name.split('/').join('_')
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'Content-Type': 'application/octet-stream',
      'Content-Length': ticket.size,
      'Content-Disposition': `attachment; filename="${asciiFallback(fileName)}"; filename*=UTF-8''${encodeURIComponent(fileName)}`
    })

    const stream = fs.createReadStream(ticket.file)
    activeStreams.add(stream)
    stream.on('close', () => activeStreams.delete(stream))
    stream.pipe(res)
    res.on('close', () => {
      stream.destroy()
      dropTicket(id)
    })
    stream.on('error', () => res.destroy())
  }

  function serveStatic(res, pathname) {
    const relative = pathname === '/' ? 'index.html' : decodeURIComponent(pathname.slice(1))
    const resolved = path.resolve(PUBLIC_DIR, relative)

    if (relative.includes('\0') || (resolved !== PUBLIC_DIR && !resolved.startsWith(PUBLIC_DIR + path.sep))) {
      throw new HttpError(403, 'Forbidden')
    }

    let data
    try {
      data = fs.readFileSync(resolved)
    } catch {
      throw new HttpError(404, 'Not found')
    }

    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'Content-Type': MIME_TYPES[path.extname(resolved).toLowerCase()] || 'application/octet-stream',
      'Content-Length': data.length
    })
    res.end(data)
  }

  const server = http.createServer(async (req, res) => {
    try {
      checkHost(req)
      const url = new URL(req.url, 'http://localhost')
      const pathname = url.pathname

      if (req.method === 'GET' && pathname.startsWith('/api/download/')) {
        return handleDownload(req, res, pathname.slice('/api/download/'.length))
      }

      if (pathname.startsWith('/api/')) {
        checkToken(req)
        checkOrigin(req)

        if (req.method === 'GET' && pathname === '/api/config') {
          return sendJSON(res, 200, { maxUploadBytes, version: pkg.version })
        }
        if (req.method === 'POST' && pathname === '/api/encrypt') return await handleEncrypt(req, res)
        if (req.method === 'POST' && pathname === '/api/decrypt') return await handleDecrypt(req, res)
        if (req.method === 'POST' && pathname === '/api/obfuscate') return await handleObfuscate(req, res)
        if (req.method === 'POST' && pathname === '/api/backup-key') return await handleBackupKey(req, res)
        throw new HttpError(404, 'Not found')
      }

      if (req.method === 'GET') return serveStatic(res, pathname)
      throw new HttpError(405, 'Method not allowed')
    } catch (error) {
      if (error instanceof HttpError) {
        if (!res.headersSent) sendJSON(res, error.status, { error: error.message })
        return
      }
      const status = error && error.code === 'FKOB_AUTH' ? 401 : 400
      if (!res.headersSent) sendJSON(res, status, { error: error.message || 'Request failed' })
    }
  })

  function listen() {
    return new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(requestedPort, host, () => {
        const address = server.address()
        const port = address.port
        const hostNames = new Set(['127.0.0.1', 'localhost', '[::1]'])
        if (!LOOPBACK_HOSTS.includes(host) && host !== '0.0.0.0' && host !== '::') hostNames.add(host.toLowerCase())
        allowedHostHeaders = new Set([...hostNames].map((h) => `${h}:${port}`))
        for (const extra of extraHosts) allowedHostHeaders.add(extra)
        const displayHost = host === '0.0.0.0' || host === '::' || host === 'localhost' ? 'localhost' : host
        resolve({ host: displayHost, port })
      })
    })
  }

  function close() {
    for (const stream of [...activeStreams]) stream.destroy()
    for (const id of [...tickets.keys()]) dropTicket(id)
    return new Promise((resolve) => {
      server.close(() => {
        for (const stream of [...activeStreams]) stream.destroy()
        removeQuietly(tempDir, true)
        resolve()
      })
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections()
    })
  }

  return { server, token, tempDir, listen, close }
}

function openBrowser(url) {
  let command
  let args
  if (process.platform === 'win32') {
    command = 'cmd'
    args = ['/c', 'start', '""', url.replace(/&/g, '^&')]
  } else if (process.platform === 'darwin') {
    command = 'open'
    args = [url]
  } else {
    command = 'xdg-open'
    args = [url]
  }

  try {
    const child = spawn(command, args, { stdio: 'ignore', detached: true })
    child.on('error', () => {})
    child.unref()
  } catch {
    // opening a browser is best effort
  }
}

module.exports = { createGuiServer, openBrowser, parseMultipart, DEFAULT_MAX_UPLOAD }

if (require.main === module) {
  const maxMb = Number(process.env.FKOBF_MAX_UPLOAD_MB)
  const gui = createGuiServer({
    host: process.env.FKOBF_GUI_HOST || '127.0.0.1',
    port: Number(process.env.FKOBF_GUI_PORT) || 7331,
    maxUploadBytes: maxMb > 0 ? maxMb * 1024 * 1024 : DEFAULT_MAX_UPLOAD
  })
  gui.listen().then((address) => {
    const url = `http://${address.host}:${address.port}/#token=${gui.token}`
    process.stdout.write(`fkobf GUI running at ${url}\n`)
    openBrowser(url)
  })
}
