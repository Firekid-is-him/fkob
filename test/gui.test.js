const test = require('node:test')
const assert = require('node:assert')
const http = require('http')
const fs = require('fs')
const path = require('path')
const AdmZip = require('adm-zip')
const { createGuiServer } = require('../gui/server')
const cryptoCore = require('../src/crypto-core')

function request(port, options) {
  const opts = options || {}
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: opts.method || 'GET', path: opts.path || '/', headers: opts.headers || {} }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }))
    })
    req.on('error', reject)
    if (opts.body) req.write(opts.body)
    req.end()
  })
}

function multipart(fields, files) {
  const boundary = '----fkobf' + Math.random().toString(16).slice(2)
  const parts = []
  for (const [name, value] of Object.entries(fields)) {
    parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`))
  }
  for (const file of files) {
    parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="${file.name}"\r\nContent-Type: application/octet-stream\r\n\r\n`))
    parts.push(file.data, Buffer.from('\r\n'))
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`))
  return { body: Buffer.concat(parts), type: `multipart/form-data; boundary=${boundary}` }
}

async function withServer(options, fn) {
  const gui = createGuiServer({ port: 0, ...options })
  const address = await gui.listen()
  try {
    await fn({ gui, port: address.port, auth: { 'x-fkobf-token': gui.token } })
  } finally {
    await gui.close()
  }
}

async function post(ctx, endpoint, fields, files) {
  const m = multipart(fields, files)
  return request(ctx.port, { method: 'POST', path: endpoint, headers: { ...ctx.auth, 'content-type': m.type, 'content-length': m.body.length }, body: m.body })
}

test('the server binds to loopback only by default', async () => {
  await withServer({}, async ({ gui }) => {
    assert.strictEqual(gui.server.address().address, '127.0.0.1')
  })
})

test('the page is served, including with a query string, and carries security headers', async () => {
  await withServer({}, async ({ port }) => {
    const plain = await request(port, { path: '/' })
    const withQuery = await request(port, { path: '/?x=1' })
    assert.strictEqual(plain.status, 200)
    assert.strictEqual(withQuery.status, 200)
    assert.match(plain.headers['content-security-policy'], /default-src 'self'/)
    assert.strictEqual(plain.headers['x-frame-options'], 'DENY')
    assert.strictEqual(plain.headers['x-content-type-options'], 'nosniff')
    assert.ok(!plain.body.toString().includes('fonts.googleapis.com'), 'the page makes no external requests')
  })
})

test('API calls need the session token', async () => {
  await withServer({}, async ({ port, auth }) => {
    assert.strictEqual((await request(port, { path: '/api/config' })).status, 401)
    assert.strictEqual((await request(port, { path: '/api/config', headers: { 'x-fkobf-token': 'wrong' } })).status, 401)
    const ok = await request(port, { path: '/api/config', headers: auth })
    assert.strictEqual(ok.status, 200)
    assert.ok(JSON.parse(ok.body).maxUploadBytes > 0)
  })
})

test('requests with an unexpected Host header are refused (DNS rebinding protection)', async () => {
  await withServer({}, async ({ port, auth }) => {
    assert.strictEqual((await request(port, { path: '/', headers: { host: 'evil.example' } })).status, 403)
    assert.strictEqual((await request(port, { path: '/api/config', headers: { ...auth, host: 'evil.example:80' } })).status, 403)
    assert.strictEqual((await request(port, { path: '/', headers: { host: `localhost:${port}` } })).status, 200)
  })
})

test('cross-origin API calls are refused even with a valid token', async () => {
  await withServer({}, async ({ port, auth }) => {
    const res = await request(port, { path: '/api/config', headers: { ...auth, origin: 'http://evil.example' } })
    assert.strictEqual(res.status, 403)
    const same = await request(port, { path: '/api/config', headers: { ...auth, origin: `http://127.0.0.1:${port}` } })
    assert.strictEqual(same.status, 200)
  })
})

test('static file traversal is blocked', async () => {
  await withServer({}, async ({ port }) => {
    for (const bad of ['/../server.js', '/..%2fserver.js', '/%2e%2e/server.js', '/..%5cserver.js']) {
      const res = await request(port, { path: bad })
      assert.ok([400, 403, 404].includes(res.status), `${bad} gave ${res.status}`)
      assert.ok(!res.body.toString().includes('createGuiServer'))
    }
  })
})

test('encrypt then decrypt through the API with one time download links', async () => {
  await withServer({}, async (ctx) => {
    const enc = await post(ctx, '/api/encrypt', { mode: 'both', password: 'gui-pass', relativePaths: JSON.stringify(['d/a.txt']) }, [{ name: 'd/a.txt', data: Buffer.from('hello gui') }])
    assert.strictEqual(enc.status, 200, enc.body.toString())
    const payload = JSON.parse(enc.body)
    assert.match(payload.key, /^[0-9a-f]{64}$/)
    assert.match(payload.fingerprint, /^[0-9a-f]{8}$/)
    assert.strictEqual(payload.files[0].name, 'd/a.txt.fkob')
    assert.ok(!('data' in payload.files[0]), 'no base64 payload in the JSON')

    const download = await request(ctx.port, { path: payload.files[0].url })
    assert.strictEqual(download.status, 200)
    assert.match(download.headers['content-disposition'], /attachment; filename="d_a\.txt\.fkob"/)
    assert.strictEqual(download.body.length, payload.files[0].size)
    assert.strictEqual((await request(ctx.port, { path: payload.files[0].url })).status, 404, 'a ticket works once')

    const dec = await post(ctx, '/api/decrypt', { key: payload.key, relativePaths: JSON.stringify(['a.txt.fkob']) }, [{ name: 'a.txt.fkob', data: download.body }])
    assert.strictEqual(dec.status, 200, dec.body.toString())
    const out = await request(ctx.port, { path: JSON.parse(dec.body).files[0].url })
    assert.strictEqual(out.body.toString(), 'hello gui')

    const wrong = await post(ctx, '/api/decrypt', { password: 'nope', relativePaths: JSON.stringify(['a.txt.fkob']) }, [{ name: 'a.txt.fkob', data: download.body }])
    assert.strictEqual(wrong.status, 401)
    assert.match(JSON.parse(wrong.body).error, /Incorrect key or password/)
  })
})

test('zips are encrypted and decrypted through the API', async () => {
  await withServer({}, async (ctx) => {
    const zip = new AdmZip()
    zip.addFile('one.txt', Buffer.from('1'))
    zip.addFile('two/2.txt', Buffer.from('2'))

    const enc = await post(ctx, '/api/encrypt', { mode: 'password', password: 'zp', hideNames: 'true', relativePaths: '["s.zip"]' }, [{ name: 's.zip', data: zip.toBuffer() }])
    assert.strictEqual(enc.status, 200, enc.body.toString())
    const info = JSON.parse(enc.body)
    assert.strictEqual(info.files[0].name, 's.fkob.zip')
    assert.ok(!info.key, 'password only mode generates no key')

    const encZip = await request(ctx.port, { path: info.files[0].url })
    const dec = await post(ctx, '/api/decrypt', { password: 'zp', relativePaths: '["s.fkob.zip"]' }, [{ name: 's.fkob.zip', data: encZip.body }])
    assert.strictEqual(dec.status, 200, dec.body.toString())
    const restored = await request(ctx.port, { path: JSON.parse(dec.body).files[0].url })
    assert.deepStrictEqual(new AdmZip(restored.body).getEntries().map((e) => e.entryName).sort(), ['one.txt', 'two/2.txt'])
  })
})

test('uploads over the configured limit are refused with 413', async () => {
  await withServer({ maxUploadBytes: 1024 * 1024 }, async (ctx) => {
    const res = await post(ctx, '/api/encrypt', { mode: 'key', relativePaths: '["big"]' }, [{ name: 'big', data: Buffer.alloc(2 * 1024 * 1024) }]).catch((error) => ({ status: error.code }))
    assert.ok(res.status === 413 || res.status === 'ECONNRESET' || res.status === 'EPIPE', `got ${res.status}`)

    const small = await post(ctx, '/api/encrypt', { mode: 'key', relativePaths: '["ok"]' }, [{ name: 'ok', data: Buffer.alloc(1000) }])
    assert.strictEqual(small.status, 200)
  })
})

test('unsafe file names, bad fields, and wrong content types are rejected', async () => {
  await withServer({}, async (ctx) => {
    const traversal = await post(ctx, '/api/obfuscate', { preset: 'light', relativePaths: '["../../x.js"]' }, [{ name: 'x.js', data: Buffer.from('1') }])
    assert.strictEqual(traversal.status, 400)

    assert.strictEqual((await post(ctx, '/api/encrypt', { mode: 'banana', relativePaths: '["a"]' }, [{ name: 'a', data: Buffer.from('x') }])).status, 400)
    assert.strictEqual((await post(ctx, '/api/encrypt', { mode: 'password', relativePaths: '["a"]' }, [{ name: 'a', data: Buffer.from('x') }])).status, 400)
    assert.strictEqual((await post(ctx, '/api/encrypt', { mode: 'key', relativePaths: 'not json' }, [{ name: 'a', data: Buffer.from('x') }])).status, 400)
    assert.strictEqual((await post(ctx, '/api/decrypt', { password: 'p', relativePaths: '["plain.txt"]' }, [{ name: 'plain.txt', data: Buffer.from('x') }])).status, 400)

    const json = await request(ctx.port, { method: 'POST', path: '/api/encrypt', headers: { ...ctx.auth, 'content-type': 'application/json' }, body: '{}' })
    assert.strictEqual(json.status, 415)
  })
})

test('obfuscation works through the API with advanced options', async () => {
  await withServer({}, async (ctx) => {
    const source = Buffer.from('function calculateTotal(a,b){return a+b}\nconsole.log(calculateTotal(1,2))\n')
    const fields = { preset: 'light', seed: '5', reserve: 'calculateTotal', flags: JSON.stringify({ renameGlobals: false }), relativePaths: '["lib/app.js"]' }
    const res = await post(ctx, '/api/obfuscate', fields, [{ name: 'lib/app.js', data: source }])
    assert.strictEqual(res.status, 200, res.body.toString())
    const info = JSON.parse(res.body)
    assert.strictEqual(info.files[0].name, 'lib/app.js')
    const code = (await request(ctx.port, { path: info.files[0].url })).body.toString()
    assert.ok(code.includes('calculateTotal'))

    const broken = await post(ctx, '/api/obfuscate', { preset: 'light', relativePaths: '["b.js"]' }, [{ name: 'b.js', data: Buffer.from('function (((') }])
    assert.strictEqual(broken.status, 400)
    const notJs = await post(ctx, '/api/obfuscate', { preset: 'light', relativePaths: '["b.txt"]' }, [{ name: 'b.txt', data: Buffer.from('x') }])
    assert.strictEqual(notJs.status, 400)
  })
})

test('the key backup page is generated from a key', async () => {
  await withServer({}, async (ctx) => {
    const key = cryptoCore.rawKeyToHex(cryptoCore.generateRawKey())
    const res = await request(ctx.port, { method: 'POST', path: '/api/backup-key', headers: { ...ctx.auth, 'content-type': 'application/json' }, body: JSON.stringify({ key }) })
    assert.strictEqual(res.status, 200)
    const page = await request(ctx.port, { path: JSON.parse(res.body).files[0].url })
    assert.ok(page.body.toString().includes('<svg'))

    const bad = await request(ctx.port, { method: 'POST', path: '/api/backup-key', headers: { ...ctx.auth, 'content-type': 'application/json' }, body: '{"key":"short"}' })
    assert.strictEqual(bad.status, 400)
  })
})

test('the temp folder is private and is removed when the server closes', async () => {
  const gui = createGuiServer({ port: 0 })
  await gui.listen()
  assert.ok(fs.existsSync(gui.tempDir))
  if (process.platform !== 'win32') assert.strictEqual(fs.statSync(gui.tempDir).mode & 0o077, 0)
  assert.ok(path.basename(gui.tempDir).startsWith('fkobf-gui-'))
  await gui.close()
  assert.ok(!fs.existsSync(gui.tempDir))
})
