# fkobf

Self-hosted local file encryption and code obfuscation tool. Clone it, run it on your own device, nothing leaves your machine.

![Tests](https://github.com/Firekid-is-him/fkob/actions/workflows/test.yml/badge.svg)
![npm version](https://img.shields.io/npm/v/fkobf)
![npm downloads](https://img.shields.io/npm/dt/fkobf)
![GitHub stars](https://img.shields.io/github/stars/Firekid-is-him/fkob)
![last commit](https://img.shields.io/github/last-commit/Firekid-is-him/fkob)

## What it does

fkobf has two independent modes.

**Encrypt / Decrypt**: real AES-256-GCM encryption for files, folders, or zips. Unlock with an auto-generated 64 character key, a password you choose, or both. Either one independently unlocks the file. Lose both and the data is permanently unrecoverable, there is no backdoor and no recovery mechanism. Files are streamed from disk in chunks, so size is not limited by memory.

**Obfuscate**: transforms JavaScript source code so it is difficult to read while still running exactly as before. No key involved, the output is directly executable. This is code hardening, not encryption: it raises the cost of reverse engineering, it does not make it impossible.

## Install

```bash
npm install -g fkobf
```

Or run it directly without installing:

```bash
npx fkobf encrypt ./myfolder
```

Requires Node.js 18 or newer.

## Usage

### Encrypt

```bash
fkobf encrypt ./myfolder
fkobf encrypt ./photos.zip --mode password
fkobf encrypt ./secrets --mode both --hide-names
fkobf encrypt ./notes.txt --mode key --key-out ./notes.key
```

Every file inside a folder or zip is encrypted individually. Folder structure and filenames are preserved by default. For zips, `--hide-names` renames entries to index based names and stores the real filename inside the encrypted payload.

With a generated key, the key is shown **before** anything is encrypted, and you are asked to confirm you saved it (skip with `--yes`, or use `--key-out <file>` to write it to a file with mode 600 instead of printing it).

| option | what it does |
|---|---|
| `--mode key\|password\|both` | unlock method (prompted if omitted and the terminal is interactive) |
| `--password-env VAR` / `--key-env VAR` | take the password, or a 64 hex character key, from an environment variable |
| `--out PATH` | output file, or output folder when the input is a folder (originals stay untouched) |
| `--verify` | decrypt each output and compare it with the original before finishing |
| `--delete-original` | remove originals once the output is written and verified (implies `--verify`) |
| `--dry-run` | list what would happen, write nothing |
| `--jobs N` | files processed in parallel |
| `--include GLOB`, `--exclude GLOB` | filter files, repeatable |
| `--kdf-memory MiB`, `--kdf-iterations N` | Argon2id cost for the password, stored in each file |
| `--chunk-size KiB` | chunk size, power of two, default 64 |
| `--quiet` | no progress or summary |

Password mode runs Argon2id once per batch, not once per file.

### Decrypt

```bash
fkobf decrypt ./myfolder
fkobf decrypt ./photos.fkob.zip
fkobf decrypt ./myfolder --out ./restored
```

Prompts for the key or password when run in a terminal. Output is written to a temporary file and renamed only after every chunk verified, so a wrong key or a damaged file never leaves partial output and never replaces an existing file.

### Pipes

```bash
cat backup.tar | fkobf encrypt - --password-env FKOBF_SECRET > backup.tar.fkob
fkobf decrypt - --password-env FKOBF_SECRET < backup.tar.fkob | tar x
```

`-` reads stdin and writes stdout (or `--out FILE`). Credentials must come from environment variables in this mode. A generated key is printed on stderr so it never mixes with the data.

### Rekey

```bash
fkobf rekey ./myfolder --password-env OLD --new-mode password --new-password-env NEW
fkobf rekey ./myfolder --key-env OLD_KEY --new-mode both --key-out ./new.key
```

Changes the key or password without re-encrypting the content: only the small header is rewritten, so it is fast even for huge files. The old key stops working. Version 1 files (from 0.1.0) are upgraded to the current format.

### Verify

```bash
fkobf verify ./somefile.fkob
fkobf verify ./myfolder --password-env FKOBF_SECRET
fkobf verify ./myfolder --json
```

Without credentials it checks that files are valid containers and shows version, unlock methods and chunk size. With a key or password it also decrypts everything to check integrity, writing nothing.

### Obfuscate

```bash
fkobf obfuscate ./src
fkobf obfuscate ./index.js --preset heavy
fkobf obfuscate ./src --out ./dist --seed 42 --reserve publicApi,init
fkobf obfuscate ./src --in-place --flag controlFlow=true --flag renameGlobals=false
```

Presets: `light`, `medium`, `heavy`. Heavier presets add control flow flattening, dead code injection, self defending code, and anti debugging measures, at the cost of larger output and slower runtime.

By default nothing is overwritten: a file `app.js` becomes `app.obf.js`, a folder `src` becomes `src-obf` (non JavaScript files are copied across so the output is runnable; `node_modules` and `.git` are skipped). Use `--in-place` to overwrite, or `--out` to choose the destination. Writes are atomic, and obfuscated output is syntax checked before it is saved.

| option | what it does |
|---|---|
| `--seed N` | integer seed, the same input and seed give the same output |
| `--reserve a,b` / `--reserve-strings x,y` | identifier names and strings that must not be touched |
| `--target browser\|browser-no-eval\|node` | environment the code runs in |
| `--source-type auto\|script\|module` | default `auto`, `.mjs` is always a module and `.cjs` a script |
| `--flag name[=bool]` | advanced override, repeatable: `rename`, `renameGlobals`, `controlFlow`, `deadCode`, `stringEncrypt`, `selfDefending`, `debugProtect`, `noConsole`, `compact` |
| `--include`, `--exclude`, `--dry-run`, `--no-copy-others` | filtering and planning |

TypeScript is not compiled. Obfuscate the compiled JavaScript output.

### Ignore files

Put a `.fkobignore` in the root of a folder you encrypt, decrypt, rekey or obfuscate. It uses gitignore style patterns (`*`, `**`, `?`, trailing `/` for folders, `!` to re-include, `#` comments). `--no-ignore-file` turns it off. The file itself is never processed.

### Paper backup of a key

```bash
fkobf backup-key --key-env MYKEY --out backup.html --label "family photos" --qr
fkobf restore-key backup.txt
```

`backup-key` prints the key as 8 numbered lines, each with a check value, and can write a printable page with a QR code. `restore-key` rebuilds the key from the typed or scanned text and points at the exact line if a character was copied wrongly. The page contains the key, so print it and delete the file.

### Non interactive use, for CI and deployment

```bash
fkobf decrypt ./index.js.fkob --password-env FKOBF_SECRET --out ./index.js
```

Reads the secret from an environment variable instead of prompting. Useful for deploy pipelines where you encrypt source before committing it, then decrypt it at build time using a secret only you control.

```json
{
  "scripts": {
    "prestart": "fkobf decrypt index.js.fkob --password-env FKOBF_SECRET --out index.js",
    "start": "node index.js"
  }
}
```

Anyone who forks the repo without the secret gets a build that fails cleanly at the decrypt step. Only deployments where the secret is set can produce working code.

This protects source code at rest, for example on a public GitHub repo. It does not protect code once it is running: whoever controls the runtime environment can always recover the plaintext at that point, since the code has to be decrypted before it can execute. No tool can change that.

### Exit codes

| code | meaning |
|---|---|
| 0 | success |
| 1 | error |
| 2 | usage error (bad or missing option) |
| 3 | wrong key or password, or a file that fails authentication |
| 4 | a batch finished but some files failed, each is listed on stderr |

### GUI

```bash
fkobf gui
fkobf gui --port 8080 --max-upload 512 --no-open
```

Starts a local web server and opens your browser. Drag and drop files, or use the folder picker. Same engine as the CLI underneath.

The server listens on `127.0.0.1` only, requires a random session token (carried in the link it opens, which is why you should use that link), rejects unexpected Host and Origin headers, makes no external requests, and hands out results through links that work once instead of embedding files in JSON. Uploads are held in memory and capped at 256 MB by default, so use the CLI for large data. The GUI also offers a printable paper backup of a generated key.

### Library

```js
const fkobf = require('fkobf')

const { output, generatedRawKey } = await fkobf.encryptBuffer(Buffer.from('secret'), { rawKey: true })
const plain = await fkobf.decryptBuffer(output, { rawKey: generatedRawKey })

await fkobf.encryptFile('./big.iso', './big.iso.fkob', { password: 'correct horse', verify: true })
await fkobf.encryptStream(readable, writable, { password: 'correct horse' })

const session = fkobf.createSession({ password: 'correct horse' }) // one Argon2 run for many files
await fkobf.encryptPath('./folder', { password: 'correct horse', jobs: 4 })
```

TypeScript types are included (`src/index.d.ts`).

## How it works

AES-256-GCM authenticated encryption. A random Data Encryption Key is generated per file and wrapped independently by whichever unlock methods you choose, either the raw key or an Argon2id derived key from your password. Both wrapped copies, if present, live in the file header, so either one independently unlocks the file.

Content is encrypted in chunks (64 KiB by default) using the STREAM construction: each chunk's nonce carries its index and a final-chunk flag, and the header fields are authenticated. That means truncation, appended data, reordered or spliced chunks, and header edits are all detected, and a reader can verify and release data chunk by chunk without loading the file. The Argon2id parameters are stored in the header, so the cost can be raised later without breaking old files.

Every encrypted file is self contained: the full header, including wrapped key material, travels with that file. There is no external manifest that can be lost and strand the rest of a batch.

Wrong key, wrong password, or a tampered file all fail loudly during decryption. Every write goes to a temporary file that is flushed and renamed, so a crash or failure never leaves a half-written file or destroys an existing one.

The exact byte layout is in [FORMAT.md](FORMAT.md), with test vectors in `test/vectors/`. The source code is public. This is deliberate. A cryptographic tool being secure only because its implementation is secret is not real security, real security comes from the key being the only secret, ever. See [SECURITY.md](SECURITY.md) for the threat model and how to report a problem.

Files written by 0.1.0 (format version 1) still decrypt. New files use format version 2, which 0.1.0 cannot read.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

GPL-3.0. See LICENSE.
