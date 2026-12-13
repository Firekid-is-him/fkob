# Changelog

All notable changes to this project are documented here.

Format follows Keep a Changelog. This project uses semantic versioning: major.minor.patch.

## [0.3.7]

Security hardening, a new streaming file format, and a large feature pass. Files written by 0.1.0 still decrypt. Files written by 0.3.7 use format version 2 and cannot be read by 0.1.0. See FORMAT.md.

### Security

- The GUI server now listens on 127.0.0.1 only. Before, it listened on every network interface with no authentication, so anyone on the same network could use it.
- GUI API calls need a random per-run session token, requests with an unexpected Host header (DNS rebinding) or a foreign Origin are refused, and responses carry a content security policy and related headers.
- GUI downloads use one-time links backed by a private temp folder that is removed on exit. Before, results were base64 inside JSON in a shared, predictable temp location.
- The GUI no longer loads Google Fonts, so it makes no external requests.
- Updated `adm-zip` to 0.6.1 and cleared every `npm audit` finding.
- Zip handling now rejects entries over a size limit before inflating them, caps total size and entry count, rejects duplicate entries, and rejects unsafe names (`..`, absolute paths, drive letters) when restoring.
- Argon2 parameters, chunk sizes and header flags read from a file are range checked before use.
- The header is authenticated. Flags, chunk size, nonce prefix and Argon2 parameters are bound to the key slots, and the chunk size, named-payload flag and nonce prefix are bound to every content chunk.

### Fixed

- Tests assert forward-slash paths on every platform, so the suite passes on Windows.
- The test suite removes its temporary folders when it finishes.
- Decrypting a zip could corrupt a normal entry whose content happened to start with the bytes `FKNM`: it was renamed and its data truncated. Hidden names are now marked by an authenticated header flag.
- `main` pointed at a file that did not exist, so `require('fkobf')` failed. There is now a real library entry point with TypeScript types.
- `--out` was accepted by `encrypt` and `decrypt` but ignored. It now works for files, folders and zips.
- The CLI reported version 1.0.0 while package.json said 0.1.0. Both now come from package.json.
- A wrong raw key no longer blocks a correct password when both are supplied.
- The GUI static server returned 404 for any URL with a query string.
- The changelog file was named `CHANGELOG.MD` while the README linked `CHANGELOG.md`.
- The GUI now opens your browser, as the README always said it did.

### Changed

- Encrypted files are now written in chunks with the STREAM construction (format version 2). Memory use no longer depends on file size, and files over 2 GB work.
- Password mode derives its key once per batch instead of once per file. A folder of 1000 files no longer pays for 1000 Argon2 runs.
- Every write is atomic: temporary file, flush, rename. A failed decrypt leaves no partial output and keeps an existing destination file.
- `obfuscate` no longer overwrites your source by default. A file `a.js` becomes `a.obf.js` and a folder `src` becomes `src-obf`. Use `--in-place` to overwrite. `node_modules` and `.git` are skipped.
- `--delete-original` now verifies each output before deleting its source.
- A generated key is shown before encryption starts, with a confirmation, instead of after.
- A wrong key or password on a whole batch exits with code 3, a partly failed batch with code 4, usage errors with code 2.
- The GUI upload limit is configurable (`--max-upload`, 256 MB by default) and uploads show progress.

### Added

- `decrypt` accepts `--yes` (no effect, decrypt never asks) so scripts can pass the same flags as `encrypt`.
- `fkobf rekey`: change the key or password without re-encrypting content. Also upgrades version 1 files.
- `fkobf verify` can check full integrity with a key or password, and prints `--json`.
- Pipes: `fkobf encrypt -` and `fkobf decrypt -` use stdin and stdout.
- `--verify`, `--dry-run`, `--jobs`, `--include`, `--exclude`, `--quiet`, `--key-env`, `--key-out`, `--yes`, `--kdf-memory`, `--kdf-iterations`, `--chunk-size`.
- `.fkobignore` support.
- Progress bar in the terminal.
- `fkobf backup-key` and `fkobf restore-key`: numbered paper backup with check values, printable page with QR code, available in the GUI too.
- Obfuscation: `--seed`, `--reserve`, `--reserve-strings`, `--target`, `--source-type`, `--flag`, `--include`, `--exclude`, `--dry-run`. Advanced options in the GUI. ES module sources are handled, and output is syntax checked before it is written.
- Library API (`require('fkobf')`) with TypeScript types.
- FORMAT.md (file format specification), SECURITY.md (threat model and reporting), known-answer test vectors.
- CI: tests on Linux, macOS and Windows for Node 18, 20 and 22, a production dependency audit, and Dependabot.

### Release process

- Publishing uses npm trusted publishing (OIDC) from GitHub Actions with provenance. No npm token is stored in the repository or its secrets.

## [0.1.0]

Initial release.

### Added

- AES-256-GCM encryption and decryption for individual files, whole folders, and zip archives.
- Two independent unlock methods per encrypted item: an auto-generated 64 character key, a user set password, or both at once. Either one alone is enough to decrypt.
- Argon2id key derivation for password mode, run through hash-wasm with no native compilation required.
- In-place encryption: folders and zips keep their structure and filenames, each file is encrypted individually rather than bundled into one archive.
- Optional filename hiding for zip entries, renamed to index based names with the real name stored encrypted inside the payload.
- Self-contained file headers: every encrypted file carries its own wrapped key material, so no external manifest is required and no single lost file can strand an entire batch.
- Tamper detection via GCM authentication tags. Wrong key, wrong password, and corrupted files all fail loudly rather than producing silently broken output.
- JavaScript obfuscation mode using javascript-obfuscator, with light, medium, and heavy presets. Output remains directly runnable, no key or password involved.
- Advanced flag overrides for individual obfuscation settings: identifier renaming, control flow flattening, dead code injection, string encryption, self defending code, debug protection, console disabling, and compaction.
- Full CLI: encrypt, decrypt, obfuscate, verify, and gui commands.
- Non interactive decrypt and encrypt support via environment variables, for use in CI and deploy pipelines.
- Local web GUI served from a plain Node http server, no external framework, with drag and drop, native folder picking, and a key reveal flow that requires explicit acknowledgment before continuing.
- Automated test suite covering encrypt and decrypt round trips, wrong key and wrong password rejection, tamper detection, dual unlock behavior, zip filename hiding, and all three obfuscation presets.
- GitHub Actions workflow to run the test suite on every push and pull request to main.
- GitHub Actions workflow to publish to npm on a version tag push or manual dispatch, including automatic version bump and commit when the dispatched version differs from package.json.
- GPL-3.0 license.
