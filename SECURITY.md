# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

- Use GitHub's private reporting: the **Security** tab of https://github.com/Firekid-is-him/fkob, then **Report a vulnerability**.
- Include the fkobf version (`fkobf --version`), what you did, what you expected and what happened. A proof of concept file is welcome.

You will get an acknowledgement as soon as the report is read, and a fix or a clear explanation afterwards. Fixes ship as a patch release with the advisory credited to you unless you prefer otherwise.

Supported versions: the latest published release.

## Threat model

fkobf is a local tool. The design assumes the machine you run it on is yours.

**What it protects against**

- Someone who gets the encrypted files but not the key or password. AES-256-GCM with a random per-file data key, Argon2id for passwords.
- Tampering with encrypted files. Truncation, appended data, reordered or spliced chunks, and edits to the header all fail authentication. Wrong credentials and corrupted files fail loudly instead of producing garbage.
- Hostile files. Argon2 parameters, chunk sizes and zip sizes read from a file are range checked before use, zip entry names cannot escape the output, and zip inputs are limited in entry count and size.
- Other machines and web pages talking to the GUI. The GUI listens on 127.0.0.1, needs a random per-run session token, checks the Host and Origin headers, and serves download links that work once.
- Half-written output. Every write goes to a temporary file that is flushed and renamed. A failed or interrupted run leaves existing files intact.

**What it does not protect against**

- Malware or another user on the machine you run it on. Keys and passwords exist in memory while it runs, and `--key-env`/`--password-env` secrets are visible to your own environment.
- Weak passwords. Argon2id slows guessing, it does not stop it. Use a long password or the generated key.
- Losing the key and password. There is no recovery path by design.
- File names, sizes and folder structure. Folder and zip names stay visible unless you use zip `--hide-names`. File sizes are visible to within the chunk overhead.
- Running code. Decrypted source has to exist in memory to execute, and obfuscation raises the cost of reading code, it does not make it unreadable.

**Known limits**

- The GUI and zip handling read whole files into memory. Use the command line on folders for large data, it streams from disk. The GUI caps uploads (256 MB by default, `--max-upload` to change).
- The container format has not had an independent third-party review. `FORMAT.md` is public so it can be reviewed, and `test/vectors/` allow other implementations to be checked against it.

## Supply chain

- Releases are published from GitHub Actions with npm trusted publishing (OIDC). There is no long-lived npm token, and each release carries a provenance statement.
- CI runs the tests on Linux, macOS and Windows and audits production dependencies on every push. Dependabot proposes dependency and workflow updates weekly.
