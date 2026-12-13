# fkobf container format

This document specifies the `.fkob` file format written by fkobf 0.3.7 and later (format version 2), and the legacy version 1 format written by 0.1.0. It is complete enough to write an independent decryptor. `test/vectors/` holds known-answer files, and the 0.3.7 vector was decrypted by an independent implementation written from this document alone.

All multi-byte integers are big endian. All AES-256-GCM tags are 16 bytes. All GCM nonces are 12 bytes.

## Version policy

- The writer always writes the newest version.
- A reader must reject a version it does not know, and must reject a header with any unknown flag bit set.
- Version 1 files are read only, never written. `fkobf rekey` converts a version 1 file to version 2 by re-encrypting it.
- Anything that changes how existing bytes are interpreted gets a new version number. Adding behaviour that older readers can detect and refuse is done with a flag bit.

## Version 2 layout

```
offset  size  field
0       4     magic "FKOB" (0x46 0x4B 0x4F 0x42)
4       1     version = 2
5       1     flags
6       1     chunkLog2
7       7     noncePrefix (random)
14      9     kdf params            only if flag 0x02 is set
...     60    key slot              only if flag 0x01 is set
...     76    password slot         only if flag 0x02 is set
...     ...   ciphertext chunks
```

Flags:

| bit  | meaning |
|------|---------|
| 0x01 | key slot present |
| 0x02 | password slot present (Argon2id parameters present) |
| 0x04 | named payload: the plaintext starts with a filename header (used by zip `--hide-names`) |

At least one of 0x01 and 0x02 must be set. Bits 0x08 to 0x80 must be zero.

`chunkLog2` is the plaintext chunk size exponent. Chunk size is `2^chunkLog2` bytes. Allowed range is 10 to 26. The default is 16 (64 KiB).

KDF params (present only with a password slot):

```
0  4  memoryKiB     allowed 8192 .. 1048576
4  4  iterations    allowed 1 .. 16
8  1  parallelism   allowed 1 .. 8
```

Readers must enforce these bounds before running Argon2, so a hostile file cannot demand unbounded memory or time. Writers default to 65536 KiB, 3 iterations, parallelism 1.

Key slot (60 bytes): `wrappedDek (32) | nonce (12) | tag (16)`.

Password slot (76 bytes): `salt (16) | wrappedDek (32) | nonce (12) | tag (16)`.

The header ends after the last present slot. The ciphertext starts there.

## Keys

- The **DEK** (data encryption key) is 32 random bytes, new for every file.
- The **raw key** is the 32 byte key the user holds (shown as 64 hex characters).
- The **password key** is `Argon2id(password UTF-8 bytes, salt, memoryKiB, iterations, parallelism, outputLength = 32)`.

Each slot holds the DEK encrypted with AES-256-GCM under the raw key or the password key. The plaintext of a slot is the 32 byte DEK, so the `wrappedDek` is 32 bytes of ciphertext.

### Slot authenticated data

Slots are encrypted with AAD equal to the **fixed prefix**: all header bytes from offset 0 up to and including the KDF params (or up to byte 14 when there is no password slot). This binds the version, flags, chunk size, nonce prefix and Argon2 parameters to the slots, so none of them can be altered without the slot failing to unwrap.

When both slots are present both use the same AAD. A password slot does not separately authenticate the key slot bytes and vice versa. Tampering with the slot you do not unlock with does not affect decryption through the other slot.

## Content encryption (STREAM construction)

The plaintext is split into chunks of exactly `2^chunkLog2` bytes. Only the last chunk may be shorter. The last chunk is never empty unless the whole plaintext is empty, in which case there is exactly one empty chunk. A plaintext whose length is an exact multiple of the chunk size ends with a full chunk, not an extra empty one.

Chunk number `i` (starting at 0) is encrypted with AES-256-GCM under the DEK:

```
nonce = noncePrefix (7) | i as uint32 big endian (4) | final (1)
final = 0x01 for the last chunk, 0x00 for every other chunk
aad   = "FKOB" | version (1) | (flags & 0x04) (1) | chunkLog2 (1) | noncePrefix (7)      (14 bytes)
output = ciphertext | tag
```

Every full chunk occupies `2^chunkLog2 + 16` bytes on disk. The final chunk occupies between 16 and `2^chunkLog2 + 16` bytes.

To decrypt, read `2^chunkLog2 + 16` bytes at a time. A chunk is final exactly when no more than that amount remains. Decrypt it with `final = 1` for the final chunk and `0` otherwise.

Security properties that follow:

- The nonce embeds the chunk index, so chunks cannot be reordered.
- The nonce embeds the final flag, so dropping chunks from the end, or appending bytes, fails authentication.
- The AAD binds the chunk size, the named-payload flag and the noncePrefix, so chunks cannot be spliced in from a different file.
- Plaintext is authenticated chunk by chunk. A streaming reader releases a chunk only after its tag verified. The file as a whole is only known to be complete once the final chunk verifies, so tools write to a temporary file and rename it on success.

The AAD deliberately does not include the key slots or the KDF parameters. That is what lets `fkobf rekey` replace the slots without touching the ciphertext.

The chunk counter is 32 bits, so the maximum file size is `2^32 * chunk size` (256 TiB at the default).

## Named payload (flag 0x04)

Used by zip `--hide-names`. After decrypting, the plaintext is:

```
"FKNM" (4) | nameLength (2) | name (UTF-8, nameLength bytes) | content
```

The flag is authenticated through the AAD, so it cannot be added or removed without detection. Readers must reject names that are empty, absolute, contain `..` segments, a drive letter or a NUL byte.

## Version 1 layout (read only)

```
0   4   magic "FKOB"
4   1   version = 1
5   1   flags (0x01 key slot, 0x02 password slot)
6   60  key slot                       if 0x01
..  76  password slot                  if 0x02
..  12  content nonce
..  16  content tag
..  ... ciphertext (single AES-256-GCM message)
```

Slots are wrapped with no AAD. The password key is `Argon2id(password, salt, 65536 KiB, 3 iterations, parallelism 1)`. The whole content is one GCM message with no AAD, so version 1 files must be read fully into memory and cannot be streamed. Version 1 hidden-name zip entries have no header flag, which is why version 2 added flag 0x04.

## Known-answer vectors

`test/vectors/vectors.json` lists the key, password, chunk size and Argon2 parameters for each vector file, and the expected plaintext.
