/// <reference types="node" />
import { Readable, Writable } from 'stream'

export const version: string

export interface Kdf {
  /** Argon2id memory in KiB, 8192 to 1048576. Default 65536. */
  memoryKiB?: number
  /** Argon2id iterations, 1 to 16. Default 3. */
  iterations?: number
  /** Argon2id parallelism, 1 to 8. Default 1. */
  parallelism?: number
}

export interface KeySession {
  readonly generatedRawKey: Buffer | null
  hasCredentials(): boolean
}

export interface Credentials {
  /** A 32 byte key, or `true` when encrypting to generate one. */
  rawKey?: Buffer | true
  password?: string
  /** Reuse one session across many files so Argon2 runs once. */
  session?: KeySession
}

export interface EncryptOptions extends Credentials {
  kdf?: Kdf
  /** Chunk size is 2^chunkLog2 bytes, 10 to 26. Default 16. */
  chunkLog2?: number
}

export interface DecryptOptions {
  rawKey?: Buffer
  password?: string
  session?: KeySession
}

export interface EncryptResult {
  output: Buffer
  generatedRawKey: Buffer | null
}

export interface FileEncryptOptions extends EncryptOptions {
  /** Decrypt the output and compare it with the input before returning. */
  verify?: boolean
  mode?: number
}

export interface BatchFile {
  src: string
  dest: string
}

export interface BatchFailure {
  src: string
  error: string
  code?: string
}

export interface BatchResult {
  dryRun: boolean
  plan: BatchFile[]
  files: BatchFile[]
  failed: BatchFailure[]
  count: number
  generatedRawKey?: Buffer | null
  skipped?: string[]
}

export interface BatchFilterOptions {
  include?: string[]
  exclude?: string[]
  useIgnoreFile?: boolean
  jobs?: number
  dryRun?: boolean
  out?: string
  onProgress?: (progress: { done: number; total: number; file: string }) => void
}

export interface EncryptPathOptions extends EncryptOptions, BatchFilterOptions {
  hideNames?: boolean
  deleteOriginal?: boolean
  verify?: boolean
  /** Called with the generated key before any file is written. */
  onKeyReady?: (rawKey: Buffer) => void | Promise<void>
  limits?: ZipLimits
}

export interface DecryptPathOptions extends DecryptOptions, BatchFilterOptions {
  limits?: ZipLimits
}

export interface RekeyPathOptions extends BatchFilterOptions {
  oldRawKey?: Buffer
  oldPassword?: string
  newRawKey?: Buffer | true
  newPassword?: string
  kdf?: Kdf
  onKeyReady?: (rawKey: Buffer) => void | Promise<void>
  limits?: ZipLimits
}

export interface ZipLimits {
  maxEntries?: number
  maxEntrySize?: number
  maxTotalSize?: number
}

export interface HeaderInfo {
  version: 1 | 2
  hasKeySlot: boolean
  hasPasswordSlot: boolean
  namedPayload: boolean
  chunkSize: number | null
  kdf: Required<Kdf> | null
  headerLength: number
}

export interface VerifyResult {
  file: string
  valid: boolean
  header: HeaderInfo | null
  /** null when no credentials were supplied */
  intact: boolean | null
  error: string | null
  code?: string
}

export function createSession(options: Credentials & { kdf?: Kdf }): KeySession
export function generateRawKey(): Buffer
export function rawKeyToHex(rawKey: Buffer): string
export function hexToRawKey(hex: string): Buffer

export function encryptBuffer(plaintext: Buffer | Uint8Array, options: EncryptOptions): Promise<EncryptResult>
export function decryptBuffer(file: Buffer, options: DecryptOptions): Promise<Buffer>

export function encryptStream(source: Readable, destination: Writable, options: EncryptOptions): Promise<{ generatedRawKey: Buffer | null }>
export function decryptStream(source: Readable, destination: Writable, options: DecryptOptions): Promise<{ version: number; named: boolean; chunkLog2: number | null }>

export function encryptFile(sourcePath: string, destPath: string, options: FileEncryptOptions): Promise<{ generatedRawKey: Buffer | null }>
export function decryptFile(sourcePath: string, destPath: string, options: DecryptOptions & { mode?: number }): Promise<{ version: number; named: boolean; chunkLog2: number | null }>
export function verifyFile(path: string, options: DecryptOptions): Promise<{ version: number; named: boolean; chunkLog2: number | null }>
export function rekeyFile(path: string, oldOptions: DecryptOptions, newOptions: EncryptOptions, outPath?: string): Promise<{ generatedRawKey: Buffer | null }>
export function inspectFile(path: string): Promise<HeaderInfo>

export function encryptPath(inputPath: string, options: EncryptPathOptions): Promise<BatchResult>
export function decryptPath(inputPath: string, options: DecryptPathOptions): Promise<BatchResult>
export function rekeyPath(inputPath: string, options: RekeyPathOptions): Promise<BatchResult>
export function verifyPath(inputPath: string, options: DecryptOptions & BatchFilterOptions): Promise<VerifyResult[]>

export function encryptZip(zipPath: string, options: EncryptOptions & { hideNames?: boolean; outPath?: string; limits?: ZipLimits; verify?: boolean; onKeyGenerated?: (key: Buffer) => void }): Promise<string>
export function decryptZip(zipPath: string, options: DecryptOptions & { outPath?: string; limits?: ZipLimits; onSkip?: (entryName: string) => void }): Promise<string>
export function rekeyZip(zipPath: string, oldOptions: DecryptOptions, newOptions: EncryptOptions, extra?: { outPath?: string; limits?: ZipLimits }): Promise<string>

export function parseHeader(buffer: Buffer): { version: number; headerLength: number; hasKeySlot: boolean; hasPasswordSlot: boolean; named: boolean }
export function isValidContainer(buffer: Buffer): boolean

export type ObfuscationPreset = 'light' | 'medium' | 'heavy'

export interface ObfuscationFlags {
  rename?: boolean
  renameGlobals?: boolean
  controlFlow?: boolean
  deadCode?: boolean
  stringEncrypt?: boolean
  selfDefending?: boolean
  debugProtect?: boolean
  noConsole?: boolean
  compact?: boolean
}

export interface ObfuscationExtra {
  seed?: number | string
  reserve?: string[]
  reserveStrings?: string[]
  target?: 'browser' | 'browser-no-eval' | 'node'
  sourceType?: 'auto' | 'script' | 'module'
}

export interface ObfuscatePathOptions extends ObfuscationExtra {
  preset?: ObfuscationPreset
  advancedFlags?: ObfuscationFlags
  out?: string
  inPlace?: boolean
  include?: string[]
  exclude?: string[]
  copyOthers?: boolean
  dryRun?: boolean
}

export function obfuscateCode(source: string, preset?: ObfuscationPreset, advancedFlags?: ObfuscationFlags, extra?: ObfuscationExtra): string
export function obfuscateFile(filePath: string, outputPath: string, preset?: ObfuscationPreset, advancedFlags?: ObfuscationFlags, extra?: ObfuscationExtra): string
export function obfuscatePath(inputPath: string, options: ObfuscatePathOptions): {
  plan: Array<{ src: string; dest: string; type: 'obfuscate' | 'copy' }>
  files: Array<{ src: string; dest: string; type: 'obfuscate' | 'copy' }>
  failed: Array<{ src: string; dest: string; type: string; error: string }>
}

export function formatKeyForPaper(rawKey: Buffer): string[]
export function parsePaperKey(text: string): Buffer
export function keyFingerprint(rawKey: Buffer): string
