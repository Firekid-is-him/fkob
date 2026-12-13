const pkg = require('../package.json')
const cryptoCore = require('./crypto-core')
const streamCore = require('./stream-core')
const container = require('./container')
const zipHandler = require('./zip-handler')
const ops = require('./ops')
const obfuscateCore = require('./obfuscate-core')
const keyBackup = require('./key-backup')

module.exports = {
  version: pkg.version,

  createSession: cryptoCore.createSession,
  generateRawKey: cryptoCore.generateRawKey,
  rawKeyToHex: cryptoCore.rawKeyToHex,
  hexToRawKey: cryptoCore.hexToRawKey,
  encryptBuffer: cryptoCore.encryptBuffer,
  decryptBuffer: cryptoCore.decryptBuffer,

  encryptStream: streamCore.encryptStream,
  decryptStream: streamCore.decryptStream,
  encryptFile: streamCore.encryptFile,
  decryptFile: streamCore.decryptFile,
  verifyFile: streamCore.verifyFile,
  rekeyFile: streamCore.rekeyFile,
  inspectFile: streamCore.inspectFile,

  encryptPath: ops.encryptPath,
  decryptPath: ops.decryptPath,
  rekeyPath: ops.rekeyPath,
  verifyPath: ops.verifyPath,

  encryptZip: zipHandler.encryptZip,
  decryptZip: zipHandler.decryptZip,
  rekeyZip: zipHandler.rekeyZip,

  parseHeader: container.parseHeader,
  isValidContainer: container.isValidContainer,

  obfuscateCode: obfuscateCore.obfuscateCode,
  obfuscateFile: obfuscateCore.obfuscateFile,
  obfuscatePath: obfuscateCore.obfuscatePath,

  formatKeyForPaper: keyBackup.formatKeyForPaper,
  parsePaperKey: keyBackup.parsePaperKey,
  keyFingerprint: keyBackup.keyFingerprint
}
