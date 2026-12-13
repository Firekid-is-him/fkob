const fs = require('fs')
const path = require('path')
const ignore = require('./ignore')
const { TMP_SUFFIX } = require('./stream-core')

const FKOB_EXTENSION = '.fkob'

function isTempArtifact(filePath) {
  return filePath.endsWith(TMP_SUFFIX)
}

function walkDirectory(rootPath, options) {
  const opts = options || {}
  const filter = opts.filter || null
  const results = []

  function walk(currentPath) {
    const entries = fs.readdirSync(currentPath, { withFileTypes: true })
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))

    for (const entry of entries) {
      const fullPath = path.join(currentPath, entry.name)
      const relPath = path.relative(rootPath, fullPath)

      if (entry.isDirectory()) {
        if (filter && !filter.acceptsDir(relPath)) continue
        walk(fullPath)
      } else if (entry.isFile()) {
        if (entry.name === ignore.IGNORE_FILE_NAME && currentPath === rootPath) continue
        if (isTempArtifact(entry.name)) continue
        if (filter && !filter.acceptsFile(relPath)) continue
        results.push(fullPath)
      }
    }
  }

  walk(rootPath)
  return results
}

function isFkobFile(filePath) {
  return filePath.endsWith(FKOB_EXTENSION)
}

function toEncryptedPath(originalPath) {
  return originalPath + FKOB_EXTENSION
}

function toDecryptedPath(fkobPath) {
  if (!isFkobFile(fkobPath)) {
    throw new Error(`Expected a ${FKOB_EXTENSION} file path`)
  }
  return fkobPath.slice(0, -FKOB_EXTENSION.length)
}

function buildFilter(rootPath, options) {
  const opts = options || {}
  const ignoreLines = opts.useIgnoreFile === false ? [] : ignore.loadIgnoreFile(rootPath)
  return ignore.createFilter({
    defaultIgnore: opts.defaultIgnore,
    ignoreLines,
    include: opts.include,
    exclude: opts.exclude
  })
}

function collectFiles(inputPath, options, predicate) {
  const stat = fs.statSync(inputPath)

  if (stat.isDirectory()) {
    const filter = buildFilter(inputPath, options)
    return walkDirectory(inputPath, { filter }).filter(predicate)
  }

  if (stat.isFile()) {
    return [inputPath]
  }

  throw new Error(`Not a file or directory: ${inputPath}`)
}

function collectTargetsForEncrypt(inputPath, options) {
  return collectFiles(inputPath, options, (filePath) => !isFkobFile(filePath))
}

function collectTargetsForDecrypt(inputPath, options) {
  const stat = fs.statSync(inputPath)
  if (stat.isFile() && !isFkobFile(inputPath)) {
    throw new Error(`Not a ${FKOB_EXTENSION} file: ${inputPath}`)
  }
  return collectFiles(inputPath, options, isFkobFile)
}

module.exports = {
  FKOB_EXTENSION,
  walkDirectory,
  isFkobFile,
  toEncryptedPath,
  toDecryptedPath,
  buildFilter,
  collectFiles,
  collectTargetsForEncrypt,
  collectTargetsForDecrypt
}
