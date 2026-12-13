const fs = require('fs')
const path = require('path')

const IGNORE_FILE_NAME = '.fkobignore'

function escapeRegex(char) {
  return /[\\^$.*+?()[\]{}|]/.test(char) ? `\\${char}` : char
}

function globToRegexSource(glob) {
  let out = ''
  let i = 0
  while (i < glob.length) {
    const char = glob[i]
    if (char === '*') {
      if (glob[i + 1] === '*') {
        const followedBySlash = glob[i + 2] === '/'
        if (followedBySlash) {
          out += '(?:.*/)?'
          i += 3
        } else {
          out += '.*'
          i += 2
        }
      } else {
        out += '[^/]*'
        i += 1
      }
    } else if (char === '?') {
      out += '[^/]'
      i += 1
    } else {
      out += escapeRegex(char)
      i += 1
    }
  }
  return out
}

function compilePattern(rawLine) {
  let line = rawLine.trim()
  if (!line || line.startsWith('#')) return null

  let negate = false
  if (line.startsWith('!')) {
    negate = true
    line = line.slice(1)
  }

  let dirOnly = false
  if (line.endsWith('/')) {
    dirOnly = true
    line = line.slice(0, -1)
  }

  if (!line) return null

  const anchored = line.startsWith('/') || line.includes('/')
  if (line.startsWith('/')) line = line.slice(1)

  const body = globToRegexSource(line)
  const source = anchored ? `^${body}$` : `^(?:.*/)?${body}$`

  return { regex: new RegExp(source), negate, dirOnly }
}

function compilePatterns(lines) {
  return lines.map(compilePattern).filter(Boolean)
}

function matchesAny(patterns, relPath, isDir) {
  let matched = false
  for (const pattern of patterns) {
    if (pattern.dirOnly && !isDir) continue
    if (pattern.regex.test(relPath)) {
      matched = !pattern.negate
    }
  }
  return matched
}

function toPosix(relPath) {
  return relPath.split(path.sep).join('/')
}

function createFilter(options) {
  const opts = options || {}
  const ignorePatterns = compilePatterns([...(opts.defaultIgnore || []), ...(opts.ignoreLines || []), ...(opts.exclude || [])])
  const includePatterns = compilePatterns(opts.include || []).filter((pattern) => !pattern.negate)

  function dirIgnored(relPath) {
    return matchesAny(ignorePatterns, relPath, true)
  }

  function ancestorsIgnored(relPath) {
    const segments = relPath.split('/')
    for (let i = 1; i < segments.length; i++) {
      if (dirIgnored(segments.slice(0, i).join('/'))) return true
    }
    return false
  }

  return {
    acceptsDir(relPath) {
      const posix = toPosix(relPath)
      return !ancestorsIgnored(posix) && !dirIgnored(posix)
    },
    acceptsFile(relPath) {
      const posix = toPosix(relPath)
      if (ancestorsIgnored(posix)) return false
      if (matchesAny(ignorePatterns, posix, false)) return false
      if (includePatterns.length > 0 && !includePatterns.some((pattern) => pattern.regex.test(posix))) return false
      return true
    }
  }
}

function loadIgnoreFile(rootDir) {
  const filePath = path.join(rootDir, IGNORE_FILE_NAME)
  try {
    return fs.readFileSync(filePath, 'utf8').split(/\r?\n/)
  } catch {
    return []
  }
}

module.exports = {
  IGNORE_FILE_NAME,
  compilePattern,
  createFilter,
  loadIgnoreFile,
  toPosix
}
