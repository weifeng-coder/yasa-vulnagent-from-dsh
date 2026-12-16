/**
 * Repository language, monorepo subproject, and `.yasa` index inspection helpers.
 *
 * @module @deepseek-ai/dsh-yasa-mcp/repo-scope
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'

/** Default threshold above which `yasa_init_async` requires `subproject_path` or `force: true`. */
export const DEFAULT_MAX_YASA_FILES = 3000

const SKIP_DIRS = new Set([
  '.git',
  '.yasa',
  '.codeql',
  '.audit-runs',
  'node_modules',
  'dist',
  'build',
  'out',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  'third_party',
  'coverage',
])

const BUILD_MARKERS = new Set([
  'package.json',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'go.mod',
  'pyproject.toml',
])

const NOISE_SEGMENTS = new Set(['test', 'tests', 'unittest', 'examples', 'example', 'docs', 'benchmarks', 'fixtures'])

const EXT_LANG: Readonly<Record<string, 'javascript' | 'java' | 'golang' | 'python' | 'cpp'>> = {
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.ts': 'javascript',
  '.tsx': 'javascript',
  '.java': 'java',
  '.go': 'golang',
  '.py': 'python',
  '.c': 'cpp',
  '.cc': 'cpp',
  '.cpp': 'cpp',
  '.cxx': 'cpp',
  '.h': 'cpp',
  '.hh': 'cpp',
  '.hpp': 'cpp',
}

/** Language counts and subproject candidates discovered for a repository root. */
export interface RepoScopeInfo {
  project_path: string
  language_counts: Record<string, number>
  yasa_file_count: number
  cpp_file_count: number
  primary_language: string
  recommended_subprojects: string[]
  indexed_subprojects: string[]
  scan_truncated: boolean
}

/**
 * Resolve `subprojectPath` within `projectRoot`, rejecting escapes outside the root.
 * @param projectRoot - Absolute path to the repository root.
 * @param subprojectPath - Optional relative subdirectory inside `projectRoot`.
 * @returns Resolved directory path.
 */
export function resolveScopedProjectPath(projectRoot: string, subprojectPath?: string): string {
  const root = resolve(projectRoot)
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new Error(`Project directory does not exist: ${root}`)
  }
  const trimmed = subprojectPath?.trim()
  if (!trimmed) return root
  const target = resolve(root, trimmed)
  const rel = relative(root, target)
  if (rel.startsWith('..') || resolve(root, rel) !== target) {
    throw new Error(`subproject_path must stay inside project_path: ${trimmed}`)
  }
  if (!existsSync(target) || !statSync(target).isDirectory()) {
    throw new Error(`Subproject directory does not exist: ${target}`)
  }
  return target
}

/**
 * Return true when `projectPath` already has a finalized `yasamcp` index config.
 * @param projectPath - Directory to check for `.yasa/yasamcp/project_config.json`.
 * @returns True if `project_config.json` exists and is readable JSON.
 */
export function hasYasaIndex(projectPath: string): boolean {
  const cfgPath = join(resolve(projectPath), '.yasa', 'yasamcp', 'project_config.json')
  if (!existsSync(cfgPath)) return false
  try {
    JSON.parse(readFileSync(cfgPath, 'utf8'))
    return true
  } catch {
    return false
  }
}

/**
 * Find subprojects under `projectRoot` that already contain a `.yasa/yasamcp/project_config.json`.
 * @param projectRoot - Absolute repository root path.
 * @param maxDepth - Maximum relative folder depth to check (default 4, covering scoped `@scope/pkg` workspaces).
 * @returns Sorted list of absolute subproject paths with ready YASA caches.
 */
export function findIndexedSubprojects(projectRoot: string, maxDepth = 4): string[] {
  const root = resolve(projectRoot)
  if (!existsSync(root) || !statSync(root).isDirectory()) return []
  const found: string[] = []
  const queue: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }]

  while (queue.length > 0) {
    const current = queue.shift()
    if (!current) break
    if (current.depth > 0 && hasYasaIndex(current.dir)) {
      found.push(current.dir)
    }
    if (current.depth >= maxDepth) continue
    let entries: string[]
    try {
      entries = readdirSync(current.dir)
    } catch {
      continue
    }
    for (const name of entries) {
      if (name.startsWith('.') || SKIP_DIRS.has(name)) continue
      const child = join(current.dir, name)
      try {
        if (statSync(child).isDirectory()) {
          queue.push({ dir: child, depth: current.depth + 1 })
        }
      } catch {
        continue
      }
    }
  }
  return found.sort()
}

function readPomModules(root: string): string[] {
  const pomPath = join(root, 'pom.xml')
  if (!existsSync(pomPath)) return []
  try {
    const xml = readFileSync(pomPath, 'utf8')
    const matches = [...xml.matchAll(/<module>\s*([^<\s][^<]*?)\s*<\/module>/g)]
    return matches
      .map(m => m[1]?.trim() ?? '')
      .filter(mod => mod.length > 0 && existsSync(join(root, mod)))
  } catch {
    return []
  }
}

function hasNoiseSegment(relPath: string): boolean {
  return relPath
    .split('/')
    .filter(Boolean)
    .some(seg => NOISE_SEGMENTS.has(seg.toLowerCase()))
}

function readTextSafe(filePath: string): string | undefined {
  if (!existsSync(filePath)) return undefined
  try {
    return readFileSync(filePath, 'utf8')
  } catch (err) {
    // Missing permissions or transient I/O errors fall back to directory walking; unused detail: err.
    void err
    return undefined
  }
}

function isDirSafe(targetPath: string): boolean {
  if (!existsSync(targetPath)) return false
  try {
    return statSync(targetPath).isDirectory()
  } catch (err) {
    // Broken symlinks or transient stat errors cannot be workspace directories; unused detail: err.
    void err
    return false
  }
}

function expandWorkspacePattern(root: string, rawPattern: string): string[] {
  const normalized = rawPattern.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
  if (!normalized || normalized.startsWith('!')) return []
  const parts = normalized.split('/').filter(Boolean)
  let candidates: string[] = ['']

  for (const part of parts) {
    const next: string[] = []
    if (!part.includes('*')) {
      for (const prefix of candidates) {
        const rel = prefix ? `${prefix}/${part}` : part
        if (isDirSafe(join(root, rel))) next.push(rel)
      }
    } else {
      const matcher = new RegExp(`^${part.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`)
      for (const prefix of candidates) {
        const parentAbs = prefix ? join(root, prefix) : root
        let entries: string[]
        try {
          entries = readdirSync(parentAbs)
        } catch {
          continue
        }
        for (const name of entries) {
          if (name.startsWith('.') || SKIP_DIRS.has(name) || !matcher.test(name)) continue
          const rel = prefix ? `${prefix}/${name}` : name
          if (isDirSafe(join(root, rel))) next.push(rel)
        }
      }
    }
    candidates = next
    if (candidates.length === 0) break
  }

  return candidates.filter((rel) => {
    if (!rel || hasNoiseSegment(rel)) return false
    const abs = join(root, rel)
    try {
      return readdirSync(abs).some(name => BUILD_MARKERS.has(name))
    } catch {
      return false
    }
  })
}

function readNodeWorkspaceModules(root: string): string[] {
  const patterns: string[] = []

  const pnpmText = readTextSafe(join(root, 'pnpm-workspace.yaml'))
  if (pnpmText !== undefined) {
    let inPackages = false
    for (const rawLine of pnpmText.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '').trimEnd()
      if (!line.trim()) continue
      if (/^\s*packages\s*:/.test(line)) {
        inPackages = true
        continue
      }
      if (inPackages && !/^\s/.test(line) && !line.trimStart().startsWith('-')) {
        inPackages = false
      }
      if (inPackages) {
        const item = /^\s*-\s*(.+)$/.exec(line)?.[1]?.trim().replace(/^['"]|['"]$/g, '')
        if (item) patterns.push(item)
      }
    }
  }

  const pkgText = readTextSafe(join(root, 'package.json'))
  if (pkgText !== undefined) {
    let pkg: { workspaces?: unknown } | undefined
    try {
      pkg = JSON.parse(pkgText) as { workspaces?: unknown }
    } catch (err) {
      // Malformed package.json falls back to directory traversal; unused detail: err.
      void err
    }
    const raw = pkg && Array.isArray(pkg.workspaces)
      ? pkg.workspaces
      : (pkg?.workspaces && typeof pkg.workspaces === 'object'
          && Array.isArray((pkg.workspaces as { packages?: unknown }).packages))
        ? (pkg.workspaces as { packages: unknown[] }).packages
        : []
    for (const entry of raw) {
      if (typeof entry === 'string') patterns.push(entry)
    }
  }

  const resolved: string[] = []
  for (const pattern of patterns) {
    resolved.push(...expandWorkspacePattern(root, pattern))
  }
  return resolved
}

function readGoWorkModules(root: string): string[] {
  const goWorkPath = join(root, 'go.work')
  if (!existsSync(goWorkPath)) return []
  try {
    const content = readFileSync(goWorkPath, 'utf8')
    const out: string[] = []
    let inBlock = false
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.replace(/\/\/.*$/, '').trim()
      if (!line) continue
      if (/^use\s*\(/.test(line)) {
        inBlock = true
        continue
      }
      if (inBlock && line === ')') {
        inBlock = false
        continue
      }
      const mod = inBlock ? line : /^use\s+(\S+)$/.exec(line)?.[1]
      if (mod) {
        const cleaned = mod.replace(/^['"]|['"]$/g, '').replace(/^\.\//, '')
        if (cleaned && cleaned !== '.' && existsSync(join(root, cleaned))) out.push(cleaned)
      }
    }
    return out
  } catch {
    return []
  }
}

function readDeclaredSubprojects(root: string): string[] {
  return [
    ...readPomModules(root),
    ...readNodeWorkspaceModules(root),
    ...readGoWorkModules(root),
  ]
}

const LOW_PRIORITY_SUBPROJECT_RE = new RegExp(
  '(^|/|-)(frontend|ui|editor|docs|test|tests|test-utils|example|examples|benchmark|benchmarks|fixture|fixtures|storybook|i18n|client)(/|$|-)',
)
const HIGH_PRIORITY_SUBPROJECT_RE = new RegExp(
  '(^|/)(cli|server|api|core|workflow|gateway|web|app|backend|auth|rpc|task-runner|code-runtime|runtime|sandbox|executor|worker|mcp|agent|webhook|hook)(/|$)',
)

function subprojectPriority(relPath: string): number {
  const lower = relPath.toLowerCase()
  if (LOW_PRIORITY_SUBPROJECT_RE.test(lower)) return 3
  if (HIGH_PRIORITY_SUBPROJECT_RE.test(lower)) return 0
  if (/(task-runner|code-runtime|sandbox|runtime|executor)/.test(lower)) return 0
  if (/(^|\/)(packages|services|modules|apps)\//.test(lower)) return 1
  return 2
}

/**
 * Inspect source file counts, language distribution, and subproject slices in `projectRoot`.
 * @param projectRoot - Absolute path to the repository or subproject directory.
 * @param maxScanFiles - Soft cap for file walking so huge monorepos respond promptly.
 * @returns Language counts and prioritized subproject slicing hints.
 */
export function inspectRepoScope(projectRoot: string, maxScanFiles = 8000): RepoScopeInfo {
  const root = resolve(projectRoot)
  const counts: Record<string, number> = {}
  const candidateSubprojects = new Set<string>(readDeclaredSubprojects(root))
  const indexed = findIndexedSubprojects(root)
  let scanned = 0
  let truncated = false

  const stack: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }]
  while (stack.length > 0) {
    const current = stack.pop()
    if (!current) break
    const rel = relative(root, current.dir).replace(/\\/g, '/')

    let names: string[]
    try {
      names = readdirSync(current.dir)
    } catch {
      continue
    }

    if (current.depth >= 1 && current.depth <= 4 && candidateSubprojects.size < 150) {
      if (!hasNoiseSegment(rel)) {
        if (names.some(n => BUILD_MARKERS.has(n))) {
          candidateSubprojects.add(rel)
        }
      }
    }

    for (const name of names) {
      if (name.startsWith('.') || SKIP_DIRS.has(name)) continue
      const full = join(current.dir, name)
      let st
      try {
        st = statSync(full)
      } catch {
        continue
      }
      if (st.isDirectory()) {
        stack.push({ dir: full, depth: current.depth + 1 })
      } else if (st.isFile()) {
        const lang = EXT_LANG[extname(name).toLowerCase()]
        if (lang !== undefined) {
          counts[lang] = (counts[lang] ?? 0) + 1
        }
        scanned += 1
        if (scanned >= maxScanFiles) {
          truncated = true
          break
        }
      }
    }
    if (truncated) break
  }

  const yasaFileCount = (counts.javascript ?? 0) + (counts.java ?? 0) + (counts.golang ?? 0) + (counts.python ?? 0)
  const cppFileCount = counts.cpp ?? 0
  const primaryLanguage = Object.entries(counts).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'unknown'
  const recommended = [...candidateSubprojects]
    .sort((a, b) => subprojectPriority(a) - subprojectPriority(b) || a.localeCompare(b))
    .slice(0, 25)

  return {
    project_path: root,
    language_counts: counts,
    yasa_file_count: yasaFileCount,
    cpp_file_count: cppFileCount,
    primary_language: primaryLanguage,
    recommended_subprojects: recommended,
    indexed_subprojects: indexed,
    scan_truncated: truncated,
  }
}
