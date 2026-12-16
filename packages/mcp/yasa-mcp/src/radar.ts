/**
 * Pure `yasamcp` pre-triage radar: executes sink keyword probes, enclosing-function
 * lookup, cross-file caller/call-graph tracing, and auth-decorator consistency checks
 * strictly through `yasamcp` MCP queries (never calling `yasa-engine` directly).
 *
 * @module @deepseek-ai/dsh-yasa-mcp/radar
 */

import { spawn } from 'node:child_process'
import { basename, join, relative, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import type { NewAuditCandidateInput } from '@deepseek-ai/dsh-audit-ledger'
import { prepareToolCall, transformToolResult } from './proxy.ts'

/** Caller abstraction over `yasamcp` MCP tools (stdio client or test stub). */
export interface YasamcpToolCaller {
  callTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>>
}

/** Compact summary of controller/router authorization markers discovered via `yasamcp`. */
export interface AuthSurfaceRow {
  file_path: string
  decorators: string[]
  sample_lines: number[]
}

/** Aggregated result produced by `runYasamcpPreTriageRadar`. */
export interface YasamcpRadarResult {
  targets_scanned: string[]
  candidates: NewAuditCandidateInput[]
  auth_surfaces: AuthSurfaceRow[]
  stats: {
    sink_hits: number
    callers_resolved: number
    callgraphs_resolved: number
    auth_files: number
  }
}

interface SinkProbeSpec {
  id: string
  label: string
  severity: 'High' | 'Medium'
  cwe: string[]
  patterns: string[]
}

interface FunctionRecord {
  name: string
  fqn: string
  signature: string
  startLine: number
  endLine: number
}

const NOISE_PATH_RE = /(?:^|\/)(?:__tests__|tests?|unittest|fixtures?|mocks?|dist|build|node_modules)(?:\/|$)|\.(?:test|spec)\.[jt]sx?$/i
const SAFE_HEALTH_RE = /(?:health|metrics|ping|status|ready|liveness|version|favicon)/i

const JS_SINKS: readonly SinkProbeSpec[] = [
  {
    id: 'yasamcp.js.sandbox-vm-eval',
    label: 'VM / dynamic code evaluation sink',
    severity: 'High',
    cwe: ['CWE-94'],
    patterns: ['vm\\.runInContext', 'vm\\.runInNewContext', 'vm\\.createContext', 'runInContext\\(', 'createContext\\(', 'new Function\\('],
  },
  {
    id: 'yasamcp.js.command-exec',
    label: 'Command execution sink',
    severity: 'High',
    cwe: ['CWE-78'],
    patterns: ['execSync\\(', 'spawnSync\\(', 'execFile\\(', 'execFileSync\\(', 'child_process'],
  },
  {
    id: 'yasamcp.js.archive-tls-deser',
    label: 'Archive / YAML / TLS verification sink',
    severity: 'Medium',
    cwe: ['CWE-22', 'CWE-295'],
    patterns: ['tar\\.extract', 'adm-zip', 'unzipper', 'rejectUnauthorized\\s*:\\s*false', 'yaml\\.load\\('],
  },
]

const JAVA_SINKS: readonly SinkProbeSpec[] = [
  {
    id: 'yasamcp.java.exec-deser-expr',
    label: 'Command / deserialization / expression sink',
    severity: 'High',
    cwe: ['CWE-78', 'CWE-502'],
    patterns: ['ProcessBuilder', 'Runtime\\.getRuntime', 'ObjectInputStream', 'XMLDecoder', 'SpelExpressionParser', 'Ognl'],
  },
  {
    id: 'yasamcp.java.xxe-ssrf-sqli',
    label: 'XXE / SSRF / raw SQL sink',
    severity: 'Medium',
    cwe: ['CWE-611', 'CWE-918'],
    patterns: ['DocumentBuilderFactory', 'HttpURLConnection', 'createStatement'],
  },
]

const GO_SINKS: readonly SinkProbeSpec[] = [
  {
    id: 'yasamcp.go.exec',
    label: 'OS command / plugin sink',
    severity: 'High',
    cwe: ['CWE-78'],
    patterns: ['exec\\.Command', 'exec\\.CommandContext', 'plugin\\.Open'],
  },
  {
    id: 'yasamcp.go.ssrf-sql-file',
    label: 'SSRF / raw SQL / file write sink',
    severity: 'Medium',
    cwe: ['CWE-918', 'CWE-89'],
    patterns: ['http\\.NewRequest', 'db\\.Query\\(', 'os\\.WriteFile'],
  },
]

const PYTHON_SINKS: readonly SinkProbeSpec[] = [
  {
    id: 'yasamcp.python.code-cmd-deser',
    label: 'Code / command / deserialization sink',
    severity: 'High',
    cwe: ['CWE-94', 'CWE-78', 'CWE-502'],
    patterns: ['subprocess\\.', 'os\\.system', 'pickle\\.loads', 'yaml\\.load\\(', 'eval\\(', 'exec\\('],
  },
  {
    id: 'yasamcp.python.ssrf-sql',
    label: 'SSRF / SQL execution sink',
    severity: 'Medium',
    cwe: ['CWE-918', 'CWE-89'],
    patterns: ['requests\\.(get|post)', 'cursor\\.execute\\('],
  },
]

const AUTH_PROBES_BY_LANG: Readonly<Record<string, readonly string[]>> = {
  javascript: ['@SkipAuth', '@GlobalScope', '@ProjectScope', '@ApiKeyScope', '@Controller\\('],
  typescript: ['@SkipAuth', '@GlobalScope', '@ProjectScope', '@ApiKeyScope', '@Controller\\('],
  java: ['@PermitAll', '@PreAuthorize', '@Secured', '@RestController'],
  python: ['@login_required', '@permission_required', 'Depends\\('],
  golang: ['Middleware', 'AuthRequired', 'SkipAuth'],
}

function getSinkProbes(language: string): readonly SinkProbeSpec[] {
  const norm = language.trim().toLowerCase()
  if (norm === 'java') return JAVA_SINKS
  if (norm === 'golang') return GO_SINKS
  if (norm === 'python') return PYTHON_SINKS
  return JS_SINKS
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}

function extractResultJson(res: Record<string, unknown>): Record<string, unknown> | undefined {
  if (isRecord(res.structuredContent)) return res.structuredContent
  const content = Array.isArray(res.content) ? res.content : []
  const first = isRecord(content[0]) ? content[0] : undefined
  const text = first && typeof first.text === 'string' ? first.text : ''
  if (!text.trim().startsWith('{')) return undefined
  try {
    const parsed: unknown = JSON.parse(text)
    return isRecord(parsed) ? parsed : undefined
  } catch (err) {
    // Non-JSON text payloads indicate tool warnings/errors rather than structured results; detail: err.
    void err
    return undefined
  }
}

function normalizeLedgerRelPath(filePath: string, targetDir: string, ledgerRoot: string): string {
  const cleaned = filePath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '').trim()
  if (!cleaned) return ''
  const abs = resolve(targetDir, cleaned)
  const rel = relative(resolve(ledgerRoot), abs).replace(/\\/g, '/')
  return rel.startsWith('..') ? cleaned : rel
}

function parseFunctions(payload: Record<string, unknown> | undefined): FunctionRecord[] {
  const list = payload && Array.isArray(payload.results) ? payload.results : []
  const out: FunctionRecord[] = []
  for (const item of list) {
    if (!isRecord(item)) continue
    const loc = isRecord(item.location) ? item.location : undefined
    const startLine = asNumber(item.start_line) || (loc ? asNumber(loc.start_line) : 0)
    const endLine = asNumber(item.end_line) || (loc ? asNumber(loc.end_line) : startLine)
    const fqn = asString(item.function_fqn) || asString(item.qualified_name) || asString(item.name)
    const name = asString(item.name) || (fqn.split(/[.:]+/).pop() ?? '')
    const signature = asString(item.function_signature) || asString(item.signature) || fqn
    if (name && startLine > 0) {
      out.push({ name, fqn, signature, startLine, endLine: Math.max(startLine, endLine) })
    }
  }
  return out
}

function findEnclosingFunction(funcs: readonly FunctionRecord[], line: number): FunctionRecord | undefined {
  let best: FunctionRecord | undefined
  let bestSpan = Number.MAX_SAFE_INTEGER
  for (const fn of funcs) {
    if (line >= fn.startLine && line <= fn.endLine) {
      const span = fn.endLine - fn.startLine
      if (span < bestSpan) {
        best = fn
        bestSpan = span
      }
    }
  }
  return best
}

function parseCallers(
  payload: Record<string, unknown> | undefined,
  targetDir: string,
  ledgerRoot: string,
  selfFile: string,
  selfStart: number,
  selfEnd: number,
): Array<{ file: string; line: number; symbol: string; snippet: string }> {
  const list = payload && Array.isArray(payload.results) ? payload.results : []
  const out: Array<{ file: string; line: number; symbol: string; snippet: string }> = []
  for (const item of list) {
    if (!isRecord(item)) continue
    const cs = isRecord(item.call_site) ? item.call_site : item
    const caller = isRecord(item.caller) ? item.caller : undefined
    const rawFile = asString(cs.file_path) || (caller ? asString(caller.file_path) : '')
    const file = normalizeLedgerRelPath(rawFile, targetDir, ledgerRoot)
    if (!file || NOISE_PATH_RE.test(file)) continue
    const line = asNumber(cs.line) || asNumber(cs.start_line)
    if (file === selfFile && line >= selfStart && line <= selfEnd) continue
    const symbol = (caller ? (asString(caller.function_fqn) || asString(caller.name)) : '') || asString(item.caller_name)
    const snippet = asString(cs.content).trim().replace(/\s+/g, ' ').slice(0, 140)
    out.push({ file, line, symbol, snippet })
    if (out.length >= 6) break
  }
  return out
}

function parseCalleeNames(payload: Record<string, unknown> | undefined): string[] {
  const results = payload && Array.isArray(payload.results) ? payload.results : []
  const names = new Set<string>()
  const visit = (node: unknown, depth: number): void => {
    if (depth > 3 || names.size >= 10 || !isRecord(node)) return
    const label = asString(node.function_fqn) || asString(node.name) || asString(node.callee_name)
    if (label && depth > 0) names.add(label)
    const children = Array.isArray(node.callees)
      ? node.callees
      : (Array.isArray(node.children) ? node.children : [])
    for (const child of children) visit(child, depth + 1)
  }
  for (const root of results) visit(root, 0)
  return [...names]
}

/**
 * Run a single long-lived `yasamcp server -t stdio` session for pure-`yasamcp` queries,
 * applying `prepareToolCall` / `transformToolResult` proxy normalization to every call.
 *
 * @param yasaHome - Directory containing `yasamcp`.
 * @param fn - Async callback invoked with the active MCP tool caller.
 * @returns Callback result.
 */
export async function withYasamcpStdioClient<T>(
  yasaHome: string,
  fn: (client: YasamcpToolCaller) => Promise<T>,
): Promise<T> {
  const yasamcpBin = join(yasaHome, 'yasamcp')
  const child = spawn(yasamcpBin, ['server', '-t', 'stdio', '-b', yasaHome], {
    stdio: ['pipe', 'pipe', 'pipe'],
  })

  let nextId = 1
  const pending = new Map<number, { resolve: (val: Record<string, unknown>) => void; timer: NodeJS.Timeout }>()
  const rl = createInterface({ input: child.stdout, crlfDelay: Infinity })

  rl.on('line', (line) => {
    if (!line.trim()) return
    let msg: unknown
    try {
      msg = JSON.parse(line)
    } catch (err) {
      // Ignore non-JSON diagnostic lines emitted on stdout before MCP frames; detail: err.
      void err
      return
    }
    if (!isRecord(msg) || typeof msg.id !== 'number') return
    const waiter = pending.get(msg.id)
    if (!waiter) return
    pending.delete(msg.id)
    clearTimeout(waiter.timer)
    if (isRecord(msg.result)) {
      waiter.resolve(msg.result)
    } else {
      waiter.resolve({ isError: true, content: [{ type: 'text', text: JSON.stringify(msg.error ?? 'RPC error') }] })
    }
  })

  const sendRequest = (method: string, params: Record<string, unknown>, timeoutMs = 15_000): Promise<Record<string, unknown>> => {
    const id = nextId
    nextId += 1
    return new Promise((done) => {
      const timer = setTimeout(() => {
        pending.delete(id)
        done({ isError: true, content: [{ type: 'text', text: `yasamcp timeout after ${timeoutMs}ms for ${method}` }] })
      }, timeoutMs)
      pending.set(id, { resolve: done, timer })
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`)
    })
  }

  try {
    await sendRequest('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'dsh-yasamcp-radar', version: '1.0.0' },
    })
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`)

    const caller: YasamcpToolCaller = {
      async callTool(name, rawArgs) {
        const prepared = prepareToolCall(name, rawArgs)
        const rawRes = await sendRequest('tools/call', { name, arguments: prepared.forwardArgs })
        return transformToolResult(prepared, rawRes)
      },
    }
    return await fn(caller)
  } finally {
    rl.close()
    for (const waiter of pending.values()) clearTimeout(waiter.timer)
    pending.clear()
    child.stdin.end()
    if (!child.killed) child.kill('SIGTERM')
  }
}

/**
 * Run high-risk sink probes, cross-file caller/callgraph slicing, and auth-marker triage
 * across indexed `targetDirs` using only `yasamcp` query tools.
 *
 * @param caller - Active `yasamcp` tool caller.
 * @param options - Target subproject directories, repo root for ledger paths, and language.
 * @returns Seedable `audit_ledger` candidates plus auth consistency summaries.
 */
export async function runYasamcpPreTriageRadar(
  caller: YasamcpToolCaller,
  options: {
    targetDirs: readonly string[]
    ledgerRoot: string
    language: string
    maxHitsPerProbe?: number
  },
): Promise<YasamcpRadarResult> {
  const { targetDirs, ledgerRoot, language } = options
  const maxHitsPerProbe = Math.max(1, options.maxHitsPerProbe ?? 6)
  const probes = getSinkProbes(language)
  const candidates: NewAuditCandidateInput[] = []
  const seenKeys = new Set<string>()
  const authSurfaces: AuthSurfaceRow[] = []

  let sinkHits = 0
  let callersResolved = 0
  let callgraphsResolved = 0

  for (const targetDir of targetDirs) {
    const fnCache = new Map<string, FunctionRecord[]>()

    const loadFileFunctions = async (rawRelFile: string): Promise<FunctionRecord[]> => {
      const cached = fnCache.get(rawRelFile)
      if (cached !== undefined) return cached
      const res = await caller.callTool('get_function', {
        project_path: targetDir,
        file_path: rawRelFile,
        detail_level: 'summary',
        max_results: 60,
      })
      const parsed = parseFunctions(extractResultJson(res))
      fnCache.set(rawRelFile, parsed)
      return parsed
    }

    // Pass 1: High-risk Sink Radar + Enclosing Function + Cross-file Callers/CallGraph
    for (const probe of probes) {
      const kwRes = await caller.callTool('get_file_by_keyword', {
        project_path: targetDir,
        keyword: [...probe.patterns],
        use_regex: true,
        detail_level: 'summary',
        max_results: 30,
      })
      const kwJson = extractResultJson(kwRes)
      const fileEntries = kwJson && Array.isArray(kwJson.results) ? kwJson.results : []

      let capturedForProbe = 0
      for (const fileEntry of fileEntries) {
        if (capturedForProbe >= maxHitsPerProbe) break
        if (!isRecord(fileEntry)) continue
        const rawRelFile = asString(fileEntry.file_path)
        if (!rawRelFile || NOISE_PATH_RE.test(rawRelFile)) continue
        const sinkFile = normalizeLedgerRelPath(rawRelFile, targetDir, ledgerRoot)
        if (!sinkFile || NOISE_PATH_RE.test(sinkFile)) continue

        const matches = Array.isArray(fileEntry.matches) ? fileEntry.matches : []
        const firstMatch = isRecord(matches[0]) ? matches[0] : undefined
        const line = firstMatch ? asNumber(firstMatch.line) : 0
        if (line <= 0) continue

        const dedupKey = `${probe.id}::${sinkFile}::${line}`
        if (seenKeys.has(dedupKey)) continue
        seenKeys.add(dedupKey)
        sinkHits += 1
        capturedForProbe += 1

        const snippet = firstMatch ? asString(firstMatch.content).trim().replace(/\s+/g, ' ').slice(0, 180) : ''
        const fileFuncs = await loadFileFunctions(rawRelFile)
        const enclosing = findEnclosingFunction(fileFuncs, line)

        const chain: string[] = []
        let entryFile = ''
        let entryLine = 0
        let entrySymbol = ''

        if (enclosing) {
          const refRes = await caller.callTool('get_reference_by_function', {
            project_path: targetDir,
            name: enclosing.name,
            ...(enclosing.fqn ? { function_fqn: enclosing.fqn } : {}),
            max_results: 8,
          })
          const callers = parseCallers(
            extractResultJson(refRes),
            targetDir,
            ledgerRoot,
            sinkFile,
            enclosing.startLine,
            enclosing.endLine,
          )
          if (callers.length > 0) {
            callersResolved += 1
            entryFile = callers[0]?.file ?? ''
            entryLine = callers[0]?.line ?? 0
            entrySymbol = callers[0]?.symbol ?? ''
            for (const c of callers.slice(0, 3)) {
              const sym = c.symbol ? ` (${c.symbol})` : ''
              chain.push(`[yasamcp Caller] ${c.file}:${c.line}${sym} — ${c.snippet}`)
            }
          }

          const cgRes = await caller.callTool('get_call_graph', {
            project_path: targetDir,
            name: enclosing.name,
            ...(enclosing.fqn ? { function_fqn: enclosing.fqn } : {}),
            depth: 2,
            max_callees_per_node: 6,
            detail_level: 'summary',
          })
          const callees = parseCalleeNames(extractResultJson(cgRes))
          if (callees.length > 0) {
            callgraphsResolved += 1
            chain.push(`[yasamcp Callees] ${enclosing.fqn} calls: ${callees.join(', ')}`)
          }
          chain.push(`[yasamcp Enclosing] ${sinkFile}:${enclosing.startLine}-${enclosing.endLine} — ${enclosing.signature}`)
        }

        chain.push(`[Sink Hit] ${sinkFile}:${line} — ${snippet || probe.label}`)
        candidates.push({
          source_engine: 'yasamcp-radar',
          rule_id: probe.id,
          title: `${probe.label} in ${enclosing?.name || basename(sinkFile)} (${basename(sinkFile)}:${line})`,
          cwe: [...probe.cwe],
          severity: probe.severity,
          confidence: entryFile ? 0.55 : 0.35,
          ...(entryFile ? { entry_file: entryFile, entry_line: entryLine, ...(entrySymbol ? { entry_symbol: entrySymbol } : {}) } : {}),
          sink_file: sinkFile,
          sink_line: line,
          sink_symbol: enclosing?.fqn || enclosing?.name || probe.label,
          summary: `${snippet}${enclosing ? ` | fn=${enclosing.fqn} [${enclosing.startLine}..${enclosing.endLine}]` : ''}`.slice(0, 500),
          parameter_chain: chain,
        })
      }
    }

    // Pass 2: Auth / Decorator Surface Radar
    const authPatterns = AUTH_PROBES_BY_LANG[language.trim().toLowerCase()] ?? AUTH_PROBES_BY_LANG.typescript ?? []
    if (authPatterns.length > 0) {
      const authRes = await caller.callTool('get_file_by_keyword', {
        project_path: targetDir,
        keyword: [...authPatterns],
        use_regex: true,
        detail_level: 'summary',
        max_results: 40,
      })
      const authJson = extractResultJson(authRes)
      const authFiles = authJson && Array.isArray(authJson.results) ? authJson.results : []

      for (const entry of authFiles) {
        if (!isRecord(entry)) continue
        const rawRel = asString(entry.file_path)
        if (!rawRel || NOISE_PATH_RE.test(rawRel)) continue
        const ledgerPath = normalizeLedgerRelPath(rawRel, targetDir, ledgerRoot)
        if (!ledgerPath || NOISE_PATH_RE.test(ledgerPath)) continue

        const matches = Array.isArray(entry.matches) ? entry.matches : []
        const decorators = new Set<string>()
        const sampleLines: number[] = []
        let skipAuthLine = 0
        let skipAuthSnippet = ''

        for (const m of matches) {
          if (!isRecord(m)) continue
          const txt = asString(m.content)
          const ln = asNumber(m.line)
          if (ln > 0 && sampleLines.length < 5) sampleLines.push(ln)
          for (const pat of authPatterns) {
            const cleanPat = pat.replace(/\\\(/g, '(').replace(/\\/g, '')
            if (txt.includes(cleanPat.replace(/\($/, ''))) {
              decorators.add(cleanPat.replace(/\($/, ''))
            }
          }
          if (/@SkipAuth|@PermitAll/.test(txt) && skipAuthLine === 0) {
            skipAuthLine = ln
            skipAuthSnippet = txt.trim().replace(/\s+/g, ' ').slice(0, 140)
          }
        }

        if (decorators.size > 0 && authSurfaces.length < 25) {
          authSurfaces.push({
            file_path: ledgerPath,
            decorators: [...decorators],
            sample_lines: sampleLines,
          })
        }

        if (skipAuthLine > 0 && !SAFE_HEALTH_RE.test(basename(ledgerPath))) {
          const authKey = `yasamcp.auth.skip-auth::${ledgerPath}::${skipAuthLine}`
          if (!seenKeys.has(authKey)) {
            seenKeys.add(authKey)
            candidates.push({
              source_engine: 'yasamcp-radar',
              rule_id: 'yasamcp.auth.skip-auth',
              title: `Unauthenticated route marker (@SkipAuth/@PermitAll) in ${basename(ledgerPath)}:${skipAuthLine}`,
              cwe: ['CWE-306'],
              severity: 'Medium',
              confidence: 0.3,
              sink_file: ledgerPath,
              sink_line: skipAuthLine,
              sink_symbol: '@SkipAuth',
              summary: `Auth-bypass decorator detected (${[...decorators].join(', ')}): ${skipAuthSnippet}`.slice(0, 500),
              parameter_chain: [`[yasamcp Auth Radar] ${ledgerPath}:${skipAuthLine} — ${skipAuthSnippet}`],
            })
          }
        }
      }
    }
  }

  return {
    targets_scanned: [...targetDirs],
    candidates,
    auth_surfaces: authSurfaces,
    stats: {
      sink_hits: sinkHits,
      callers_resolved: callersResolved,
      callgraphs_resolved: callgraphsResolved,
      auth_files: authSurfaces.length,
    },
  }
}
