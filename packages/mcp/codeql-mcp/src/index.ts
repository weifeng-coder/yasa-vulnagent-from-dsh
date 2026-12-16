/**
 * Dynamic `codeql-mcp` skill registration, pure-`codeql-mcp` C/C++ monorepo
 * bootstrap (`codeql_audit_bootstrap`), and shared `audit_ledger_*` integration.
 *
 * @module @deepseek-ai/dsh-codeql-mcp
 */

import { readFileSync } from 'node:fs'
import { basename, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Context } from '@deepseek-ai/cordis'
import { retainAuditLedgerSuite, seedAuditLedgerCandidates, type NewAuditCandidateInput, type SeedAuditLedgerResult } from '@deepseek-ai/dsh-audit-ledger'
import type {} from '@deepseek-ai/dsh-skill'
import { defineTool, type ToolRunContext } from '@deepseek-ai/dsh-tools'

const SKILL_NAME = 'codeql-mcp'
const CODEQL_TOOL_PREFIX = 'mcp__codeql__'
const SKILL_DESCRIPTION = 'Use CodeQL-MCP (`codeql_audit_bootstrap`, `mcp__codeql__*`) for C/C++ sliced/no-build DB creation, security suite scanning (`codeql_scan`), semantic `codeql_callers`/`codeql_callees`, and inter-procedural `codeql_taint_path` tracing with `barrier_preset`.'
const ASSETS_DIR = fileURLToPath(new URL('../assets/', import.meta.url))
const SKILL_BODY = readFileSync(new URL('../assets/SKILL.md', import.meta.url), 'utf8')

interface BootstrapOutcome {
  subproject_path: string
  db_status: string
  build_mode?: string
  scan_status?: string
  scan_count: number
  taint_count: number
  scan_error?: string
  taint_errors?: string[]
  error?: string
}

interface BootstrapJobRecord {
  id: string
  projectPath: string
  status: 'running' | 'completed' | 'failed'
  startedAt: number
  durationSec?: number
  currentStep?: string
  outcomes: BootstrapOutcome[]
  seededResult?: SeedAuditLedgerResult
  error?: string
}

const bootstrapJobs = new Map<string, BootstrapJobRecord>()

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback
}

function normalizeSubprojectFile(rawFile: string, subprojectPath: string): string {
  const cleaned = rawFile.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '').trim()
  if (!cleaned) return ''
  const sub = subprojectPath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+|\/+$/g, '')
  if (!sub || cleaned === sub || cleaned.startsWith(`${sub}/`)) return cleaned
  return `${sub}/${cleaned}`
}

function extractResultObject(raw: unknown): Record<string, unknown> {
  if (typeof raw === 'string') {
    let parsed: unknown
    try {
      parsed = JSON.parse(raw)
    } catch (err) {
      // Non-JSON tool string falls back to an error wrapper; detail: err.
      void err
      return { status: 'error', raw_text: raw }
    }
    return isRecord(parsed) ? parsed : { status: 'error', raw_text: raw }
  }
  if (isRecord(raw)) {
    if (isRecord(raw.structuredContent)) {
      // FastMCP wraps string-returning Python @mcp.tool() responses as { result: "<json>" }.
      if (typeof raw.structuredContent.result === 'string') {
        return extractResultObject(raw.structuredContent.result)
      }
      if (typeof raw.structuredContent.status === 'string') return raw.structuredContent
    }
    const content = Array.isArray(raw.content) ? raw.content : []
    const first = isRecord(content[0]) ? content[0] : undefined
    const txt = first && typeof first.text === 'string' ? first.text : ''
    if (txt) return extractResultObject(txt)
    if (isRecord(raw.structuredContent)) return raw.structuredContent
    if (typeof raw.status === 'string') return raw
  }
  return { status: 'error', error: 'Unexpected empty response from CodeQL MCP tool' }
}

async function invokeCodeqlTool(
  ctx: Context,
  toolName: string,
  args: Record<string, unknown>,
  exec: ToolRunContext,
): Promise<Record<string, unknown>> {
  const tool = ctx.tools.get(toolName)
  if (!tool) {
    return { status: 'error', error: `Missing registered tool: ${toolName}` }
  }
  const raw = await tool.execute(args, exec)
  return extractResultObject(raw)
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((done) => {
    if (signal?.aborted) {
      done()
      return
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      done()
    }, ms)
    const onAbort = (): void => {
      clearTimeout(timer)
      done()
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

async function waitForCodeqlJob(
  ctx: Context,
  projectPath: string,
  initial: Record<string, unknown>,
  exec: ToolRunContext,
  pollTimeoutSec: number,
): Promise<Record<string, unknown>> {
  if (initial.status !== 'running' || typeof initial.job_id !== 'string') return initial
  const deadline = Date.now() + Math.max(10, pollTimeoutSec) * 1000
  let current = initial
  while (current.status === 'running' && Date.now() < deadline && !exec.signal.aborted) {
    await sleep(3000, exec.signal)
    current = await invokeCodeqlTool(ctx, 'mcp__codeql__codeql_job_status', {
      project_path: projectPath,
      job_id: initial.job_id,
      tail_lines: 15,
    }, exec)
  }
  return current
}

/**
 * Convert `codeql_scan` JSON findings into `audit_ledger` candidates with normalized paths and `code_flows`.
 * @param scanPayload - Decoded response from `mcp__codeql__codeql_scan`.
 * @param subprojectPath - Relative subproject directory scanned (empty when root).
 * @returns Candidate list ready for `seedAuditLedgerCandidates`.
 */
export function mapCodeqlScanToCandidates(
  scanPayload: Readonly<Record<string, unknown>>,
  subprojectPath: string,
): NewAuditCandidateInput[] {
  const results = Array.isArray(scanPayload.results) ? scanPayload.results : []
  const candidates: NewAuditCandidateInput[] = []
  for (const item of results) {
    if (!isRecord(item)) continue
    const ruleId = asString(item.rule_id, 'codeql.finding')
    const level = asString(item.level, 'warning').toLowerCase()
    const severity = level === 'error' ? 'High' : level === 'note' ? 'Low' : 'Medium'
    const msg = asString(item.message)
    const locs = Array.isArray(item.locations) ? item.locations : []
    const firstLoc = isRecord(locs[0]) ? locs[0] : undefined
    const sinkFile = firstLoc ? normalizeSubprojectFile(asString(firstLoc.file), subprojectPath) : ''
    if (!sinkFile) continue
    const sinkLine = firstLoc ? asNumber(firstLoc.start_line) : 0

    const cweRaw = Array.isArray(item.cwe) ? item.cwe : []
    const cwe = cweRaw.filter((x): x is string => typeof x === 'string')

    const flows = Array.isArray(item.code_flows) ? item.code_flows : []
    const firstFlow: unknown[] = Array.isArray(flows[0]) ? flows[0] : []
    const chain: string[] = []
    let entryFile = ''
    let entryLine = 0

    for (let i = 0; i < firstFlow.length; i++) {
      const hop = firstFlow[i]
      if (!isRecord(hop)) continue
      const hf = normalizeSubprojectFile(asString(hop.file), subprojectPath)
      const hl = asNumber(hop.line)
      const hm = asString(hop.message)
      if (i === 0 && hf) {
        entryFile = hf
        entryLine = hl
      }
      if (hf) {
        chain.push(`[CodeQL Step ${i + 1}] ${hf}:${hl}${hm ? ` — ${hm}` : ''}`)
      }
    }

    candidates.push({
      source_engine: 'codeql',
      rule_id: ruleId,
      title: `${ruleId}: ${msg.slice(0, 96) || basename(sinkFile)}`,
      cwe,
      severity,
      confidence: chain.length > 0 ? 0.6 : 0.4,
      ...(entryFile ? { entry_file: entryFile, entry_line: entryLine } : {}),
      sink_file: sinkFile,
      sink_line: sinkLine,
      summary: msg.slice(0, 500),
      ...(chain.length > 0 ? { parameter_chain: chain } : {}),
    })
  }
  return candidates
}

/**
 * Convert `codeql_taint_path` results into `audit_ledger` candidates with hop chains.
 * @param taintPayload - Decoded response from `mcp__codeql__codeql_taint_path`.
 * @param subprojectPath - Relative subproject directory traced (empty when root).
 * @param ruleTag - Rule label describing the source-to-sink pair.
 * @returns Candidate list ready for `seedAuditLedgerCandidates`.
 */
export function mapCodeqlTaintToCandidates(
  taintPayload: Readonly<Record<string, unknown>>,
  subprojectPath: string,
  ruleTag: string,
): NewAuditCandidateInput[] {
  const results = Array.isArray(taintPayload.results) ? taintPayload.results : []
  const candidates: NewAuditCandidateInput[] = []
  for (const item of results) {
    if (!isRecord(item)) continue
    const sinkLoc = isRecord(item.sink_location) ? item.sink_location : undefined
    const sinkFile = sinkLoc ? normalizeSubprojectFile(asString(sinkLoc.file), subprojectPath) : ''
    if (!sinkFile) continue
    const sinkLine = sinkLoc ? asNumber(sinkLoc.line) : 0
    const msg = asString(item.message)

    const hopsList = Array.isArray(item.hops) ? item.hops : []
    const firstPath: unknown[] = Array.isArray(hopsList[0]) ? hopsList[0] : []
    const chain: string[] = []
    let entryFile = ''
    let entryLine = 0

    for (let i = 0; i < firstPath.length; i++) {
      const hop = firstPath[i]
      if (!isRecord(hop)) continue
      const hf = normalizeSubprojectFile(asString(hop.file), subprojectPath)
      const hl = asNumber(hop.line)
      const hm = asString(hop.message)
      if (i === 0 && hf) {
        entryFile = hf
        entryLine = hl
      }
      if (hf) {
        chain.push(`[CodeQL Taint ${i + 1}] ${hf}:${hl}${hm ? ` — ${hm}` : ''}`)
      }
    }

    candidates.push({
      source_engine: 'codeql-taint',
      rule_id: ruleTag,
      title: `${ruleTag} (${basename(sinkFile)}:${sinkLine})`,
      cwe: ['CWE-119'],
      severity: 'High',
      confidence: 0.65,
      ...(entryFile ? { entry_file: entryFile, entry_line: entryLine } : {}),
      sink_file: sinkFile,
      sink_line: sinkLine,
      summary: msg.slice(0, 500) || `Taint path to ${sinkFile}:${sinkLine}`,
      ...(chain.length > 0 ? { parameter_chain: chain } : {}),
    })
  }
  return candidates
}

function hasCodeqlMcpTools(ctx: Context): boolean {
  return ctx.tools.schemas().some(tool => tool.name.startsWith(CODEQL_TOOL_PREFIX))
}

function registerCodeqlBootstrapTools(ctx: Context): () => void {
  const disposers: Array<() => void> = []

  disposers.push(ctx.tools.register(defineTool({
    name: 'codeql_audit_bootstrap',
    description: 'One-step C/C++ audit bootstrap over CodeQL-MCP: slices oversized C/C++ repos (skipping third_party/tests), initializes CodeQL DBs (auto-selecting --build-mode=none for Bazel/sliced modules), runs codeql_scan + inter-procedural codeql_taint_path probes with bounds_assert barriers, and seeds findings directly into audit_ledger.',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute repository root path.' },
      run_id: { type: 'string', description: 'Optional audit_ledger run_id to auto-seed CodeQL findings and taint chains.' },
      language: { type: 'string', description: 'Target language (default "cpp").' },
      subproject_paths: { type: 'array', items: { type: 'string' }, description: 'Optional explicit C/C++ submodule paths (e.g. ["src/mongo/transport", "src/mongo/rpc"]).' },
      max_subprojects: { type: 'integer', description: 'Maximum auto-selected priority submodules when needs_slicing triggers (default 3).' },
      suite: { type: 'string', description: 'CodeQL suite for scanning (default "code-scanning"; pass "security-extended" for deeper 90+ query sweeps).' },
      build_mode: { type: 'string', enum: ['auto', 'autobuild', 'none', 'explicit'], description: 'Extraction build mode (default "auto", falling back cleanly to "none" for Bazel/sliced modules).' },
      barrier_preset: { type: 'string', description: 'Optional C/C++ barrier preset for taint path filtering (default "bounds_assert").' },
      run_taint_presets: { type: 'boolean', description: 'When true (default), also run network/rpc_bson -> memory/overflow_alloc taint probes.' },
      wait_seconds: { type: 'integer', description: 'Seconds to wait before returning a background job_id (default 25).' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args, exec) {
      const rootPath = resolve(args.project_path)
      const language = (args.language ?? 'cpp').trim() || 'cpp'
      const suite = (args.suite ?? 'code-scanning').trim() || 'code-scanning'
      const buildMode = args.build_mode ?? 'auto'
      const barrierPreset = args.barrier_preset ?? 'bounds_assert'
      const runTaint = args.run_taint_presets !== false
      const maxSubprojects = Math.max(1, args.max_subprojects ?? 3)
      const waitSeconds = Math.max(0, args.wait_seconds ?? 25)
      const runId = args.run_id?.trim()

      const jobId = `cql-boot-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`
      const record: BootstrapJobRecord = {
        id: jobId,
        projectPath: rootPath,
        status: 'running',
        startedAt: Date.now(),
        outcomes: [],
      }
      bootstrapJobs.set(jobId, record)

      const runAll = async (): Promise<Record<string, unknown>> => {
        let targets: string[] = args.subproject_paths && args.subproject_paths.length > 0
          ? args.subproject_paths.map(s => s.trim()).filter(Boolean)
          : ['']

        if (targets.length === 1 && targets[0] === '') {
          record.currentStep = 'probe:root'
          const probe = await invokeCodeqlTool(ctx, 'mcp__codeql__codeql_init_db', {
            project_path: rootPath,
            language,
            build_mode: buildMode,
            wait_seconds: 10,
          }, exec)
          if (probe.status === 'needs_slicing' && Array.isArray(probe.recommended_subprojects)) {
            const picked = probe.recommended_subprojects
              .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
              .slice(0, maxSubprojects)
            if (picked.length > 0) targets = picked
          } else {
            const doneProbe = await waitForCodeqlJob(ctx, rootPath, probe, exec, 300)
            if (doneProbe.status !== 'ready') {
              record.status = doneProbe.status === 'recommend_yasa' ? 'completed' : 'failed'
              record.durationSec = Number(((Date.now() - record.startedAt) / 1000).toFixed(2))
              return { status: record.status, job_id: jobId, ...doneProbe }
            }
          }
        }

        const upsertOutcome = (next: BootstrapOutcome): void => {
          const idx = record.outcomes.findIndex(o => o.subproject_path === next.subproject_path)
          if (idx >= 0) record.outcomes[idx] = next
          else record.outcomes.push(next)
        }

        const allCandidates: NewAuditCandidateInput[] = []
        for (const sub of targets) {
          const subLabel = sub || '.'
          record.currentStep = `init_db:${sub || 'root'}`
          const initRes = await waitForCodeqlJob(
            ctx,
            rootPath,
            await invokeCodeqlTool(ctx, 'mcp__codeql__codeql_init_db', {
              project_path: rootPath,
              language,
              ...(sub ? { subproject_path: sub } : {}),
              build_mode: buildMode,
              wait_seconds: 45,
            }, exec),
            exec,
            300,
          )
          if (initRes.status !== 'ready') {
            upsertOutcome({
              subproject_path: subLabel,
              db_status: asString(initRes.status, 'error'),
              scan_count: 0,
              taint_count: 0,
              error: asString(initRes.error).slice(0, 400),
            })
            continue
          }

          const buildModeTag = typeof initRes.build_mode === 'string' ? initRes.build_mode : undefined
          upsertOutcome({
            subproject_path: subLabel,
            db_status: 'ready',
            ...(buildModeTag ? { build_mode: buildModeTag } : {}),
            scan_status: 'running',
            scan_count: 0,
            taint_count: 0,
          })

          record.currentStep = `scan:${sub || 'root'}`
          const scanRes = await waitForCodeqlJob(
            ctx,
            rootPath,
            await invokeCodeqlTool(ctx, 'mcp__codeql__codeql_scan', {
              project_path: rootPath,
              suite,
              language,
              ...(sub ? { subproject_path: sub } : {}),
              max_results: 40,
              wait_seconds: 45,
            }, exec),
            exec,
            600,
          )
          const scanOk = scanRes.status === 'ok'
          const scanCands = scanOk ? mapCodeqlScanToCandidates(scanRes, sub) : []
          const scanStatus = scanOk ? 'ok' : asString(scanRes.status, 'error')
          const scanError = scanOk
            ? undefined
            : (asString(scanRes.error)
              || (scanRes.status === 'running' ? 'CodeQL scan timed out after 600s and is still running in background' : 'CodeQL scan failed')).slice(0, 400)
          allCandidates.push(...scanCands)

          upsertOutcome({
            subproject_path: subLabel,
            db_status: 'ready',
            ...(buildModeTag ? { build_mode: buildModeTag } : {}),
            scan_status: scanStatus,
            scan_count: scanCands.length,
            taint_count: 0,
            ...(scanError ? { scan_error: scanError } : {}),
          })

          let taintCandsCount = 0
          const taintErrors: string[] = []
          if (runTaint && (language === 'cpp' || language === 'java')) {
            const taintPairs: Array<{ src: string; sink: string; tag: string }> = []
            if (language === 'cpp') {
              taintPairs.push(
                { src: 'rpc_bson', sink: 'memory', tag: 'cpp.taint.rpc-bson-to-memory' },
                { src: 'network', sink: 'memory', tag: 'cpp.taint.network-to-memory' },
                { src: 'rpc_bson', sink: 'overflow_alloc', tag: 'cpp.taint.rpc-bson-to-alloc' },
              )
            }
            for (const pair of taintPairs) {
              record.currentStep = `taint:${sub || 'root'}:${pair.tag}`
              const tRes = await invokeCodeqlTool(ctx, 'mcp__codeql__codeql_taint_path', {
                project_path: rootPath,
                language,
                ...(sub ? { subproject_path: sub } : {}),
                source_preset: pair.src,
                sink_preset: pair.sink,
                ...(barrierPreset ? { barrier_preset: barrierPreset } : {}),
                max_results: 15,
              }, exec)
              if (tRes.status === 'ok') {
                const mapped = mapCodeqlTaintToCandidates(tRes, sub, pair.tag)
                taintCandsCount += mapped.length
                allCandidates.push(...mapped)
              } else {
                taintErrors.push(`${pair.tag}: ${asString(tRes.error, asString(tRes.status, 'failed')).slice(0, 180)}`)
              }
            }
          }

          upsertOutcome({
            subproject_path: subLabel,
            db_status: 'ready',
            ...(buildModeTag ? { build_mode: buildModeTag } : {}),
            scan_status: scanStatus,
            scan_count: scanCands.length,
            taint_count: taintCandsCount,
            ...(scanError ? { scan_error: scanError } : {}),
            ...(taintErrors.length > 0 ? { taint_errors: taintErrors } : {}),
          })
        }

        if (runId && allCandidates.length > 0) {
          record.seededResult = await seedAuditLedgerCandidates(rootPath, runId, allCandidates)
        }

        delete record.currentStep
        record.durationSec = Number(((Date.now() - record.startedAt) / 1000).toFixed(2))
        record.status = record.outcomes.some(o => o.db_status === 'ready') ? 'completed' : 'failed'

        return {
          status: record.status,
          job_id: jobId,
          project_path: rootPath,
          elapsed_sec: record.durationSec,
          subprojects: record.outcomes,
          total_candidates_found: allCandidates.length,
          ...(record.seededResult ? { seeded_to_ledger: record.seededResult } : {}),
          candidates_preview: allCandidates.slice(0, 12).map(c => ({
            source_engine: c.source_engine,
            rule_id: c.rule_id,
            severity: c.severity,
            sink_file: c.sink_file,
            sink_line: c.sink_line,
            chain_hops: c.parameter_chain?.length ?? 0,
          })),
        }
      }

      let resolvedPayload: Record<string, unknown> | undefined
      const jobPromise = runAll().then(
        (payload) => {
          resolvedPayload = payload
          return payload
        },
        (err: unknown) => {
          record.status = 'failed'
          record.error = err instanceof Error ? err.message : String(err)
          record.durationSec = Number(((Date.now() - record.startedAt) / 1000).toFixed(2))
          resolvedPayload = { status: 'failed', job_id: jobId, error: record.error }
          return resolvedPayload
        },
      )

      if (waitSeconds > 0) {
        await Promise.race([jobPromise, sleep(waitSeconds * 1000, exec.signal)])
      }
      if (resolvedPayload !== undefined) {
        return JSON.stringify(resolvedPayload)
      }
      return JSON.stringify({
        status: 'running',
        job_id: jobId,
        project_path: rootPath,
        ...(record.currentStep ? { current_step: record.currentStep } : {}),
        completed_subprojects: record.outcomes.length,
        advice: 'CodeQL bootstrap is running in the background. Poll with codeql_bootstrap_status(job_id).',
      })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'codeql_bootstrap_status',
    description: 'Check progress and seeded ledger counts of a background codeql_audit_bootstrap job.',
    parameters: {
      job_id: { type: 'string', required: true },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    execute(args): Promise<string> {
      const record = bootstrapJobs.get(args.job_id)
      if (!record) {
        return Promise.resolve(JSON.stringify({ status: 'error', error: `Unknown bootstrap job_id: ${args.job_id}` }))
      }
      const elapsedSec = record.durationSec ?? Number(((Date.now() - record.startedAt) / 1000).toFixed(1))
      return Promise.resolve(JSON.stringify({
        status: record.status,
        job_id: record.id,
        project_path: record.projectPath,
        elapsed_sec: elapsedSec,
        ...(record.currentStep ? { current_step: record.currentStep } : {}),
        subprojects: record.outcomes,
        ...(record.seededResult ? { seeded_to_ledger: record.seededResult } : {}),
        ...(record.error ? { error: record.error } : {}),
      }))
    },
  })))

  return () => {
    for (const dispose of disposers.reverse()) dispose()
  }
}

/** Cordis plugin name. */
export const name = 'codeql-mcp-skill'
/** Services required to watch `mcp__codeql__*` tool visibility and register the skill. */
export const inject = ['tools', 'skills']

/**
 * Synchronize the `codeql-mcp` skill, `codeql_audit_bootstrap` tools, and shared
 * `audit_ledger_*` tools with live `mcp__codeql__*` tool registration.
 * @param ctx - Cordis plugin context with `tools` and `skills` services.
 */
export function apply(ctx: Context): void {
  let disposeOwned: (() => void) | undefined
  let releaseLedger: (() => void) | undefined
  let syncDepth = 0

  const sync = (): void => {
    syncDepth += 1
    if (syncDepth > 1) return
    try {
      while (syncDepth > 0) {
        syncDepth = 1
        const active = hasCodeqlMcpTools(ctx)
        if (active && disposeOwned === undefined) {
          const disposeSkill = ctx.skills.register({
            name: SKILL_NAME,
            description: SKILL_DESCRIPTION,
            content: SKILL_BODY,
            source: 'bundled',
            resourceBase: { kind: 'directory', path: ASSETS_DIR },
          })
          const disposeTools = registerCodeqlBootstrapTools(ctx)
          disposeOwned = () => {
            disposeTools()
            disposeSkill()
          }
          releaseLedger = retainAuditLedgerSuite(ctx, 'codeql')
        } else if (!active && disposeOwned !== undefined) {
          const dropLedger = releaseLedger
          const dropOwned = disposeOwned
          releaseLedger = undefined
          disposeOwned = undefined
          dropLedger?.()
          dropOwned()
        }
        syncDepth -= 1
      }
    } finally {
      syncDepth = 0
    }
  }

  sync()
  ctx.on('tools/change', sync)
  ctx.effect(() => () => {
    const dropLedger = releaseLedger
    const dropOwned = disposeOwned
    releaseLedger = undefined
    disposeOwned = undefined
    dropLedger?.()
    dropOwned?.()
  })
}
