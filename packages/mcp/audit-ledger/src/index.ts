/**
 * Concurrency-safe persistent audit run ledger, subagent sharding tools, and
 * `large-repo-audit` skill registration shared across YASA-MCP and CodeQL-MCP.
 *
 * @module @deepseek-ai/dsh-audit-ledger
 */

import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context } from '@deepseek-ai/cordis'
import { withFileLock, writeFileAtomic } from '@deepseek-ai/dsh-atomic-write'
import type {} from '@deepseek-ai/dsh-skill'
import { defineTool, type PreToolDecision, type ToolExecution } from '@deepseek-ai/dsh-tools'

const SKILL_NAME = 'large-repo-audit'
const SKILL_DESCRIPTION = 'Orchestrate large/multi-module repository vulnerability audits: module slicing, async YASA/CodeQL indexing, persistent audit_ledger_* queues, and parallel subagent verification.'
const ASSETS_DIR = fileURLToPath(new URL('../assets/', import.meta.url))
const SKILL_BODY = readFileSync(new URL('../assets/large-repo-audit.md', import.meta.url), 'utf8')

const NOISE_PATH_SEGMENTS = [
  'test/',
  'tests/',
  'unittest/',
  'mittest/',
  'fuzz/',
  'benchmark/',
  'benchmarks/',
  'examples/',
  'third_party/',
  'deps/',
  'vendor/',
  'node_modules/',
]

/** Lifecycle state of one audit candidate inside a run ledger. */
export type CandidateStatus =
  | 'pending'
  | 'in_progress'
  | 'verified'
  | 'confirmed_static'
  | 'suspected'
  | 'false_positive'
  | 'needs_review'

/** One structured candidate finding tracked in the persistent audit ledger. */
export interface AuditCandidate {
  /** Stable candidate identifier (e.g. CAND-0001). */
  id: string
  /** Triage status. */
  status: CandidateStatus
  /** Origin engine ('yasa', 'codeql', or 'manual'). */
  source_engine: string
  /** Rule ID or sink category. */
  rule_id: string
  /** Short vulnerability title. */
  title: string
  /** CWE identifiers when known. */
  cwe: string[]
  /** Severity label (Critical / High / Medium / Low). */
  severity: string
  /** Confidence in [0, 1]. */
  confidence: number
  /** Entry/source relative file path. */
  entry_file: string
  /** Entry/source line number. */
  entry_line: number
  /** Entry symbol or route. */
  entry_symbol: string
  /** Sink relative file path. */
  sink_file: string
  /** Sink line number. */
  sink_line: number
  /** Sink symbol or API. */
  sink_symbol: string
  /** Short triage summary from initial scan. */
  summary: string
  /** Worker/subagent ID currently claiming this item. */
  claimed_by: string
  /** Hop-by-hop parameter/taint chain descriptions. */
  parameter_chain: string[]
  /** Root cause explanation. */
  root_cause: string
  /** Verification mode ('executed' or 'static-only'). */
  poc_status: string
  /** Minimal PoC payload/command/test. */
  poc: string
  /** Security impact summary. */
  impact: string
  /** Remediation guidance. */
  remediation: string
  /** Verification notes, read ranges, and unclosed boundaries. */
  verification_notes: string
  /** ISO timestamp of latest update. */
  updated_at: string
}

/** Persisted audit run document stored at `<project>/.audit-runs/<run_id>/ledger.json`. */
export interface AuditLedger {
  /** Run identifier. */
  run_id: string
  /** Absolute project path. */
  project_path: string
  /** Optional scope/module note. */
  scope_note: string
  /** ISO creation timestamp. */
  created_at: string
  /** ISO update timestamp. */
  updated_at: string
  /** Monotonic candidate counter. */
  next_seq: number
  /** Tracked candidates. */
  candidates: AuditCandidate[]
}

/** Input shape for adding a candidate to the ledger. */
export interface NewAuditCandidateInput {
  source_engine?: string
  rule_id?: string
  title?: string
  cwe?: string[]
  severity?: string
  confidence?: number
  entry_file?: string
  entry_line?: number
  entry_symbol?: string
  sink_file: string
  sink_line?: number
  sink_symbol?: string
  summary?: string
  parameter_chain?: string[]
}

function ledgerFile(projectPath: string, runId: string): string {
  return join(resolve(projectPath), '.audit-runs', runId, 'ledger.json')
}

function isNoisePath(relPath: string): boolean {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase()
  return NOISE_PATH_SEGMENTS.some(seg => normalized.startsWith(seg) || normalized.includes(`/${seg}`))
}

function summarizeCounts(ledger: AuditLedger): Record<string, number> {
  const counts: Record<string, number> = {
    total: ledger.candidates.length,
    pending: 0,
    in_progress: 0,
    verified: 0,
    confirmed_static: 0,
    suspected: 0,
    false_positive: 0,
    needs_review: 0,
  }
  for (const c of ledger.candidates) {
    const status = effectiveStatus(c)
    counts[status] = (counts[status] ?? 0) + 1
  }
  return counts
}

/** Return true only when `poc_status` explicitly records an executed dynamic reproduction. */
function isDynamicPocStatus(pocStatus: string): boolean {
  const normalized = pocStatus.trim().toLowerCase()
  if (!normalized) return false
  if (
    normalized.includes('static')
    || normalized.includes('not_executed')
    || normalized.includes('not-executed')
    || normalized.includes('unexecuted')
    || normalized.includes('theoretical')
    || normalized.includes('not_applicable')
    || normalized.includes('not-applicable')
    || normalized.includes('仅静态')
    || normalized.includes('未动态')
    || normalized.includes('未执行')
  ) {
    return false
  }
  return normalized === 'executed'
    || normalized === 'dynamic'
    || normalized === 'reproduced'
    || normalized.includes('executed')
    || normalized.includes('reproduced')
    || normalized.includes('dynamic')
    || normalized.includes('已本地执行')
    || normalized.includes('已动态')
    || normalized.includes('已复现')
}

/** Normalize legacy `verified` entries lacking dynamic PoC evidence to `confirmed_static`. */
function effectiveStatus(candidate: Pick<AuditCandidate, 'status' | 'poc_status'>): CandidateStatus {
  if (candidate.status === 'verified' && !isDynamicPocStatus(candidate.poc_status)) {
    return 'confirmed_static'
  }
  return candidate.status
}

async function readLedger(path: string): Promise<AuditLedger> {
  const raw = await readFile(path, 'utf8')
  return JSON.parse(raw) as AuditLedger
}

async function writeLedger(path: string, ledger: AuditLedger): Promise<void> {
  ledger.updated_at = new Date().toISOString()
  await writeFileAtomic(path, JSON.stringify(ledger, null, 2) + '\n', { mode: 0o644, dirMode: 0o755 })
}

function renderMarkdownReport(ledger: AuditLedger): string {
  const counts = summarizeCounts(ledger)
  const findings = ledger.candidates.filter((c) => {
    const st = effectiveStatus(c)
    return st === 'verified' || st === 'confirmed_static' || st === 'suspected' || st === 'needs_review'
  })
  const lines: string[] = [
    `# Vulnerability Audit Report (${ledger.run_id})`,
    '',
    `- **Project**: \`${ledger.project_path}\``,
    `- **Scope**: ${ledger.scope_note || 'Full repository'}`,
    `- **Updated**: ${ledger.updated_at}`,
    `- **Stats**: total=${counts.total}, verified=${counts.verified}, confirmed_static=${counts.confirmed_static}, suspected=${counts.suspected}, needs_review=${counts.needs_review}, false_positive=${counts.false_positive}, pending=${counts.pending}, in_progress=${counts.in_progress}`,
    '',
  ]

  if (findings.length === 0) {
    lines.push('No `verified`, `confirmed_static`, `suspected`, or `needs_review` findings recorded in this run.')
    return lines.join('\n') + '\n'
  }

  for (const f of findings) {
    const resolved = effectiveStatus(f)
    const statusLabel = resolved === 'verified'
      ? '已动态复现 (Verified PoC)'
      : resolved === 'confirmed_static'
        ? '静态已确证 (Confirmed Static，未动态执行 PoC)'
        : resolved === 'suspected'
          ? '静态链路疑似 (Suspected)'
          : '需人工复核 (Needs Review)'
    const cweLabel = f.cwe.length > 0 ? f.cwe.join(', ') : f.rule_id
    lines.push(
      `### [${f.id}] ${f.title || f.rule_id}（${cweLabel}）`,
      '',
      `- **严重程度**：${f.severity || 'Medium'}`,
      `- **状态与置信度**：${statusLabel} | 置信度：${f.confidence.toFixed(2)}`,
      `- **来源引擎**：${f.source_engine} (${f.rule_id})`,
      '',
      '#### 1. 漏洞位置',
      `- **入口点 (Source / Entry)**：\`${f.entry_file || 'unknown'}:${f.entry_line}\` — ${f.entry_symbol || 'N/A'}`,
      `- **触发点 (Sink)**：\`${f.sink_file}:${f.sink_line}\` — ${f.sink_symbol || f.summary || 'N/A'}`,
      '',
      '#### 2. 漏洞参数链（Call & Taint Flow Chain）',
      ...(f.parameter_chain.length > 0
        ? f.parameter_chain.map((hop, idx) => `${idx + 1}. ${hop}`)
        : ['1. 待补充完整逐跳参数链。']),
      '',
      '#### 3. 漏洞原因',
      `- ${f.root_cause || f.summary || '待补充根因说明。'}`,
      '',
      '#### 4. 漏洞 PoC（仅限本地授权 / 沙箱复现）',
      `- **验证状态**：${f.poc_status || '仅静态推导构造（未动态执行）'}`,
      '```text',
      f.poc || 'N/A',
      '```',
      '',
      '#### 5. 漏洞影响',
      `- ${f.impact || '待评估实际安全影响。'}`,
      '',
      '#### 6. 修复建议',
      `- ${f.remediation || '待补充最小安全修复方案。'}`,
      '',
      '#### 7. 核查依据与不确定性说明',
      `- ${f.verification_notes || '无额外说明。'}`,
      '',
    )
  }
  return lines.join('\n')
}

/** Result summary returned when seeding candidates into an audit ledger. */
export interface SeedAuditLedgerResult {
  added: number
  skipped_duplicates: number
  skipped_noise: number
  counts: Record<string, number>
}

/**
 * Deduplicate, filter test/vendor noise, and append candidate findings to an
 * existing audit ledger (creating the run directory and ledger if absent).
 *
 * @param projectPath - Absolute path of the repository owning `.audit-runs/<run_id>/`.
 * @param runId - Run identifier.
 * @param incoming - Candidate findings to append.
 * @param options - Optional flags (`includeNoise`, `scopeNote` when initializing a missing ledger).
 * @returns Counts of added, duplicate-skipped, noise-skipped, and total candidates.
 */
export async function seedAuditLedgerCandidates(
  projectPath: string,
  runId: string,
  incoming: readonly NewAuditCandidateInput[],
  options?: { includeNoise?: boolean; scopeNote?: string },
): Promise<SeedAuditLedgerResult> {
  const resolvedProject = resolve(projectPath)
  const path = ledgerFile(resolvedProject, runId)
  mkdirSync(join(resolvedProject, '.audit-runs', runId), { recursive: true })
  const includeNoise = Boolean(options?.includeNoise)

  return await withFileLock(path, async () => {
    const fallbackNow = new Date().toISOString()
    const freshLedger: AuditLedger = {
      run_id: runId,
      project_path: resolvedProject,
      scope_note: options?.scopeNote ?? '',
      created_at: fallbackNow,
      updated_at: fallbackNow,
      next_seq: 1,
      candidates: [],
    }
    const ledger = existsSync(path) ? await readLedger(path) : freshLedger
    const existingKeys = new Set(
      ledger.candidates.map(c => `${c.rule_id}::${c.sink_file}::${c.sink_line}`),
    )
    let added = 0
    let skippedDuplicates = 0
    let skippedNoise = 0
    const now = new Date().toISOString()

    for (const item of incoming) {
      const sinkFile = item.sink_file
      if (!includeNoise && isNoisePath(sinkFile)) {
        skippedNoise += 1
        continue
      }
      const ruleId = item.rule_id ?? 'manual'
      const sinkLine = item.sink_line ?? 0
      const key = `${ruleId}::${sinkFile}::${sinkLine}`
      if (existingKeys.has(key)) {
        skippedDuplicates += 1
        continue
      }
      existingKeys.add(key)
      const id = `VULN-${String(ledger.next_seq).padStart(4, '0')}`
      ledger.next_seq += 1
      ledger.candidates.push({
        id,
        status: 'pending',
        source_engine: item.source_engine ?? 'unknown',
        rule_id: ruleId,
        title: item.title ?? ruleId,
        cwe: item.cwe ?? [],
        severity: item.severity ?? 'Medium',
        confidence: item.confidence ?? 0,
        entry_file: item.entry_file ?? '',
        entry_line: item.entry_line ?? 0,
        entry_symbol: item.entry_symbol ?? '',
        sink_file: sinkFile,
        sink_line: sinkLine,
        sink_symbol: item.sink_symbol ?? '',
        summary: item.summary ?? '',
        claimed_by: '',
        parameter_chain: item.parameter_chain ? [...item.parameter_chain] : [],
        root_cause: '',
        poc_status: '',
        poc: '',
        impact: '',
        remediation: '',
        verification_notes: '',
        updated_at: now,
      })
      added += 1
    }
    await writeLedger(path, ledger)
    return { added, skipped_duplicates: skippedDuplicates, skipped_noise: skippedNoise, counts: summarizeCounts(ledger) }
  })
}

const LEDGER_TOOL_NAMES = new Set([
  'audit_ledger_init',
  'audit_ledger_add',
  'audit_ledger_claim',
  'audit_ledger_update',
  'audit_ledger_list',
  'audit_ledger_export',
])

const BUILD_OR_DIAGNOSTIC_ALLOW_RE = new RegExp(
  [
    String.raw`\b(cmake|ninja|make|bazel|ctest|pytest|g\+\+|clang\+\+|gcc|clang|cargo|go\s+test|pnpm|npm|mvn|gradle)\b`,
    String.raw`\/?\.(codeql|audit-runs|yasa)\b`,
  ].join('|'),
  'i',
)
const SEARCH_OR_READ_CLAUSE_RE = /^(?:cd\s+[^;&|]+(?:\s*(?:&&|;)\s*)?)*(?:grep|egrep|fgrep|rg|ag|ack|find|sed|awk|head|tail|cat)\b/

/**
 * Return true when a shell command during an active audit is purely searching or reading source files
 * instead of compiling, testing, running a PoC, or inspecting `.codeql`/`.audit-runs`/`.yasa` state.
 */
function isAuditBashSearchAntiPattern(command: string): boolean {
  const trimmed = command.trim()
  if (!trimmed || BUILD_OR_DIAGNOSTIC_ALLOW_RE.test(trimmed)) return false
  const clauses = trimmed.split(/\s*(?:&&|\|\||;)\s*/).map(c => c.trim()).filter(Boolean)
  for (const clause of clauses) {
    if (/^cd\s+/.test(clause) || /^echo\b/.test(clause) || /^pwd$/.test(clause) || /^ls\b/.test(clause)) {
      continue
    }
    if (SEARCH_OR_READ_CLAUSE_RE.test(clause)) return true
  }
  return false
}

function extractCommandString(exec: ToolExecution): string {
  if (typeof exec.arguments !== 'object' || exec.arguments === null || Array.isArray(exec.arguments)) {
    return ''
  }
  return 'command' in exec.arguments && typeof exec.arguments.command === 'string'
    ? exec.arguments.command
    : ''
}

function registerAuditGuardrails(ctx: Context): () => void {
  let auditActive = false
  const agentProgress = new WeakMap<object, { readsSinceWrite: number }>()

  const getState = (agent: object): { readsSinceWrite: number } => {
    let state = agentProgress.get(agent)
    if (!state) {
      state = { readsSinceWrite: 0 }
      agentProgress.set(agent, state)
    }
    return state
  }

  return ctx.on('tools/pre-execute', (exec, next): Promise<PreToolDecision> => {
    if (
      LEDGER_TOOL_NAMES.has(exec.name)
      || exec.name === 'codeql_audit_bootstrap'
      || exec.name === 'yasa_audit_bootstrap'
    ) {
      auditActive = true
    } else if (
      exec.name === 'skill'
      && typeof exec.arguments === 'object'
      && exec.arguments !== null
      && !Array.isArray(exec.arguments)
      && 'name' in exec.arguments
    ) {
      const skillName = exec.arguments.name
      if (skillName === SKILL_NAME || skillName === 'codeql-mcp' || skillName === 'yasa-mcp') {
        auditActive = true
      }
    }

    if (!auditActive) return next()

    if (exec.name === 'bash' && isAuditBashSearchAntiPattern(extractCommandString(exec))) {
      return Promise.resolve({
        kind: 'deny',
        reason: 'Audit tool rule: do not use bash (`grep`/`rg`/`find`/`sed`/`cat`/`head`/`tail`) to search or read source code. Use built-in `grep`, `glob`, `read(file_path, offset, limit)`, or `mcp__codeql__*/mcp__yasa__*` instead. Reserve `bash` strictly for compiling, running tests, or PoC verification.',
      })
    }

    const state = getState(exec.agent ?? ctx)
    if (exec.name === 'audit_ledger_add' || exec.name === 'audit_ledger_update' || exec.name === 'audit_ledger_claim') {
      state.readsSinceWrite = 0
    } else if (exec.name === 'read' || exec.name === 'grep' || exec.name === 'glob') {
      state.readsSinceWrite += 1
      if (state.readsSinceWrite >= 16) {
        // Allow 8 more follow-up reads after nudging so the worker can finish any in-flight verification cleanly.
        state.readsSinceWrite = 8
        return Promise.resolve({
          kind: 'deny',
          reason: 'Convergence checkpoint: you have performed 16 code reads/searches without persisting anything to `audit_ledger`. Call `audit_ledger_add` + `audit_ledger_update` now (record suspected vulnerabilities OR `status="false_positive"` for verified-safe paths) before continuing or returning.',
        })
      }
    }

    return next()
  })
}

function registerLedgerTools(ctx: Context): () => void {
  const disposers: Array<() => void> = []
  disposers.push(registerAuditGuardrails(ctx))

  disposers.push(ctx.tools.register(defineTool({
    name: 'audit_ledger_init',
    description: 'Create or resume a persistent audit run ledger under <project_path>/.audit-runs/<run_id>/ledger.json for large-repo triage and subagent sharding.',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute path to the target repository.' },
      run_id: { type: 'string', description: 'Optional existing or custom run ID; defaults to a timestamped ID.' },
      scope_note: { type: 'string', description: 'Optional audited module or scope description.' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const projectPath = resolve(args.project_path)
      const runId = args.run_id?.trim()
        ? args.run_id.trim()
        : `run-${new Date().toISOString().replace(/[:.]/g, '-')}`
      const path = ledgerFile(projectPath, runId)
      mkdirSync(join(projectPath, '.audit-runs', runId), { recursive: true })

      const { ledger, alreadyInitialized } = await withFileLock(path, async () => {
        if (existsSync(path)) {
          return { ledger: await readLedger(path), alreadyInitialized: true }
        }
        const now = new Date().toISOString()
        const fresh: AuditLedger = {
          run_id: runId,
          project_path: projectPath,
          scope_note: args.scope_note ?? '',
          created_at: now,
          updated_at: now,
          next_seq: 1,
          candidates: [],
        }
        await writeLedger(path, fresh)
        return { ledger: fresh, alreadyInitialized: false }
      })

      return JSON.stringify({
        status: 'ok',
        run_id: ledger.run_id,
        ledger_path: path,
        already_initialized: alreadyInitialized,
        ...(alreadyInitialized
          ? {
            existing_scope_note: ledger.scope_note,
            note: 'Run ledger already exists; reuse run_id directly with audit_ledger_add / audit_ledger_claim / audit_ledger_update instead of calling audit_ledger_init again.',
          }
          : {}),
        counts: summarizeCounts(ledger),
      })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'audit_ledger_add',
    description: 'Deduplicate and append candidate vulnerability findings into the persistent run ledger, filtering out test/vendor noise by default.',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute repository path (always required, including inside subagents).' },
      run_id: { type: 'string', required: true, description: 'Run ID returned by audit_ledger_init (always required, including inside subagents).' },
      include_noise: { type: 'boolean', description: 'Set true to keep findings under test/, examples/, third_party/, etc.' },
      candidates: {
        type: 'array',
        required: true,
        items: {
          type: 'object',
          additionalProperties: false,
          properties: {
            source_engine: { type: 'string' },
            rule_id: { type: 'string' },
            title: { type: 'string' },
            cwe: { type: 'array', items: { type: 'string' } },
            severity: { type: 'string' },
            entry_file: { type: 'string' },
            entry_line: { type: 'integer' },
            entry_symbol: { type: 'string' },
            sink_file: { type: 'string', required: true },
            sink_line: { type: 'integer' },
            sink_symbol: { type: 'string' },
            summary: { type: 'string' },
          },
        },
      },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const summary = await seedAuditLedgerCandidates(
        args.project_path,
        args.run_id,
        args.candidates,
        { ...(args.include_noise === undefined ? {} : { includeNoise: args.include_noise }) },
      )
      return JSON.stringify({ status: 'ok', ...summary })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'audit_ledger_claim',
    description: 'Atomically claim a batch of pending candidates for verification by the current agent or subagent.',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute repository path (always required).' },
      run_id: { type: 'string', required: true, description: 'Run ID returned by audit_ledger_init (always required).' },
      worker_id: { type: 'string', required: true, description: 'Unique worker/subagent identifier.' },
      batch_size: { type: 'integer', description: 'Number of pending candidates to claim (default 3).' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const path = ledgerFile(args.project_path, args.run_id)
      const workerId = args.worker_id
      const batchSize = Math.max(1, args.batch_size ?? 3)

      const claimed = await withFileLock(path, async () => {
        const ledger = await readLedger(path)
        const picked: AuditCandidate[] = []
        const now = new Date().toISOString()
        for (const cand of ledger.candidates) {
          if (cand.status === 'pending' && picked.length < batchSize) {
            cand.status = 'in_progress'
            cand.claimed_by = workerId
            cand.updated_at = now
            picked.push(cand)
          }
        }
        if (picked.length > 0) await writeLedger(path, ledger)
        return { claimed: picked, counts: summarizeCounts(ledger) }
      })

      return JSON.stringify({ status: 'ok', ...claimed })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'audit_ledger_update',
    description: 'Persist triage results and standardized evidence fields for an existing candidate ID (call audit_ledger_add first to obtain VULN-XXXX).',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute repository path (always required, including inside subagents).' },
      run_id: { type: 'string', required: true, description: 'Run ID returned by audit_ledger_init (always required, including inside subagents).' },
      candidate_id: { type: 'string', required: true, description: 'Existing candidate ID returned by audit_ledger_add or audit_ledger_claim (e.g. VULN-0001); never invent custom IDs.' },
      status: {
        type: 'string',
        required: true,
        enum: ['verified', 'confirmed_static', 'suspected', 'false_positive', 'needs_review', 'pending'],
        description: 'Use confirmed_static when source inspection confirms the bug without running a PoC; reserve verified strictly for dynamically executed PoCs (requires poc_status="executed").',
      },
      confidence: { type: 'number' },
      severity: { type: 'string' },
      entry_file: { type: 'string' },
      entry_line: { type: 'integer' },
      entry_symbol: { type: 'string' },
      sink_symbol: { type: 'string' },
      parameter_chain: { type: 'array', items: { type: 'string' } },
      root_cause: { type: 'string' },
      poc_status: { type: 'string', description: 'Use "executed" ONLY when a PoC actually ran and reproduced the bug; otherwise use "static-only" or "not-applicable".' },
      poc: { type: 'string' },
      impact: { type: 'string' },
      remediation: { type: 'string' },
      verification_notes: { type: 'string' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const path = ledgerFile(args.project_path, args.run_id)
      const candidateId = args.candidate_id

      const updated = await withFileLock(path, async () => {
        const ledger = await readLedger(path)
        const target = ledger.candidates.find(c => c.id === candidateId)
        if (!target) throw new Error(`Candidate not found: ${candidateId}`)

        const nextPocStatus = args.poc_status !== undefined ? args.poc_status : target.poc_status
        let resolvedStatus = args.status as CandidateStatus
        let statusAdjusted: string | undefined
        if (resolvedStatus === 'verified' && !isDynamicPocStatus(nextPocStatus)) {
          resolvedStatus = 'confirmed_static'
          statusAdjusted = 'verified -> confirmed_static (poc_status does not indicate dynamic PoC execution)'
        }

        target.status = resolvedStatus
        if (args.confidence !== undefined) target.confidence = args.confidence
        if (args.severity !== undefined) target.severity = args.severity
        if (args.entry_file !== undefined) target.entry_file = args.entry_file
        if (args.entry_line !== undefined) target.entry_line = args.entry_line
        if (args.entry_symbol !== undefined) target.entry_symbol = args.entry_symbol
        if (args.sink_symbol !== undefined) target.sink_symbol = args.sink_symbol
        if (args.parameter_chain !== undefined) target.parameter_chain = args.parameter_chain
        if (args.root_cause !== undefined) target.root_cause = args.root_cause
        if (args.poc_status !== undefined) target.poc_status = args.poc_status
        if (args.poc !== undefined) target.poc = args.poc
        if (args.impact !== undefined) target.impact = args.impact
        if (args.remediation !== undefined) target.remediation = args.remediation
        if (args.verification_notes !== undefined) target.verification_notes = args.verification_notes
        target.updated_at = new Date().toISOString()

        await writeLedger(path, ledger)
        return {
          candidate: target,
          counts: summarizeCounts(ledger),
          ...(statusAdjusted === undefined ? {} : { status_adjusted: statusAdjusted }),
        }
      })

      return JSON.stringify({ status: 'ok', ...updated })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'audit_ledger_export',
    description: 'Export verified/suspected/needs_review findings from the run ledger into a standardized Markdown report.',
    parameters: {
      project_path: { type: 'string', required: true },
      run_id: { type: 'string', required: true },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const projectPath = resolve(args.project_path)
      const runId = args.run_id
      const path = ledgerFile(projectPath, runId)
      const reportPath = join(projectPath, '.audit-runs', runId, 'report.md')
      const ledger = await readLedger(path)
      const markdown = renderMarkdownReport(ledger)
      await writeFileAtomic(reportPath, markdown, { mode: 0o644, dirMode: 0o755 })
      return JSON.stringify({
        status: 'ok',
        report_path: reportPath,
        counts: summarizeCounts(ledger),
        report_preview: markdown.slice(0, 4000),
      })
    },
  })))

  disposers.push(ctx.skills.register({
    name: SKILL_NAME,
    description: SKILL_DESCRIPTION,
    content: SKILL_BODY,
    source: 'bundled',
    resourceBase: { kind: 'directory', path: ASSETS_DIR },
  }))

  return () => {
    for (const dispose of disposers.reverse()) dispose()
  }
}

interface SharedMountState {
  holders: Set<string>
  dispose: () => void
}

const sharedLedgerState = new WeakMap<object, SharedMountState>()

/**
 * Retain the shared `audit_ledger_*` tools and `large-repo-audit` skill on `ctx`
 * while at least one static-analysis MCP backend (`yasa` or `codeql`) is active.
 * @param ctx - Cordis plugin context with `tools` and `skills` services.
 * @param holderKey - Unique backend holder identifier (e.g. `'yasa'` or `'codeql'`).
 * @returns Release callback that drops `holderKey` and disposes shared tools when zero holders remain.
 */
export function retainAuditLedgerSuite(ctx: Context, holderKey: string): () => void {
  const root = ctx[Context.root]
  let state = sharedLedgerState.get(root)
  if (state === undefined) {
    const holders = new Set<string>([holderKey])
    const placeholder: SharedMountState = { holders, dispose: () => {} }
    sharedLedgerState.set(root, placeholder)
    placeholder.dispose = registerLedgerTools(root)
    state = placeholder
  } else {
    state.holders.add(holderKey)
  }

  let released = false
  return () => {
    if (released) return
    released = true
    const current = sharedLedgerState.get(root)
    if (current === undefined) return
    current.holders.delete(holderKey)
    if (current.holders.size === 0) {
      sharedLedgerState.delete(root)
      current.dispose()
    }
  }
}

/** Cordis plugin name when mounted standalone (e.g. for baseline ablation runs). */
export const name = 'audit-ledger'
/** Services required when mounting `audit-ledger` directly as a Cordis plugin. */
export const inject = ['tools', 'skills']

/**
 * Mount `audit_ledger_*` tools and the `large-repo-audit` skill directly on `ctx`,
 * sharing the reference-counted suite with any active `yasa` or `codeql` holder.
 * @param ctx - Cordis plugin context with `tools` and `skills` services.
 */
export function apply(ctx: Context): void {
  const release = retainAuditLedgerSuite(ctx, 'standalone')
  ctx.effect(() => release)
}
