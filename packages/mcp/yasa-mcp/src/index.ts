/**
 * Dynamic `yasa-mcp` skill, incremental `yasamcp init` monorepo slicing,
 * pure-`yasamcp` pre-triage radar, and synchronized `audit_ledger` tools.
 *
 * All operations execute strictly through `yasamcp` (`init` and `server -t stdio`);
 * the standalone `yasa-engine` CLI is never invoked directly.
 *
 * @module @deepseek-ai/dsh-yasa-mcp
 */

import { spawn, type ChildProcess } from 'node:child_process'
import { createWriteStream, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Context } from '@deepseek-ai/cordis'
import { retainAuditLedgerSuite, seedAuditLedgerCandidates, type SeedAuditLedgerResult } from '@deepseek-ai/dsh-audit-ledger'
import type {} from '@deepseek-ai/dsh-skill'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { runYasamcpPreTriageRadar, withYasamcpStdioClient, type YasamcpRadarResult } from './radar.ts'
import {
  DEFAULT_MAX_YASA_FILES,
  findIndexedSubprojects,
  hasYasaIndex,
  inspectRepoScope,
  resolveScopedProjectPath,
} from './repo-scope.ts'

export { enhanceToolsList, prepareToolCall, transformToolResult } from './proxy.ts'
export { runYasamcpPreTriageRadar, withYasamcpStdioClient } from './radar.ts'
export { DEFAULT_MAX_YASA_FILES, findIndexedSubprojects, hasYasaIndex, inspectRepoScope, resolveScopedProjectPath } from './repo-scope.ts'

const SKILL_NAME = 'yasa-mcp'
const YASA_TOOL_PREFIX = 'mcp__yasa__'
const DEFAULT_YASA_HOME = '/home/feng/YASA/agent设计/yasamcp-linux-x86-64'
const SKILL_DESCRIPTION = 'MANDATORY for Java/Go/Python/JS/TS exploration & auditing via yasamcp: call `yasa_audit_bootstrap` / `yasa_init_async` and `mcp__yasa__*` (`search_symbol`, `get_function`, `get_reference_by_function`, `get_call_graph`, `get_api_by_name`) + `read` instead of `bash grep/sed/cat`.'
const ASSETS_DIR = fileURLToPath(new URL('../assets/', import.meta.url))
const SKILL_BODY = readFileSync(new URL('../assets/SKILL.md', import.meta.url), 'utf8')

interface InitTask {
  targetPath: string
  extraEnv?: Record<string, string>
}

interface InitOutcome {
  project_path: string
  status: 'completed' | 'failed'
  returncode: number
  elapsed_sec: number
  log_path: string
}

interface YasaJobRecord {
  id: string
  kind: 'init' | 'bootstrap'
  projectPath: string
  targetPath: string
  status: 'running' | 'completed' | 'failed'
  startedAt: number
  durationSec?: number
  returncode?: number
  logPath: string
  reusedSubprojects?: string[]
  totalSteps?: number
  currentStepTarget?: string
  completedInit?: InitOutcome[]
  radarResult?: YasamcpRadarResult
  seededResult?: SeedAuditLedgerResult
  child?: ChildProcess
}

const yasaJobs = new Map<string, YasaJobRecord>()

function resolveYasaHome(): string {
  return process.env.YASA_HOME?.trim() || DEFAULT_YASA_HOME
}

function resolveYasamcpBin(): string {
  return join(resolveYasaHome(), 'yasamcp')
}

function hasYasaMcpTools(ctx: Context): boolean {
  return ctx.tools.schemas().some(tool => tool.name.startsWith(YASA_TOOL_PREFIX))
}

function tailFile(path: string, lines = 25): string {
  if (!existsSync(path)) return ''
  return readFileSync(path, 'utf8').split(/\r?\n/).slice(-lines).join('\n')
}

function runSingleInit(
  executable: string,
  yasaHome: string,
  task: InitTask,
  logStream: ReturnType<typeof createWriteStream>,
): Promise<number> {
  return new Promise((done) => {
    const child = spawn(executable, ['init', '-b', yasaHome, '--no-progress', task.targetPath], {
      cwd: task.targetPath,
      env: task.extraEnv ? { ...process.env, ...task.extraEnv } : process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    child.stdout.on('data', (chunk: Buffer) => { logStream.write(chunk) })
    child.stderr.on('data', (chunk: Buffer) => { logStream.write(chunk) })
    child.on('close', (code) => { done(code ?? 1) })
    child.on('error', (err) => {
      logStream.write(`spawn error: ${err.message}\n`)
      done(1)
    })
  })
}

function buildFinishedPayload(record: YasaJobRecord, tailLines = 25): Record<string, unknown> {
  const elapsedSec = record.durationSec ?? Number(((Date.now() - record.startedAt) / 1000).toFixed(1))

  if (record.kind === 'init') {
    const payload: Record<string, unknown> = {
      status: record.status,
      job_id: record.id,
      kind: record.kind,
      project_path: record.targetPath,
      elapsed_sec: elapsedSec,
      returncode: record.returncode,
      log_path: record.logPath,
      log_tail: tailFile(record.logPath, tailLines),
    }
    if (record.status === 'failed') {
      const scope = inspectRepoScope(record.targetPath, 4000)
      payload.recommended_subprojects = scope.recommended_subprojects
      payload.indexed_subprojects = findIndexedSubprojects(record.projectPath)
      payload.advice = 'Full yasamcp init failed (often monorepo size or codegraph timeout). Retry with subproject_path / subproject_paths.'
    }
    return payload
  }

  return {
    status: record.status,
    job_id: record.id,
    kind: record.kind,
    project_path: record.projectPath,
    elapsed_sec: elapsedSec,
    ...(record.reusedSubprojects ? { reused_subprojects: record.reusedSubprojects } : {}),
    ...(record.completedInit ? { initialized_subprojects: record.completedInit } : {}),
    ...(record.radarResult ? {
      radar_targets: record.radarResult.targets_scanned,
      radar_stats: record.radarResult.stats,
      candidates_preview: record.radarResult.candidates.slice(0, 15).map(c => ({
        rule_id: c.rule_id,
        severity: c.severity,
        title: c.title,
        sink_file: c.sink_file,
        sink_line: c.sink_line,
        entry_file: c.entry_file,
        entry_line: c.entry_line,
        chain_hops: c.parameter_chain?.length ?? 0,
      })),
      auth_surfaces: record.radarResult.auth_surfaces.slice(0, 20),
    } : {}),
    ...(record.seededResult ? { seeded_to_ledger: record.seededResult } : {}),
    log_path: record.logPath,
    log_tail: tailFile(record.logPath, tailLines),
  }
}

function startSingleInitJob(options: {
  rootPath: string
  targetPath: string
  waitSeconds: number
  noWatchdog: boolean
}): Promise<string> {
  const { rootPath, targetPath, waitSeconds, noWatchdog } = options
  const yasaHome = resolveYasaHome()
  const jobsDir = join(targetPath, '.yasa', '.jobs')
  mkdirSync(jobsDir, { recursive: true })
  const jobId = `yasamcp-init-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`
  const logPath = join(jobsDir, `${jobId}.log`)
  const logStream = createWriteStream(logPath, { flags: 'w' })
  const startedAt = Date.now()

  const child = spawn(resolveYasamcpBin(), ['init', '-b', yasaHome, '--no-progress', targetPath], {
    cwd: targetPath,
    env: noWatchdog ? { ...process.env, CODEGRAPH_NO_WATCHDOG: '1' } : process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  child.stdout.pipe(logStream)
  child.stderr.pipe(logStream)

  const record: YasaJobRecord = {
    id: jobId,
    kind: 'init',
    projectPath: rootPath,
    targetPath,
    status: 'running',
    startedAt,
    logPath,
    child,
  }
  yasaJobs.set(jobId, record)

  return new Promise((done) => {
    let settled = false
    const onTimeout = (): void => {
      if (settled) return
      settled = true
      done(JSON.stringify({
        status: 'running',
        job_id: jobId,
        kind: 'init',
        project_path: targetPath,
        log_path: logPath,
        advice: 'yasamcp init is running in the background. Poll with yasa_job_status(job_id).',
      }))
    }
    const timer = waitSeconds > 0 ? setTimeout(onTimeout, waitSeconds * 1000) : undefined

    child.on('close', (code) => {
      logStream.end()
      record.returncode = code ?? 1
      record.durationSec = Number(((Date.now() - startedAt) / 1000).toFixed(2))
      record.status = code === 0 ? 'completed' : 'failed'
      if (timer !== undefined) clearTimeout(timer)
      if (settled) return
      settled = true
      done(JSON.stringify(buildFinishedPayload(record, 25)))
    })

    child.on('error', (err) => {
      logStream.end()
      record.status = 'failed'
      record.returncode = 1
      if (timer !== undefined) clearTimeout(timer)
      if (settled) return
      settled = true
      done(JSON.stringify({ status: 'failed', job_id: jobId, project_path: targetPath, error: err.message }))
    })

    if (waitSeconds <= 0) {
      settled = true
      done(JSON.stringify({
        status: 'running',
        job_id: jobId,
        kind: 'init',
        project_path: targetPath,
        log_path: logPath,
        advice: 'yasamcp init started in the background. Poll with yasa_job_status(job_id).',
      }))
    }
  })
}

function startBootstrapJob(options: {
  rootPath: string
  initTasks: InitTask[]
  reusedSubprojects: string[]
  targetDirs: string[]
  language: string
  runRadar: boolean
  runId?: string
  waitSeconds: number
}): Promise<string> {
  const { rootPath, initTasks, reusedSubprojects, targetDirs, language, runRadar, runId, waitSeconds } = options
  const yasaHome = resolveYasaHome()
  const yasamcpBin = resolveYasamcpBin()
  const jobsDir = join(rootPath, '.yasa', '.jobs')
  mkdirSync(jobsDir, { recursive: true })
  const jobId = `yasamcp-boot-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`
  const logPath = join(jobsDir, `${jobId}.log`)
  const logStream = createWriteStream(logPath, { flags: 'w' })
  const startedAt = Date.now()
  const completedInit: InitOutcome[] = []

  const record: YasaJobRecord = {
    id: jobId,
    kind: 'bootstrap',
    projectPath: rootPath,
    targetPath: rootPath,
    status: 'running',
    startedAt,
    logPath,
    reusedSubprojects,
    totalSteps: initTasks.length + (runRadar ? 1 : 0),
    completedInit,
  }
  yasaJobs.set(jobId, record)

  return new Promise((done) => {
    let settled = false
    const onTimeout = (): void => {
      if (settled) return
      settled = true
      done(JSON.stringify({
        status: 'running',
        job_id: jobId,
        kind: 'bootstrap',
        project_path: rootPath,
        total_steps: record.totalSteps,
        reused_subprojects: reusedSubprojects,
        ...(record.currentStepTarget ? { current_step: record.currentStepTarget } : {}),
        completed_init_count: completedInit.length,
        log_path: logPath,
        advice: 'Pure-yasamcp bootstrap is running sequentially in the background. Poll with yasa_job_status(job_id).',
      }))
    }
    const timer = waitSeconds > 0 ? setTimeout(onTimeout, waitSeconds * 1000) : undefined

    const executeSequence = async (): Promise<void> => {
      let anyFailed = false
      for (let i = 0; i < initTasks.length; i++) {
        const task = initTasks[i]
        if (!task) continue
        record.currentStepTarget = `yasamcp-init:${task.targetPath}`
        logStream.write(`\n=== [init ${i + 1}/${initTasks.length}] ${task.targetPath} ===\n`)
        const t0 = Date.now()
        const rc = await runSingleInit(yasamcpBin, yasaHome, task, logStream)
        if (rc !== 0) anyFailed = true
        completedInit.push({
          project_path: task.targetPath,
          status: rc === 0 ? 'completed' : 'failed',
          returncode: rc,
          elapsed_sec: Number(((Date.now() - t0) / 1000).toFixed(2)),
          log_path: logPath,
        })
      }

      if (runRadar) {
        const indexedTargets = targetDirs.filter(dir => hasYasaIndex(dir))
        if (indexedTargets.length > 0) {
          record.currentStepTarget = `yasamcp-radar:${indexedTargets.length}_targets`
          logStream.write(`\n=== [radar] scanning ${indexedTargets.length} indexed subproject(s) via yasamcp ===\n`)
          const radar = await withYasamcpStdioClient(yasaHome, client => runYasamcpPreTriageRadar(client, {
            targetDirs: indexedTargets,
            ledgerRoot: rootPath,
            language,
          }))
          record.radarResult = radar
          logStream.write(`radar stats: ${JSON.stringify(radar.stats)}\n`)
          if (runId && radar.candidates.length > 0) {
            record.seededResult = await seedAuditLedgerCandidates(rootPath, runId, radar.candidates)
            logStream.write(`seeded to ledger (${runId}): ${JSON.stringify(record.seededResult)}\n`)
          }
        }
      }

      logStream.end()
      delete record.currentStepTarget
      record.durationSec = Number(((Date.now() - startedAt) / 1000).toFixed(2))
      record.returncode = anyFailed ? 1 : 0
      record.status = anyFailed ? 'failed' : 'completed'
      if (timer !== undefined) clearTimeout(timer)
      if (!settled) {
        settled = true
        done(JSON.stringify(buildFinishedPayload(record, 25)))
      }
    }

    void executeSequence().catch((err: unknown) => {
      logStream.write(`bootstrap error: ${err instanceof Error ? err.message : String(err)}\n`)
      logStream.end()
      record.status = 'failed'
      record.returncode = 1
      if (timer !== undefined) clearTimeout(timer)
      if (!settled) {
        settled = true
        done(JSON.stringify({ status: 'failed', job_id: jobId, error: err instanceof Error ? err.message : String(err) }))
      }
    })

    if (waitSeconds <= 0) {
      settled = true
      done(JSON.stringify({
        status: 'running',
        job_id: jobId,
        kind: 'bootstrap',
        project_path: rootPath,
        log_path: logPath,
        advice: 'Pure-yasamcp bootstrap started in background. Poll with yasa_job_status(job_id).',
      }))
    }
  })
}

function registerYasaLifecycleTools(ctx: Context): () => void {
  const disposers: Array<() => void> = []

  disposers.push(ctx.tools.register(defineTool({
    name: 'yasa_init_async',
    description: 'Initialize or reuse yasamcp index (.yasa/yasamcp/) asynchronously via yasamcp init (supports single subproject_path or sequential subproject_paths incremental indexing, monorepo slicing, and C/C++ routing). Never invokes yasa-engine directly.',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute repository root path.' },
      subproject_path: { type: 'string', description: 'Optional relative subproject directory (e.g. "packages/cli").' },
      subproject_paths: { type: 'array', items: { type: 'string' }, description: 'Optional list of relative subprojects (e.g. ["packages/cli", "packages/@n8n/task-runner"]) to index incrementally.' },
      force: { type: 'boolean', description: 'Set true to bypass the large-repository slicing gate on root repositories.' },
      max_files: { type: 'integer', description: `Maximum YASA source files allowed before requiring slicing (default ${DEFAULT_MAX_YASA_FILES}).` },
      overwrite: { type: 'boolean', description: 'Rebuild index even when .yasa/yasamcp/project_config.json already exists.' },
      disable_codegraph_watchdog: { type: 'boolean', description: 'Set CODEGRAPH_NO_WATCHDOG=1 so CodeGraph does not abort on >60s parsing stalls (auto-enabled for subprojects).' },
      wait_seconds: { type: 'integer', description: 'Seconds to wait before returning a background job_id (default 20).' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const rootPath = resolve(args.project_path)
      const waitSeconds = Math.max(0, args.wait_seconds ?? 20)

      if (args.subproject_paths && args.subproject_paths.length > 0) {
        const reused: string[] = []
        const skippedCpp: string[] = []
        const tasks: InitTask[] = []
        for (const rawSub of args.subproject_paths) {
          const trimmed = rawSub.trim()
          if (!trimmed) continue
          const target = resolveScopedProjectPath(rootPath, trimmed)
          const subScope = inspectRepoScope(target, 4000)
          if (subScope.cpp_file_count > 0 && subScope.yasa_file_count === 0) {
            skippedCpp.push(target)
            continue
          }
          if (!args.overwrite && hasYasaIndex(target)) {
            reused.push(target)
            continue
          }
          tasks.push({
            targetPath: target,
            extraEnv: { CODEGRAPH_NO_WATCHDOG: '1' },
          })
        }
        if (tasks.length === 0) {
          return JSON.stringify({
            status: 'completed',
            reused_subprojects: reused,
            skipped_cpp_subprojects: skippedCpp,
            advice: reused.length > 0
              ? 'All requested subprojects already have ready yasamcp indexes.'
              : 'No eligible non-C++ subprojects were queued.',
          })
        }
        return await startBootstrapJob({
          rootPath,
          initTasks: tasks,
          reusedSubprojects: reused,
          targetDirs: [...reused, ...tasks.map(t => t.targetPath)],
          language: inspectRepoScope(rootPath, 2000).primary_language,
          runRadar: false,
          waitSeconds,
        })
      }

      const targetPath = resolveScopedProjectPath(rootPath, args.subproject_path)
      const scope = inspectRepoScope(targetPath)
      if (scope.cpp_file_count > 0 && scope.yasa_file_count === 0) {
        return JSON.stringify({
          status: 'recommend_codeql',
          project_path: targetPath,
          language_counts: scope.language_counts,
          advice: 'Repository contains only C/C++ files. Do not use yasamcp; call mcp__codeql__codeql_init_db instead.',
        })
      }

      if (!args.overwrite && hasYasaIndex(targetPath)) {
        return JSON.stringify({
          status: 'completed',
          reused: true,
          project_path: targetPath,
          advice: 'Existing yasamcp index is ready. Pass this project_path to mcp__yasa__* tools.',
        })
      }

      const maxFiles = Math.max(1, args.max_files ?? DEFAULT_MAX_YASA_FILES)
      if (!args.subproject_path?.trim() && !args.force && scope.yasa_file_count > maxFiles) {
        return JSON.stringify({
          status: 'needs_slicing',
          project_path: rootPath,
          source_file_count: scope.yasa_file_count,
          max_files_threshold: maxFiles,
          language_counts: scope.language_counts,
          recommended_subprojects: scope.recommended_subprojects,
          indexed_subprojects: scope.indexed_subprojects,
          advice: 'Repository exceeds safe full-index threshold. Call yasa_audit_bootstrap or yasa_init_async with subproject_paths (e.g. ["packages/cli", "packages/@n8n/task-runner"]), or pass force=true.',
        })
      }

      const noWatchdog = Boolean(args.disable_codegraph_watchdog || args.subproject_path?.trim())
      return await startSingleInitJob({ rootPath, targetPath, waitSeconds, noWatchdog })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'yasa_audit_bootstrap',
    description: 'One-step pure-yasamcp audit bootstrap: discovers workspace subprojects (including depth-3+ scoped runtime packages like @n8n/task-runner), incrementally initializes missing indexes via yasamcp init, runs zero-token yasamcp sink/caller/callgraph/auth pre-triage radar via yasamcp server, and seeds candidates into audit_ledger. Never calls yasa-engine.',
    parameters: {
      project_path: { type: 'string', required: true, description: 'Absolute repository root path.' },
      run_id: { type: 'string', description: 'Optional audit_ledger run_id to receive seeded candidates with pre-traced caller/callee chains.' },
      language: { type: 'string', enum: ['java', 'golang', 'python', 'javascript', 'typescript'], description: 'Optional primary language override (auto-detected if omitted).' },
      subproject_paths: { type: 'array', items: { type: 'string' }, description: 'Optional explicit subprojects to index and triage.' },
      max_subprojects: { type: 'integer', description: 'Maximum auto-selected high-priority subprojects when subproject_paths is omitted (default 6).' },
      max_files: { type: 'integer', description: `Full-repo vs sliced subproject threshold (default ${DEFAULT_MAX_YASA_FILES}).` },
      skip_radar: { type: 'boolean', description: 'When true, perform incremental yasamcp init only without pre-triage radar.' },
      wait_seconds: { type: 'integer', description: 'Seconds to wait before returning a background job_id (default 20).' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const rootPath = resolve(args.project_path)
      const scope = inspectRepoScope(rootPath)
      if (scope.cpp_file_count > 0 && scope.yasa_file_count === 0) {
        return JSON.stringify({
          status: 'recommend_codeql',
          project_path: rootPath,
          language_counts: scope.language_counts,
          advice: 'Repository contains only C/C++ files. Use mcp__codeql__codeql_init_db + codeql_scan instead of yasamcp.',
        })
      }

      const detectedLang = args.language?.trim() || scope.primary_language
      const waitSeconds = Math.max(0, args.wait_seconds ?? 20)
      const maxFiles = Math.max(1, args.max_files ?? DEFAULT_MAX_YASA_FILES)
      const maxSubprojects = Math.max(1, args.max_subprojects ?? 6)

      let targetDirs: string[]
      if (args.subproject_paths && args.subproject_paths.length > 0) {
        targetDirs = args.subproject_paths
          .map(s => s.trim())
          .filter(Boolean)
          .map(rel => resolveScopedProjectPath(rootPath, rel))
      } else if (scope.yasa_file_count <= maxFiles && scope.recommended_subprojects.length === 0) {
        targetDirs = [rootPath]
      } else {
        const ordered = new Set<string>(scope.indexed_subprojects)
        for (const rel of scope.recommended_subprojects) {
          if (ordered.size >= maxSubprojects) break
          ordered.add(resolveScopedProjectPath(rootPath, rel))
        }
        targetDirs = ordered.size > 0 ? [...ordered].slice(0, maxSubprojects) : [rootPath]
      }

      const eligibleTargets: string[] = []
      const reused: string[] = []
      const initTasks: InitTask[] = []

      for (const target of targetDirs) {
        const subScope = inspectRepoScope(target, 3000)
        if (subScope.cpp_file_count > 0 && subScope.yasa_file_count === 0) continue
        eligibleTargets.push(target)
        if (hasYasaIndex(target)) {
          reused.push(target)
        } else {
          initTasks.push({
            targetPath: target,
            extraEnv: { CODEGRAPH_NO_WATCHDOG: '1' },
          })
        }
      }

      return await startBootstrapJob({
        rootPath,
        initTasks,
        reusedSubprojects: reused,
        targetDirs: eligibleTargets,
        language: detectedLang,
        runRadar: !args.skip_radar,
        ...(args.run_id?.trim() ? { runId: args.run_id.trim() } : {}),
        waitSeconds,
      })
    },
  })))

  disposers.push(ctx.tools.register(defineTool({
    name: 'yasa_job_status',
    description: 'Check progress, seeded radar findings, auth surfaces, and log tail of a background yasa_init_async or yasa_audit_bootstrap job.',
    parameters: {
      job_id: { type: 'string', required: true },
      tail_lines: { type: 'integer', description: 'Number of trailing log lines to return (default 25).' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    execute(args): Promise<string> {
      const jobId = args.job_id
      const tailLines = Math.max(1, args.tail_lines ?? 25)
      const record = yasaJobs.get(jobId)
      if (!record) {
        return Promise.resolve(JSON.stringify({ status: 'error', error: `Unknown yasa job_id: ${jobId}` }))
      }
      if (record.status === 'running') {
        const elapsedSec = Number(((Date.now() - record.startedAt) / 1000).toFixed(1))
        return Promise.resolve(JSON.stringify({
          status: 'running',
          job_id: record.id,
          kind: record.kind,
          project_path: record.targetPath,
          elapsed_sec: elapsedSec,
          ...(record.totalSteps !== undefined
            ? { total_steps: record.totalSteps, completed_init_count: record.completedInit?.length ?? 0 }
            : {}),
          ...(record.currentStepTarget ? { current_step: record.currentStepTarget } : {}),
          log_path: record.logPath,
          log_tail: tailFile(record.logPath, tailLines),
        }))
      }
      return Promise.resolve(JSON.stringify(buildFinishedPayload(record, tailLines)))
    },
  })))

  return () => {
    for (const dispose of disposers.reverse()) dispose()
  }
}

/** Cordis plugin name. */
export const name = 'yasa-mcp-skill'
/** Services required to watch `mcp__yasa__*` tool visibility and register the skill. */
export const inject = ['tools', 'skills']

/**
 * Synchronize the `yasa-mcp` skill, pure-`yasamcp` lifecycle tools, and shared
 * `audit_ledger_*` suite with live `mcp__yasa__*` tool registration.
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
        const active = hasYasaMcpTools(ctx)
        if (active && disposeOwned === undefined) {
          const disposeSkill = ctx.skills.register({
            name: SKILL_NAME,
            description: SKILL_DESCRIPTION,
            content: SKILL_BODY,
            source: 'bundled',
            resourceBase: { kind: 'directory', path: ASSETS_DIR },
          })
          const disposeTools = registerYasaLifecycleTools(ctx)
          disposeOwned = () => {
            disposeTools()
            disposeSkill()
          }
          releaseLedger = retainAuditLedgerSuite(ctx, 'yasa')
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
