/**
 * The audit allowlist as a real Cordis composition.
 *
 * The guard's decision has to survive the trip the product actually takes: the
 * shipped bundle patch states the row, the Loader mounts it, the native
 * executor runs a shell call, and only then does the guard see it. Asserting
 * `judgeCommand` in isolation would pass even if the row never mounted or the
 * guard registered into a realm the executor never consults, which is the one
 * failure this plugin cannot absorb.
 *
 * The patch file is read rather than restated, so a config key renamed in
 * `presets/web-audit.patch.yml` fails here instead of silently widening the
 * allowlist.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { brandString } from '@deepseek-ai/dsh-brand'
import { Context, FiberState } from '@deepseek-ai/cordis'
import Include from '@deepseek-ai/cordis-plugin-include'
import Loader from '@deepseek-ai/cordis-plugin-loader'
import * as NativeToolExecutor from '@deepseek-ai/dsh-tool-executor-native'
import { executeToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import ToolRuntime, { defineTool } from '@deepseek-ai/dsh-tools'
import type { ToolCallId } from '@deepseek-ai/dsh-llm'
import type { ToolExecutionInput } from '@deepseek-ai/dsh-tools'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import { parseEntryYaml } from '@deepseek-ai/cordis-plugin-include'
import { bindScopeParent, createScope } from '@deepseek-ai/dsh-scope'
import type { Scope, ScopeKey } from '@deepseek-ai/dsh-scope'
import type { Agent } from '@deepseek-ai/dsh-agent'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { afterEach, describe, expect, it } from 'vitest'
import * as Allowlist from '../src/allowlist.ts'

const here = dirname(fileURLToPath(import.meta.url))
const packageRoot = join(here, '..')

/** The row id the bundle patch declares for this guard. */
const ROW_ID = 'web-audit-allowlist'

/** The patch file that declares the audit preset and the rows it owns. */
const PRESET_PATCH = 'presets/web-audit.patch.yml'

/** One loader row as a shipped patch file declares it. */
interface PatchRow {
  id?: string
  name?: string
  disabled?: boolean
  config?: Record<string, unknown>
}

/**
 * Parse a shipped patch file with the repository's Cordis YAML reader.
 * @param file - patch file path relative to the package root.
 * @returns the parsed entries, with `!!js` expressions preserved as data.
 */
function loadPatch(file: string): unknown {
  return parseEntryYaml(readFileSync(join(packageRoot, file), 'utf8'))
}

/**
 * Find one declared row anywhere in a parsed patch value.
 *
 * A patch nests rows through `insert` and, for an agent preset, through
 * `config.plugins`, so every nested list and object is searched.
 * @param node - parsed entry, entry list, or nested value.
 * @param id - row id to find.
 * @returns the first declared row with that id, or undefined.
 */
function findRow(node: unknown, id: string): PatchRow | undefined {
  if (Array.isArray(node)) {
    for (const item of node) {
      const found = findRow(item, id)
      if (found !== undefined) return found
    }
    return undefined
  }
  if (typeof node !== 'object' || node === null) return undefined
  const row = node as PatchRow
  if (row.id === id) return row
  for (const value of Object.values(row)) {
    const found = findRow(value, id)
    if (found !== undefined) return found
  }
  return undefined
}

/**
 * Read the allowlist row out of the audit preset's patch file.
 *
 * The row is declared by the preset rather than by the host plane, so this
 * reads the preset. `findRow` is shared with the assertion that the row left
 * the host plane, so a row that moves between the two positions still
 * resolves here and is judged by the same search.
 * @param id - row id to find.
 * @returns the declared row.
 */
function rowOf(id: string): PatchRow {
  const found = findRow(loadPatch(PRESET_PATCH), id)
  if (found === undefined) throw new Error(`${PRESET_PATCH} declares no row ${JSON.stringify(id)}`)
  return found
}

/**
 * The allowlist row the bundle ships, with `runsRoot` bound to a real directory.
 * @param runsRoot - directory the guard searches for run manifests.
 * @returns the row with its config bound.
 */
function allowlistRow(runsRoot: string): PatchRow {
  const row = rowOf('web-audit-allowlist')
  if (row.name !== '@deepseek-ai/dsh-web-audit/allowlist') {
    throw new Error(`the allowlist row names ${String(row.name)}`)
  }
  return { ...row, config: { ...row.config, runsRoot } }
}

const disposers: (() => Promise<void>)[] = []
const tempDirs: string[] = []

afterEach(async () => {
  for (const dispose of disposers.splice(0)) await dispose()
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

/** One booted composition and what its shell tool observed. */
interface Booted {
  /** The booted root context. */
  ctx: Context
  /** Commands the shell tool body ran; a denial must leave this empty. */
  ran: string[]
  /** The fixture tree, used as a directory that holds no run manifest. */
  dir: string
  /** Build one shell call. */
  input: (command: string, cwd: string) => ToolExecutionInput
}

/**
 * Boot a test-only Loader tree carrying the shipped allowlist row.
 * @param runsRoot - value for the row's `runsRoot` config.
 * @returns the booted context, the shell tool's observations, and a call factory.
 */
async function boot(runsRoot: string): Promise<Booted> {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-web-audit-allowlist-'))
  tempDirs.push(dir)
  const ran: string[] = []
  const row = allowlistRow(runsRoot)

  // The Loader imports through Node's resolver, so the fixture module re-exports
  // the source-plane plugin already reachable from this test.
  writeFileSync(join(dir, 'allowlist.mjs'), `
export { name, inject, Config, apply } from ${JSON.stringify(pathToFileURL(join(packageRoot, 'src/allowlist.ts')).href)}
`)
  writeFileSync(join(dir, 'cordis.yml'), [
    `- id: ${String(row.id)}`,
    `  name: ${pathToFileURL(join(dir, 'allowlist.mjs')).href}`,
    '  config:',
    `    runsRoot: ${JSON.stringify(String(row.config?.runsRoot ?? ''))}`,
    `    maxDenialRecordBytes: ${String(row.config?.maxDenialRecordBytes ?? 8192)}`,
    '',
  ].join('\n'))

  // The tool plane is mounted by the test rather than by `cordis.yml`: a Loader
  // row lands in its own fiber, so a registry declared there is not the one this
  // test drives. The allowlist row still arrives through the real Loader, which
  // is what decides whether its guard reaches this registry.
  const ctx = new Context()
  await ctx.plugin(SystemPrompt)
  await ctx.plugin(ToolRuntime)
  await ctx.plugin(NativeToolExecutor)
  await ctx.plugin(Loader)
  ctx.loader.builtins.include = Include
  await ctx.loader.create({ name: 'cordis:include', config: { path: pathToFileURL(join(dir, 'cordis.yml')).href } })
  await ctx.loader.await()
  disposers.push(async () => { await ctx.fiber.dispose() })

  ctx.tools.register(defineTool({
    name: 'bash',
    description: 'Run a shell command.',
    parameters: { command: { type: 'string', required: true }, cwd: { type: 'string' } },
    output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
    async execute(args) {
      ran.push(args.command)
      return `ran:${args.command}`
    },
  }))

  const controller = new AbortController()
  let calls = 0
  return {
    ctx,
    ran,
    dir,
    input: (command, cwd) => ({
      name: 'bash',
      arguments: { command, cwd },
      callId: brandString<ToolCallId>(`call-${String(++calls)}`),
      signal: controller.signal,
    }),
  }
}

/**
 * Write a run manifest holding one allowlist entry.
 * @param root - directory whose `runs/` receives the run.
 * @param runId - run identifier.
 * @param allowlist - the run's allowlist object.
 * @returns the created run directory.
 */
function writeRun(root: string, runId: string, allowlist: Record<string, unknown>): string {
  const runDir = join(root, 'runs', runId)
  mkdirSync(join(runDir, 'logs'), { recursive: true })
  writeFileSync(join(runDir, 'run.json'), JSON.stringify({ run_id: runId, allowlist }))
  return runDir
}

/** A fresh runs root under its own temporary parent. */
function runsRoot(): string {
  const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-root-'))
  tempDirs.push(parent)
  return join(parent, 'runs')
}

describe('the shipped allowlist row', () => {
  it('takes its runs root from the environment rather than a literal path', () => {
    const declared = rowOf(ROW_ID).config?.runsRoot

    // The patch declares a `!!js` expression, which the Cordis reader preserves
    // as data. A literal here would either hardcode one machine's layout or,
    // worse, default to a directory an operator never chose.
    expect(declared).toMatchObject({ __jsExpr: expect.stringContaining('DSH_AUDIT_RUNS_ROOT') })
  })

  it('leaves allowOutsideRun unset so an unidentified run is denied', () => {
    // The plugin defaults this to false; the patch must not opt back in.
    expect(rowOf(ROW_ID).config?.allowOutsideRun).toBeUndefined()
  })
})

describe('web-audit-allowlist over a real Loader tree', () => {
  it('reaches the loopback target the PoC starts, under an allowlist that adds nothing', async () => {
    const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-loopback-'))
    tempDirs.push(parent)
    const booted = await boot(join(parent, 'runs'))
    // Loopback is the address under test, so it is reachable without an entry.
    const runDir = writeRun(parent, 'run-loopback', {})

    const result = await executeToolFixture(booted.ctx, booted.input('curl http://127.0.0.1:18080/health', runDir))

    expect(result.isError).toBe(false)
    expect(booted.ran).toEqual(['curl http://127.0.0.1:18080/health'])
  })

  it('denies a non-loopback destination under that same run', async () => {
    const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-deny-'))
    tempDirs.push(parent)
    const booted = await boot(join(parent, 'runs'))
    const runDir = writeRun(parent, 'run-deny', {})

    const result = await executeToolFixture(booted.ctx, booted.input('curl http://evil.example/', runDir))

    expect(result.isError).toBe(true)
    expect(result.error?.info?.code).toBe('AUDIT_TARGET_NOT_ALLOWED')
    expect(booted.ran).toEqual([])
  })

  it('extends the reachable set to the hosts the manifest names', async () => {
    const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-hosts-'))
    tempDirs.push(parent)
    const booted = await boot(join(parent, 'runs'))
    const runDir = writeRun(parent, 'run-hosts', { hosts: ['target.internal'] })

    const admitted = await executeToolFixture(booted.ctx, booted.input('curl http://target.internal:18080/', runDir))
    const refused = await executeToolFixture(booted.ctx, booted.input('curl http://other.internal:18080/', runDir))

    expect(admitted.isError).toBe(false)
    expect(refused.error?.info?.code).toBe('AUDIT_TARGET_NOT_ALLOWED')
    expect(booted.ran).toEqual(['curl http://target.internal:18080/'])
  })

  it('denies a shell call that names no run', async () => {
    const booted = await boot(runsRoot())

    const result = await executeToolFixture(booted.ctx, booted.input('curl http://127.0.0.1:18080/', booted.dir))

    expect(result.isError).toBe(true)
    expect(result.error?.info?.code).toBe('AUDIT_RUN_SCOPE_UNKNOWN')
    expect(booted.ran).toEqual([])
  })

  it('records each refusal in the run the call names', async () => {
    const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-log-'))
    tempDirs.push(parent)
    const booted = await boot(join(parent, 'runs'))
    const runDir = writeRun(parent, 'run-log', {})

    await executeToolFixture(booted.ctx, booted.input('curl http://evil.example/', runDir))

    const trace = readFileSync(join(runDir, 'logs', 'allowlist.jsonl'), 'utf8')
    expect(trace).toContain('"decision":"deny"')
    expect(trace).toContain('"run_id":"run-log"')
  })

  it('refuses to mount when runsRoot is empty', async () => {
    const booted = await boot('')

    // A Cordis plugin failure settles as a failed fiber rather than a rejection
    // from `loader.await()`, which is the surface `auditStartupEntries` reads to
    // decide whether to warn (optional rows) or abort the boot (required ones).
    const entry = [...booted.ctx.loader.entries()].find(candidate => candidate.options.id === ROW_ID)
    expect(entry?.fiber?.state).toBe(FiberState.FAILED)

    // And the reason survives, so a boot log names the missing root.
    let reason = ''
    try {
      await entry?.fiber?.await()
    } catch (error) {
      reason = error instanceof Error ? error.message : String(error)
    }
    expect(reason).toContain('runsRoot')
    expect(reason).toContain('DSH_AUDIT_RUNS_ROOT')
  })
})

/**
 * The row's reach, which is the property its placement buys.
 *
 * A `tools.guard()` registers into the scope it is called from, and the
 * preset registry binds each composed agent's scope beneath the preset's own
 * generation scope. A row declared by the preset is therefore reached only
 * for the agents that preset composed. The same row declared by a host-plane
 * patch would land in the global layer, which `checkGuards` consults for
 * every agent, and deny every shell call in every preset on the profile.
 */
describe('the preset-scoped allowlist', () => {
  it('is declared by the audit preset rather than by the host plane', () => {
    expect(findRow(loadPatch('cordis.patch.yml'), ROW_ID)).toBeUndefined()
    expect(rowOf(ROW_ID).name).toBe('@deepseek-ai/dsh-web-audit/allowlist')
  })

  it('reaches the agents of its own preset and leaves the others alone', async () => {
    const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-preset-scope-'))
    tempDirs.push(parent)
    const ran: string[] = []
    const ctx = new Context()
    await ctx.plugin(SystemPrompt)
    await ctx.plugin(ToolRuntime)
    await ctx.plugin(NativeToolExecutor)
    ctx.tools.register(defineTool({
      name: 'bash',
      description: 'Run a shell command.',
      parameters: { command: { type: 'string', required: true }, cwd: { type: 'string' } },
      output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
      async execute(args) {
        ran.push(args.command)
        return `ran:${args.command}`
      },
    }))
    disposers.push(async () => { await ctx.fiber.dispose() })

    // The shape a preset mount has: one registry-owned scope carrying the
    // row, and each composed agent's scope bound beneath it. The scope is
    // minted by a plugin that injects what its holders reach, which is the
    // role the agent loop's own inject list plays in production.
    const presetKey: ScopeKey = {}
    let composing!: Scope
    await ctx.plugin(Object.assign((inner: Context) => { composing = createScope(inner, presetKey) },
      { inject: ['tools', 'systemPrompt'] }))
    disposers.push(async () => { await composing.dispose() })
    const declared = rowOf(ROW_ID)
    await composing.ctx.plugin(Allowlist, {
      runsRoot: join(parent, 'runs'),
      maxDenialRecordBytes: Number(declared.config?.maxDenialRecordBytes ?? 8192),
    })

    const joined = { id: 'joined' as SessionId } as Agent
    bindScopeParent(joined, presetKey)
    // An agent that joined some other preset: no layer on its chain carries
    // this guard, so nothing here denies it.
    const other = { id: 'other' as SessionId } as Agent

    const call = (agent: Agent): ToolExecutionInput => ({
      name: 'bash',
      arguments: { command: 'curl http://127.0.0.1:18080/health', cwd: parent },
      callId: brandString<ToolCallId>('preset-scope-call'),
      signal: new AbortController().signal,
      agent,
    })

    const denied = await executeToolFixture(ctx, call(joined))
    expect(denied.isError).toBe(true)
    expect(denied.error?.info?.code).toBe('AUDIT_RUN_SCOPE_UNKNOWN')

    const admitted = await executeToolFixture(ctx, call(other))
    expect(admitted.isError).toBe(false)

    // Only the outsider's call reached the tool body.
    expect(ran).toEqual(['curl http://127.0.0.1:18080/health'])
  })
})
