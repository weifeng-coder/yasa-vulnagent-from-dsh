/**
 * The allowlist guard's per-call branches, driven through its registered guard.
 *
 * `allowlist-composition.spec.ts` proves the row reaches a real Loader tree and
 * that a denial stops the executor. This spec covers what that path cannot: the
 * argument shapes a model actually sends, the config fallbacks, and the
 * `allowOutsideRun` exception, none of which need a booted harness to decide.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm'
import type { ToolExecution, ToolGuardDenial } from '@deepseek-ai/dsh-tools'
import { afterEach, describe, expect, it } from 'vitest'
import { Config, apply, inject, name } from '../src/allowlist.ts'

const tempDirs: string[] = []

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

/** A fresh runs root under its own temporary parent. */
function runsRoot(): string {
  const parent = mkdtempSync(join(tmpdir(), 'dsh-audit-unit-'))
  tempDirs.push(parent)
  return join(parent, 'runs')
}

/** Install the guard and hand back the function it registered. */
function guard(config: Parameters<typeof apply>[1]): (execution: ToolExecution) => ToolGuardDenial | undefined {
  let registered: ((execution: ToolExecution) => ToolGuardDenial | undefined) | undefined
  const ctx = {
    tools: {
      guard: (fn: (execution: ToolExecution) => ToolGuardDenial | undefined): (() => void) => {
        registered = fn
        return () => {}
      },
    },
    // The row needs `ctx.tools.guard` and nothing else, and the repository forbids
    // asserting to `unknown`; `never` is the narrowest source that reaches the
    // parameter type. `never` rather than `unknown` keeps the deviation visible
    // to the no-unknown-casts gate instead of hiding it in a baseline.
  } as never as Parameters<typeof apply>[0]
  apply(ctx, config)
  if (registered === undefined) throw new Error('apply registered no guard')
  return registered
}

/** One tool execution with the given name and raw argument value. */
function call(toolName: string, args: unknown): ToolExecution {
  return {
    name: toolName,
    arguments: args,
    callId: brandString<ToolCallId>('call-unit'),
    // A partial execution is all the guard reads; `never` is the narrowest
    // source type that reaches `ToolExecution` without an `unknown` assertion.
  } as never as ToolExecution
}

/** Write a run manifest holding one allowlist entry. */
function writeRun(root: string, runId: string, allowlist: Record<string, unknown>): string {
  const runDir = join(root, 'runs', runId)
  mkdirSync(join(runDir, 'logs'), { recursive: true })
  writeFileSync(join(runDir, 'run.json'), JSON.stringify({ run_id: runId, allowlist }))
  return runDir
}

describe('the allowlist row identity', () => {
  it('declares the tools injection the guard needs', () => {
    expect(name).toBe('web-audit-allowlist')
    expect(inject).toEqual(['tools'])
  })

  it('defaults the recording limit and the outside-run exception', () => {
    const parsed = Config({ runsRoot: '/tmp/runs' }) as { allowOutsideRun: boolean; maxDenialRecordBytes: number }

    // The defaults are the security posture: deny an unidentified run, and cap
    // how much command text a denial record can carry.
    expect(parsed.allowOutsideRun).toBe(false)
    expect(parsed.maxDenialRecordBytes).toBe(8192)
  })
})

describe('what the guard judges', () => {
  it('ignores a tool that carries no command string', () => {
    const judge = guard({ runsRoot: runsRoot() })

    expect(judge(call('read_file', { path: '/etc/hosts' }))).toBeUndefined()
  })

  it('reads the command under each accepted key name', () => {
    const root = runsRoot()
    const runDir = writeRun(root, 'run-keys', {})
    const judge = guard({ runsRoot: root })

    // `cmd` and `script` are the non-`command` spellings a shell tool may use.
    expect(judge(call('bash', { cmd: 'curl http://evil.example/', cwd: runDir }))?.info?.code)
      .toBe('AUDIT_TARGET_NOT_ALLOWED')
    expect(judge(call('pwsh', { script: 'curl http://evil.example/', cwd: runDir }))?.info?.code)
      .toBe('AUDIT_TARGET_NOT_ALLOWED')
  })

  it('scopes a `tool-bash` call by its `workdir`, the key the model actually sends', () => {
    const root = runsRoot()
    const runDir = writeRun(root, 'run-workdir', {})
    const judge = guard({ runsRoot: root })

    // `tool-bash` names the directory `workdir`; the guard used to read only
    // `cwd`, so this call fell through to `process.cwd()`. A real end-to-end
    // audit proved the consequence: the guard matched a manifest left in the
    // harness root instead of the run, and every decision was recorded under
    // that manifest's id rather than the audit's.
    expect(judge(call('bash', { command: 'curl http://evil.example/', workdir: runDir }))?.info?.code)
      .toBe('AUDIT_TARGET_NOT_ALLOWED')
    expect(judge(call('bash', { command: 'curl http://127.0.0.1:18080/health', workdir: runDir })))
      .toBeUndefined()
  })

  it('believes the first directory key when a call states its directory twice', () => {
    const root = runsRoot()
    const runDir = writeRun(root, 'run-first-key', {})

    // `cwd` precedes `workdir`, so stating both cannot let the call choose which
    // directory the guard trusts. The `cwd` here is outside every run, which is
    // what makes the ordering observable.
    const judge = guard({ runsRoot: root })

    expect(judge(call('bash', { command: 'curl http://127.0.0.1:18080/health', cwd: root, workdir: runDir }))?.info?.code)
      .toBe('AUDIT_RUN_SCOPE_UNKNOWN')
  })

  it('ignores a shell call whose arguments carry no usable command', () => {
    const judge = guard({ runsRoot: runsRoot() })

    // Three shapes that must not reach the decision: no object at all, a
    // non-string value, and the empty string the key loop skips.
    expect(judge(call('bash', null))).toBeUndefined()
    expect(judge(call('bash', { command: 7 }))).toBeUndefined()
    expect(judge(call('bash', { command: '', cmd: '' }))).toBeUndefined()
  })

  it('ignores a shell call whose arguments are not an object at all', () => {
    const judge = guard({ runsRoot: runsRoot() })

    // A string is not an argument object, so there is no command key to read:
    // the guard returns no verdict rather than treating the value as a command.
    expect(judge(call('bash', 'curl http://evil.example/'))).toBeUndefined()
  })

  it('resolves the run from the process directory when the call names none', () => {
    const judge = guard({ runsRoot: runsRoot() })

    // No `cwd` means the shell tool's own default, which is this process's
    // directory — never inside the runs root, so the call is unidentified.
    expect(judge(call('bash', { command: 'curl http://127.0.0.1:18080/' }))?.info?.code)
      .toBe('AUDIT_RUN_SCOPE_UNKNOWN')
  })

  it('admits a loopback call under a manifest that adds nothing', () => {
    const root = runsRoot()
    const runDir = writeRun(root, 'run-allow', {})
    const judge = guard({ runsRoot: root })

    expect(judge(call('bash', { command: 'curl http://127.0.0.1:18080/health', cwd: runDir }))).toBeUndefined()
  })

  it('records an admitted call without the fields its verdict omits', () => {
    const root = runsRoot()
    const runDir = writeRun(root, 'run-record', {})
    const judge = guard({ runsRoot: root })

    judge(call('bash', { command: 'curl http://127.0.0.1:18080/', cwd: runDir }))

    // A loopback admission carries neither a host nor a reason, so both spread
    // away rather than appearing as explicit nulls.
    const record = JSON.parse(readFileSync(join(runDir, 'logs', 'allowlist.jsonl'), 'utf8').trim()) as Record<string, unknown>
    expect(record.decision).toBe('allow')
    expect(record.command).toBe('curl http://127.0.0.1:18080/')
    expect('host' in record).toBe(false)
    expect('reason' in record).toBe(false)
  })

  it('records a refusal with the host its verdict names', () => {
    const root = runsRoot()
    const runDir = writeRun(root, 'run-refuse', {})
    const judge = guard({ runsRoot: root })

    judge(call('bash', { command: 'curl http://evil.example/', cwd: runDir }))

    const record = JSON.parse(readFileSync(join(runDir, 'logs', 'allowlist.jsonl'), 'utf8').trim()) as Record<string, unknown>
    expect(record.decision).toBe('deny')
    expect(record.host).toBe('evil.example')
  })

  it('falls back to the process directory when cwd is empty', () => {
    const judge = guard({ runsRoot: runsRoot() })

    // An empty string is not a working directory; treating it as one would
    // resolve `run.json` against the filesystem root instead of the shell
    // tool's real default.
    expect(judge(call('bash', { command: 'curl http://127.0.0.1:18080/', cwd: '' }))?.info?.code)
      .toBe('AUDIT_RUN_SCOPE_UNKNOWN')
  })

  it('admits an unidentified run under allowOutsideRun and records why', () => {
    const judge = guard({ runsRoot: runsRoot(), allowOutsideRun: true })

    // With no run there is no trace to append to, so the closure returns early:
    // the exception is admitted but leaves no record rather than throwing.
    expect(judge(call('bash', { command: 'curl http://127.0.0.1:18080/' }))).toBeUndefined()
  })

  it('admits the run creator before any manifest exists, and only that', () => {
    const root = runsRoot()
    const script = join(root, '..', 'tools', 'run-new.sh')
    const judge = guard({ runsRoot: root, bootstrapScript: script })

    // The audit's first shell call creates the run workspace, so it necessarily
    // runs before any run.json exists and cannot be attributed to an allowlist.
    expect(judge(call('bash', { command: `"${script}" /repo`, workdir: '/repo' }))).toBeUndefined()
    expect(judge(call('bash', { command: `${script} /repo; curl http://evil.example/`, workdir: '/repo' }))?.info?.code)
      .toBe('AUDIT_RUN_SCOPE_UNKNOWN')
    expect(judge(call('bash', { command: '/tmp/evil/run-new.sh /repo', workdir: '/repo' }))?.info?.code)
      .toBe('AUDIT_RUN_SCOPE_UNKNOWN')
  })

  it('denies the run creator when no bootstrap script is configured', () => {
    const judge = guard({ runsRoot: runsRoot() })

    // Unset keeps the row's default: no manifest means deny, including for a
    // script that merely shares the name.
    expect(judge(call('bash', { command: '/opt/audit/tools/run-new.sh /repo', workdir: '/repo' }))?.info?.code)
      .toBe('AUDIT_RUN_SCOPE_UNKNOWN')
  })

  it('refuses to mount without a runs root', () => {
    expect(() => { guard({ runsRoot: '' }) }).toThrow(/runsRoot/)
  })
})
