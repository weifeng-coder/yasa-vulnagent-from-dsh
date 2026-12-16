/**
 * The `web-audit-allowlist` row: a monotonic denial over every shell command the
 * audit agent runs.
 *
 * Registered as a tool guard rather than a `tools/pre-execute` listener. A guard
 * has no allow result, so listener ordering cannot turn its denial back into
 * permission, which is the property a security boundary needs
 * ([contracts.ts](https://github.com/deepseek-ai/deepseek-harness)). The
 * decision and its record both live in `./policy.ts`.
 *
 * @module @deepseek-ai/dsh-web-audit/allowlist
 */
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type { ToolExecution, ToolGuardDenial } from '@deepseek-ai/dsh-tools'
import { discoverRun, isBootstrapInvocation, judgeCommand, recordDecision, type TraceEntry } from './policy.ts'

/** Cordis plugin name. */
export const name = 'web-audit-allowlist'

/** The tool registry this row guards. */
export const inject = ['tools']

/** Plugin config: where the runs live and how much of a denial is recorded. */
export interface Config {
  /**
   * Absolute path of the directory holding `runs/<run_id>/`. The row refuses to
   * guess: an unresolved root would silently disable the boundary, so an empty
   * value is a load-time error rather than a permissive default.
   */
  runsRoot: string
  /**
   * Whether a call outside any run workspace is admitted. Defaults to false,
   * which denies: an unidentifiable run has no allowlist to judge against.
   */
  allowOutsideRun?: boolean
  /** Byte ceiling for the command text recorded in a denial record. */
  maxDenialRecordBytes?: number
  /**
   * Absolute path of the run creator (`tools/run-new.sh`). The audit's first
   * shell call creates the run workspace, so it necessarily runs before any
   * `run.json` exists and cannot be attributed to an allowlist. Naming that one
   * script here admits it and nothing else; leaving it unset keeps the guard at
   * "no manifest means deny".
   */
  bootstrapScript?: string
}

/** Runtime schema for the allowlist row. */
export const Config: z<Config> = z.object({
  runsRoot: z.string().required(),
  allowOutsideRun: z.boolean().default(false),
  maxDenialRecordBytes: z.number().default(8192),
  bootstrapScript: z.string(),
})

/** The shell-shaped tool names whose arguments carry a command string. */
const SHELL_TOOLS = new Set(['bash', 'pwsh'])

/** The argument key holding a command string, per shell tool. */
const COMMAND_KEYS = ['command', 'cmd', 'script']

/**
 * The argument keys a shell tool may use for the directory the call runs in.
 *
 * `tool-bash` names it `workdir`, while the shell service and the guard's
 * internal call shape name it `cwd`. Reading only `cwd` sent every `tool-bash`
 * call to the `process.cwd()` fallback, which resolved against whatever
 * directory the harness happened to start in rather than the audit run.
 */
const DIRECTORY_KEYS = ['cwd', 'workdir', 'dir']

/** Whether a shell tool call's arguments are an object this guard can read. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

/**
 * Read one shell tool call's command and its optional working directory.
 *
 * The argument shape is validated once here. Deciding the working directory
 * separately would re-test a condition this function has already established,
 * which leaves an unreachable arm in the guard.
 *
 * @param execution - the tool call about to run.
 * @returns the command and the call's own directory, or undefined when it carries no command.
 */
function callOf(execution: ToolExecution): { command: string; cwd?: string | undefined } | undefined {
  const args: unknown = execution.arguments
  if (!isRecord(args)) return undefined
  let command: string | undefined
  for (const key of COMMAND_KEYS) {
    const value = args[key]
    if (typeof value === 'string' && value !== '') { command = value; break }
  }
  if (command === undefined) return undefined
  // The first recognised key wins, so a call that states its directory twice
  // cannot pick which one the guard believes.
  for (const key of DIRECTORY_KEYS) {
    const value = args[key]
    if (typeof value === 'string' && value !== '') return { command, cwd: value }
  }
  return { command }
}

/**
 * Install the allowlist guard for every shell call in this scope.
 * @param ctx - the scope the row mounts into.
 * @param config - the runs root and recording limits.
 */
export function apply(ctx: Context, config: Config): void {
  if (config.runsRoot === '') {
    throw new Error(
      `${name}: config.runsRoot is empty. Point it at the directory holding runs/<run_id>/, `
      + 'for example with DSH_AUDIT_RUNS_ROOT. An unset root would disable the target allowlist.',
    )
  }
  const runsRoot = config.runsRoot
  const allowOutsideRun = config.allowOutsideRun ?? false
  const maxBytes = config.maxDenialRecordBytes ?? 8192
  const bootstrapScript = config.bootstrapScript

  // `guard()` already registers an effect in this scope and labels it
  // `tools.guard()`, so it is called directly rather than wrapped in another
  // `ctx.effect`: a second wrapper would nest one disposer inside another for no
  // added lifetime control.
  ctx.tools.guard((execution): ToolGuardDenial | undefined => {
    if (!SHELL_TOOLS.has(execution.name)) return undefined
    const call = callOf(execution)
    if (call === undefined) return undefined
    const { command } = call

    // A call that names no directory is matched against this process's own,
    // which is only correct when the harness runs inside the run it audits.
    // Every skill passes its directory explicitly, so this arm is the fallback
    // the run manifest is meant to replace, not the normal path.
    const from = call.cwd ?? process.cwd()
    const run = discoverRun(from, runsRoot)

    // `exactOptionalPropertyTypes` forbids assigning an explicit `undefined` to
    // an optional property, and a verdict carries `host`/`reason` only when they
    // apply. Spread them conditionally so an absent key stays absent.
    const record = (entry: {
      decision: TraceEntry['decision']
      kind: TraceEntry['kind']
      host?: string | undefined
      reason?: string | undefined
    }): void => {
      if (run === undefined) return
      recordDecision(run, {
        decision: entry.decision,
        kind: entry.kind,
        ...entry.host === undefined ? {} : { host: entry.host },
        ...entry.reason === undefined ? {} : { reason: entry.reason },
        at: new Date().toISOString(),
        run_id: run.runId,
        tool: execution.name,
        command,
      }, maxBytes)
    }

    if (run === undefined) {
      // The run creator is admitted because it is the call that makes every
      // later call attributable. It carries no allowlist of its own, so it is
      // matched literally against one absolute path and refused any shell syntax
      // that could append a second command.
      if (bootstrapScript !== undefined && bootstrapScript !== '' && isBootstrapInvocation(command, bootstrapScript)) {
        return undefined
      }
      if (allowOutsideRun) {
        record({ decision: 'allow', kind: 'none', reason: 'no run manifest; admitted by allowOutsideRun' })
        return undefined
      }
      return {
        reason: `the target allowlist has no run workspace for ${from}: every shell call must run inside a runs/<run_id>/ directory holding run.json. Create the run by invoking ${bootstrapScript === undefined || bootstrapScript === '' ? 'tools/run-new.sh' : bootstrapScript} by absolute path, or set web-audit-allowlist config.allowOutsideRun to true for an explicit exception.`,
        info: { name: 'WebAuditAllowlistError', code: 'AUDIT_RUN_SCOPE_UNKNOWN' },
      }
    }

    const verdict = judgeCommand(run.allowlist, command)
    record({ decision: verdict.allowed ? 'allow' : 'deny', kind: verdict.kind, host: verdict.host, reason: verdict.reason })
    if (verdict.allowed) return undefined
    return {
      /* v8 ignore next -- every deny the policy builds carries a reason; the fallback protects a direct caller. */
      reason: verdict.reason ?? 'the target allowlist refused this call',
      info: { name: 'WebAuditAllowlistError', code: 'AUDIT_TARGET_NOT_ALLOWED' },
    }
  })
}
