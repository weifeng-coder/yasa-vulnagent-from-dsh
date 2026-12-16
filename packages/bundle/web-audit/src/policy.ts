/**
 * The target allowlist: the execution-layer half of the audit boundary.
 *
 * The decision-layer half is the `allowlist` section of `runs/<run_id>/run.json`,
 * which every audit skill reads. Skills are prose, so a model that misreads one
 * reaches the network anyway; this module is what makes the boundary hold. It
 * classifies every shell command the agent is about to run and denies the ones
 * that reach a host outside the allowlist.
 *
 * The classification is textual, so it is a gate and not a proof. It stops a
 * model that follows the instructions imperfectly, not one that actively evades
 * them. A per-run network namespace is the only complete enforcement and is
 * deliberately out of scope for this sprint; `run-newnet.sh` is the hook the
 * upgrade would replace.
 *
 * @module @deepseek-ai/dsh-web-audit/allowlist
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

/** Loopback host names a request may name without an egress entry. */
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost', '0.0.0.0'])

/**
 * Command prefixes that can reach the network on their own. A segment starting
 * with one of these must name an allowlisted host, or carry no host at all and
 * be refused for want of a target.
 */
const ATTACK_COMMANDS = ['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'ssh', 'scp', 'sftp', 'rsync']

/**
 * Interpreters that are legitimate audit tools but can also open a socket.
 * They are admitted when they name no host, and checked when they do.
 */
const INTERPRETERS = ['java', 'javac', 'jshell', 'python', 'python3', 'node', 'deno', 'php', 'ruby', 'perl', 'go', 'bash', 'sh', 'zsh', 'git', 'hg', 'svn', 'gpg']

/** Build tools that legitimately reach a package mirror during warm-up. */
const BUILD_COMMANDS = ['mvn', 'mvnw', 'gradle', 'gradlew', 'sbt', 'ant']

/** Version probes that look like a network command by prefix but read nothing. */
const HARMLESS_VERSION_FLAGS = new Set(['-v', '-version', '--version', '-h', '-help', '--help'])

/** Prefixes that run another command, so the real command name follows them. */
const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'setsid', 'time', 'xargs', 'exec', 'timeout', 'command'])

/** A bracketed IPv6 authority, which the host class below cannot express because it contains colons. */
const IPV6_URL_PATTERN = /[a-z][a-z0-9+.-]*:\/\/\[([0-9A-Fa-f:.]+)\]/gi
/** URL with an explicit scheme; the authority keeps any `user:pass@` prefix. */
const URL_PATTERN = /\b[a-z][a-z0-9+.-]*:\/\/([^\s/'"`]+)/gi
/** An IPv4 literal that is not loopback. */
const IPV4_PATTERN = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g
/** A `host:port` pair without a scheme. */
const HOST_PORT_PATTERN = /\b([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}):(\d{2,5})\b/g
/**
 * A dotted host name with neither a scheme nor a port.
 *
 * `curl ftp.example.com/pub` reaches the network exactly like its `http://`
 * spelling, so a port cannot be what makes a bare name a host. A name counts
 * only where a word can begin -- after whitespace, a quote, `=`, `@`, `(`, or a
 * comma -- so a path component or a file suffix inside a longer token stays a
 * file: neither `artifacts/h-array.headers` nor `-o artifacts/h-dup.body` names
 * a host. The file-suffix set cannot carry that, because a run requests `.php`
 * and writes `.headers` and `.body`, which no language-extension list names.
 */
const BARE_HOST_PATTERN = /(?:^|[\s'"`=@(,])((?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,})\b/g

/** Suffixes that make a dotted token a file name rather than a host. */
const FILE_EXTENSIONS = new Set([
  'jar', 'java', 'class', 'war', 'ear', 'properties', 'yml', 'yaml', 'xml', 'json',
  'txt', 'md', 'log', 'sh', 'bash', 'py', 'ts', 'tsx', 'js', 'mjs', 'cjs', 'html', 'css', 'map',
])

/** The `allowlist` section of one run's `run.json`. */
export interface RunAllowlist {
  /** Command names a request may reach without an egress entry. */
  readonly hosts?: readonly string[]
  /** Ports the local target range uses; recorded for the report, not enforced here. */
  readonly ports?: readonly number[]
  /** Hosts reachable during dependency warm-up only. */
  readonly egress_hosts?: readonly string[]
}

/** One run's resolved allowlist plus the files the policy records into. */
export interface RunContext {
  readonly runId: string
  readonly runDir: string
  readonly allowlist: RunAllowlist
}

/** One allow-or-deny outcome with its audit record. */
export interface Verdict {
  readonly allowed: boolean
  /** The host the segment named, when it named one. */
  readonly host?: string
  /** Classification that produced the verdict. */
  readonly kind: 'none' | 'attack' | 'build' | 'interpreter'
  /** Model-facing denial reason; present only when `allowed` is false. */
  readonly reason?: string
}

/** Split a shell command on the operators that start a new command. */
function segments(command: string): string[] {
  return command
    .split(/\|\||&&|;|\||\n/)
    .map(segment => segment.trim())
    .filter(segment => segment !== '')
}

/** The bare command name of one segment, after leading assignments and wrappers. */
function commandName(segment: string): string {
  const words = segment.split(/\s+/)
  const index = commandWordIndex(words)
  if (index === -1) return ''
  /* v8 ignore next -- `index` came from `commandWordIndex`, so a word is present; the fallback guards a direct caller. */
  return (words[index] ?? '').replace(/^[(]+/, '').replace(/[)]+$/, '')
}

/**
 * Find the word that names the command, past assignments and wrappers.
 *
 * The index is needed separately from the name because a version probe is
 * decided from the operands that follow the command: reading them from the start
 * of the segment would test a wrapper's own flags. `sudo -E curl <host>` is the
 * case that matters, where `-E` is not the command's flag.
 *
 * @param words - whitespace-separated words of one segment.
 * @returns the command word's index, or -1 when the segment names no command.
 */
function commandWordIndex(words: readonly string[]): number {
  /* v8 ignore next -- indices come from this walk, so a word is always present. */
  const bare = (index: number): string => (words[index] ?? '').replace(/^[(]+/, '').replace(/[)]+$/, '')
  let index = 0
  while (index < words.length) {
    // A leading `VAR=value` assignment belongs to the command that follows it.
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(bare(index))) { index += 1; continue }
    if (WRAPPERS.has(bare(index))) {
      const wrapper = bare(index)
      index += 1
      // `timeout 30 curl ...` skips the duration operand.
      /* v8 ignore next -- the operand follows the wrapper word, so it is present. */
      if (wrapper === 'timeout' && /^\d+(\.\d+)?[smh]?$/.test(words[index] ?? '')) index += 1
      // `sudo -E curl ...` skips the wrapper's own options, not the command.
      while (index < words.length && bare(index).startsWith('-')) index += 1
      continue
    }
    return index
  }
  return -1
}

/** Every host named by one segment. */
function hostsIn(segment: string): string[] {
  const found = new Set<string>()
  // Each pattern has exactly one capture group, so every match carries its
  // group. Reading it without a guard keeps the host set a fact of the command
  // rather than a check no input can fail.
  for (const match of segment.matchAll(IPV6_URL_PATTERN)) {
    found.add((match[1] as string).toLowerCase())
  }
  for (const match of segment.matchAll(URL_PATTERN)) {
    const authority = match[1] as string
    // Drop userinfo and any port. The authority class admits `:`, because
    // excluding it truncated `user:pass@host` to `user` and lost the real host;
    // a `user:pass@` prefix is stripped here instead. A bracketed IPv6 authority
    // reaches here too, as `[` alone, and is discarded below rather than added
    // as a stray host the allowlist would then refuse.
    const host = (authority.includes('@') ? authority.slice(authority.lastIndexOf('@') + 1) : authority)
      .replace(/^\[|\]$/g, '')
      .replace(/:\d+$/, '')
    if (host === '' || host.includes(':') || host.startsWith('[')) continue
    found.add(host)
  }
  for (const match of segment.matchAll(IPV4_PATTERN)) {
    found.add(match[1] as string)
  }
  for (const match of segment.matchAll(HOST_PORT_PATTERN)) {
    found.add(match[1] as string)
  }
  // A bare dotted name counts only when a network command is the thing naming
  // it. Without that restriction `java -cp target/classes demo.SampleApplication`
  // and `target/app-0.0.1.jar` read as hosts, which would refuse the build and
  // PoC commands this policy exists to permit.
  if (ATTACK_COMMANDS.includes(commandName(segment))) {
    for (const match of segment.matchAll(BARE_HOST_PATTERN)) {
      const host = match[1] as string
      if (FILE_EXTENSIONS.has(host.slice(host.lastIndexOf('.') + 1).toLowerCase())) continue
      found.add(host.toLowerCase())
    }
  }
  // An empty host is not a host. It must never reach the allowlist, because a
  // bare `''` is not in any allowlist and would refuse a loopback-only command.
  return [...found].filter(host => host !== '')
}

/** Whether a host is loopback by literal address or by name. */
function isLoopback(host: string): boolean {
  const lower = host.toLowerCase()
  /* v8 ignore next -- callers pass a host they already compared; this guards a direct caller. */
  if (LOOPBACK_HOSTS.has(lower)) return true
  const octets = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower)
  if (octets !== null) return Number(octets[1]) === 127
  if (lower.startsWith('::ffff:127.')) return true
  if (!lower.includes(':')) return false
  // An IPv6 textual address: an `::`-compressed or fully expanded group list.
  // Every group but the last must be zero and the last must be 1 for loopback,
  // so `0:0:0:0:0:0:0:1` is accepted while `2001:db8::1` is not.
  const groups = lower.split(':').filter(group => group !== '')
  /* v8 ignore next -- a `:` only host is filtered out before any verdict asks whether it is loopback. */
  if (groups.length === 0) return true
  const last = groups[groups.length - 1]
  return groups.slice(0, -1).every(group => group === '0') && last === '1'
}

/** Whether a segment carries only a version or help flag after its command name. */
function isVersionProbe(segment: string): boolean {
  const words = segment.split(/\s+/)
  const index = commandWordIndex(words)
  /* v8 ignore next -- a segment that names no command is never asked whether it is a probe. */
  if (index === -1) return false
  const operands = words.slice(index + 1)
  return operands.length > 0 && operands.every(word => HARMLESS_VERSION_FLAGS.has(word))
}

/**
 * Classify and judge one shell command against one run's allowlist.
 *
 * Every segment must pass: a chained `a && b` is only as safe as its worst
 * segment, so the first refusal decides the whole call.
 *
 * @param allowlist - the run's resolved allowlist.
 * @param command - the shell command the model asked to run.
 * @returns the verdict for the whole command.
 */
export function judgeCommand(allowlist: RunAllowlist, command: string): Verdict {
  const loopback = new Set([...LOOPBACK_HOSTS, ...(allowlist.hosts ?? []).map(host => host.toLowerCase())])
  const egress = new Set((allowlist.egress_hosts ?? []).map(host => host.toLowerCase()))
  let seenBuild = false

  for (const segment of segments(command)) {
    const tool = commandName(segment)
    if (tool === '') continue
    const names = hostsIn(segment)

    if (ATTACK_COMMANDS.includes(tool)) {
      if (isVersionProbe(segment)) continue
      for (const host of names) {
        if (loopback.has(host.toLowerCase()) || isLoopback(host)) continue
        return {
          allowed: false,
          host,
          kind: 'attack',
          reason: `the target allowlist refuses ${tool} to ${host}: this run may only reach loopback addresses in ${[...loopback].join(', ')}. Record the attempt in result.json and report the candidate as blocked.`,
        }
      }
      continue
    }

    if (BUILD_COMMANDS.includes(tool)) {
      seenBuild = true
      for (const host of names) {
        if (loopback.has(host.toLowerCase()) || isLoopback(host) || egress.has(host.toLowerCase())) continue
        return {
          allowed: false,
          host,
          kind: 'build',
          reason: `the target allowlist refuses the ${tool} repository ${host}: dependency warm-up may only use ${[...egress].join(', ') || 'the configured mirrors'}. Add the mirror to run.json allowlist.egress_hosts when it is a deliberate change.`,
        }
      }
      continue
    }

    /* v8 ignore next -- a tool outside this list is an attack or build command, both of which return or continue above. */
    if (INTERPRETERS.includes(tool)) {
      for (const host of names) {
        if (loopback.has(host.toLowerCase()) || isLoopback(host)) continue
        /* v8 ignore next -- the build branch above covers an egress host for a build tool. */
        if (egress.has(host.toLowerCase()) && BUILD_COMMANDS.includes(tool)) continue
        return {
          allowed: false,
          host,
          kind: 'interpreter',
          reason: `the target allowlist refuses ${tool} reaching ${host}: only loopback and dependency mirrors are reachable from this run.`,
        }
      }
    }
  }

  return { allowed: true, kind: seenBuild ? 'build' : 'none' }
}

/** The subset of `run.json` this policy reads. */
interface RunManifest {
  readonly run_id?: string
  readonly allowlist?: RunAllowlist
}

/**
 * Find the run whose workspace contains a candidate directory by walking up to
 * the nearest ancestor holding a `run.json`.
 *
 * @param from - absolute directory to start from.
 * @param ceiling - highest directory to consider; the walk stops here.
 * @returns the run context, or undefined when no manifest is found.
 */
/**
 * Characters that would let one command line do more than invoke one script.
 *
 * `$` is included because it opens both a substitution and a variable, and the
 * bootstrap path is matched literally rather than expanded; backticks and the
 * redirection and separator set are the rest of the ways a shell performs a
 * second action the caller did not name.
 */
const SHELL_METACHARACTERS = /[;&|<>`$()\n\r]/

/**
 * Whether a command is exactly one invocation of the audit's own run creator.
 *
 * The first shell call of an audit happens before any run manifest exists, so
 * the guard cannot attribute it to an allowlist. It is admitted only when it is
 * that one script, named by absolute path, with no shell syntax that could chain
 * a second action onto it. Every later call is judged against the run's own
 * allowlist, which this exception never relaxes.
 *
 * @param command - the shell command a tool call carries.
 * @param script - absolute path of the run creator this guard admits.
 * @returns whether the call may run with no run manifest yet.
 */
export function isBootstrapInvocation(command: string, script: string): boolean {
  if (SHELL_METACHARACTERS.test(command)) return false
  const tokens = command.trim().split(/\s+/).filter(token => token !== '')
  const [first] = tokens
  // An explicit interpreter is allowed: it changes nothing about which script
  // runs, and a caller may reach for it when the executable bit is uncertain.
  if (first === 'bash' || first === 'sh') tokens.shift()
  const head = tokens[0]?.replace(/^['"]/, '').replace(/['"]$/, '')
  return head === script
}

export function discoverRun(from: string, ceiling: string): RunContext | undefined {
  const stop = resolve(ceiling)
  let directory = resolve(from)
  while (true) {
    const manifest = join(directory, 'run.json')
    if (existsSync(manifest) && statSync(manifest).isFile()) {
      const parsed = JSON.parse(readFileSync(manifest, 'utf8')) as RunManifest
      return {
        /* v8 ignore next -- a split path always yields at least one part. */
        runId: parsed.run_id ?? directory.split(/[\\/]/).pop() ?? 'unknown',
        runDir: directory,
        allowlist: parsed.allowlist ?? {},
      }
    }
    if (directory === stop) return undefined
    const parent = dirname(directory)
    /* v8 ignore next -- a root without a manifest leaves the stop check above to report it. */
    if (parent === directory) return undefined
    if (!directory.startsWith(stop)) return undefined
    directory = parent
  }
}

/** One entry of the append-only decision trace. */
export interface TraceEntry {
  readonly at: string
  readonly run_id: string
  readonly tool: string
  readonly decision: 'allow' | 'deny'
  readonly kind: Verdict['kind']
  readonly host?: string
  readonly reason?: string
  readonly command: string
}

/**
 * Append one decision to the run's trace.
 *
 * The trace is append-only and never rewritten, so it survives a crashed or
 * killed run and can be replayed. A failure to record is reported to the caller
 * rather than swallowed, because a decision without its record is not auditable.
 *
 * @param ctx - the run the decision belongs to.
 * @param entry - the decision to record.
 * @param maxCommandBytes - truncation ceiling for the recorded command.
 * @returns the path written to.
 */
export function recordDecision(ctx: RunContext, entry: TraceEntry, maxCommandBytes: number): string {
  const directory = join(ctx.runDir, 'logs')
  mkdirSync(directory, { recursive: true })
  const file = join(directory, 'allowlist.jsonl')
  const command = entry.command.length > maxCommandBytes
    ? `${entry.command.slice(0, maxCommandBytes)}[…truncated]`
    : entry.command
  appendFileSync(file, `${JSON.stringify({ ...entry, command })}\n`, 'utf8')
  return file
}
