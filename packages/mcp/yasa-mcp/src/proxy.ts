/**
 * Transparent stdio MCP proxy over `yasamcp server -t stdio` that normalizes
 * LLM tool arguments, adds `path` filtering, enriches missing-cache errors with
 * ready subprojects, and prevents common schema/FQN pitfalls.
 *
 * @module @deepseek-ai/dsh-yasa-mcp/proxy
 */

import { existsSync } from 'node:fs'
import { spawn } from 'node:child_process'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { findIndexedSubprojects, inspectRepoScope } from './repo-scope.ts'

const DEFAULT_YASA_HOME = '/home/feng/YASA/agent设计/yasamcp-linux-x86-64'

const ARRAY_OR_STRING_FIELDS = new Set([
  'keyword',
  'search',
  'name',
  'class_fqn',
  'function_fqn',
  'file_path',
  'api_name',
])

const FQN_TOOLS = new Set(['get_call_graph', 'get_reference_by_function'])
const PATH_FILTER_TOOLS = new Set(['get_file_by_keyword', 'search_symbol'])

/** Minimal MCP tool schema definition handled by `tools/list` enhancement. */
export interface ProxyToolSchema {
  name: string
  description?: string
  inputSchema?: {
    type?: string
    properties?: Record<string, Record<string, unknown>>
    required?: string[]
    [key: string]: unknown
  }
  [key: string]: unknown
}

/** Normalized `tools/call` invocation state kept until its response arrives. */
export interface PreparedToolCall {
  toolName: string
  projectPath: string
  forwardArgs: Record<string, unknown>
  pathFilter?: string
  originalMaxResults?: number
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function cloneSchemaTool(tool: ProxyToolSchema): ProxyToolSchema {
  const props = tool.inputSchema?.properties
  if (tool.inputSchema === undefined) return { ...tool }
  return {
    ...tool,
    inputSchema: {
      ...tool.inputSchema,
      ...(props === undefined ? {} : { properties: { ...props } }),
    },
  }
}

/**
 * Enhance `tools/list` schemas returned by `yasamcp` with `path` filtering and
 * clearer parameter guidance.
 *
 * @param tools - Raw tool descriptors returned by `yasamcp`.
 * @returns Enhanced tool descriptors safe for MCP clients.
 */
export function enhanceToolsList(tools: readonly ProxyToolSchema[]): ProxyToolSchema[] {
  return tools.map((raw) => {
    const tool = cloneSchemaTool(raw)
    const props = tool.inputSchema?.properties
    if (PATH_FILTER_TOOLS.has(tool.name) && props !== undefined) {
      props.path = {
        type: 'string',
        title: 'Path',
        default: '',
        description: 'Optional relative path prefix filter inside project_path (e.g. "packages/cli/src").',
      }
    }
    if (tool.name === 'get_call_graph' || tool.name === 'get_reference_by_function') {
      const desc = typeof tool.description === 'string' ? tool.description : ''
      if (!desc.includes('::')) {
        tool.description = `${desc} Accepts both '.' and '::' FQN delimiters; prefer short name or '.'-delimited function_fqn.`.trim()
      }
    }
    return tool
  })
}

function normalizePathFilter(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/^[`'"]+|[`'"]+$/g, '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '')
}

function parseJsonStringArray(value: unknown): unknown {
  if (typeof value !== 'string') return value
  const trimmed = value.trim()
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return value
  try {
    const parsed: unknown = JSON.parse(trimmed)
    if (Array.isArray(parsed) && parsed.every(item => typeof item === 'string')) {
      return parsed
    }
    return value
  } catch {
    return value
  }
}

function normalizeRegexArrayValue(value: unknown): unknown {
  if (!Array.isArray(value)) return value
  const items = value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
  if (items.length === 0) return ''
  if (items.length === 1) return items[0]
  return items.map(item => `(?:${item})`).join('|')
}

/**
 * Normalize `tools/call` arguments before forwarding to `yasamcp`.
 *
 * - Strips unsupported `detail_level` from `get_class_by_name`.
 * - Extracts `path` filter on `get_file_by_keyword` / `search_symbol` for post-filtering.
 * - Converts `string[]` into a combined regex string when `use_regex: true`.
 * - Normalizes `::` FQN delimiters into `.` and splits `Class.method` passed in `name`.
 *
 * @param toolName - Raw MCP tool name (without `mcp__yasa__` prefix).
 * @param rawArgs - Model-supplied argument object.
 * @returns Normalized arguments plus client-side post-processing metadata.
 */
export function prepareToolCall(toolName: string, rawArgs: Record<string, unknown>): PreparedToolCall {
  const args: Record<string, unknown> = { ...rawArgs }
  const projectPath = typeof args.project_path === 'string' ? args.project_path : ''

  let pathFilter: string | undefined
  let originalMaxResults: number | undefined

  if (toolName === 'get_class_by_name' && 'detail_level' in args) {
    delete args.detail_level
  }

  if (PATH_FILTER_TOOLS.has(toolName) && 'path' in args) {
    const rawPath = typeof args.path === 'string' ? normalizePathFilter(args.path) : ''
    delete args.path
    if (rawPath.length > 0) {
      pathFilter = rawPath
      if (typeof args.max_results === 'number' && args.max_results > 0) {
        originalMaxResults = args.max_results
        args.max_results = Math.max(args.max_results * 5, 100)
      }
    }
  }

  for (const field of ARRAY_OR_STRING_FIELDS) {
    if (field in args && typeof args[field] === 'string') {
      args[field] = parseJsonStringArray(args[field])
    }
  }

  if (args.use_regex === true) {
    for (const field of ARRAY_OR_STRING_FIELDS) {
      if (field in args && Array.isArray(args[field])) {
        args[field] = normalizeRegexArrayValue(args[field])
      }
    }
  }

  if (FQN_TOOLS.has(toolName)) {
    if (typeof args.function_fqn === 'string' && args.function_fqn.includes('::')) {
      args.function_fqn = args.function_fqn.replace(/::/g, '.')
    }
    if (typeof args.name === 'string') {
      const hasDoubleColon = args.name.includes('::')
      const hasDot = args.name.includes('.') && args.use_regex !== true
      if (hasDoubleColon || hasDot) {
        const normalizedFqn = args.name.replace(/::/g, '.')
        if (typeof args.function_fqn !== 'string' || args.function_fqn.trim() === '') {
          args.function_fqn = normalizedFqn
        }
        const shortName = normalizedFqn.split('.').pop()
        if (shortName) {
          args.name = shortName
        }
      }
    }
  }

  return {
    toolName,
    projectPath,
    forwardArgs: args,
    ...(pathFilter === undefined ? {} : { pathFilter }),
    ...(originalMaxResults === undefined ? {} : { originalMaxResults }),
  }
}

function extractItemFilePath(item: unknown): string {
  if (!isRecord(item)) return ''
  if (typeof item.file_path === 'string') return item.file_path
  if (isRecord(item.location) && typeof item.location.file_path === 'string') return item.location.file_path
  return ''
}

function matchesPathFilter(itemFilePath: string, pathFilter: string): boolean {
  const norm = itemFilePath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
  return norm === pathFilter || norm.startsWith(`${pathFilter}/`) || norm.includes(`/${pathFilter}/`)
}

function parseJsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(text)
    return isRecord(parsed) ? parsed : undefined
  } catch {
    return undefined
  }
}

function applyJsonUpdate(result: Record<string, unknown>, payload: Record<string, unknown>): Record<string, unknown> {
  const serialized = JSON.stringify(payload)
  const content: unknown[] = Array.isArray(result.content) ? result.content : []
  const first = content[0]
  const nextContent = isRecord(first)
    ? [{ ...first, type: 'text', text: serialized }, ...content.slice(1)]
    : [{ type: 'text', text: serialized }]
  return {
    ...result,
    content: nextContent,
    ...(isRecord(result.structuredContent) ? { structuredContent: payload } : {}),
  }
}

/**
 * Post-process a `yasamcp` tool result: apply `path` filtering, enrich missing-cache
 * errors with indexed subprojects, and attach dynamic-dispatch hints on empty graphs.
 *
 * @param prepared - Normalized call metadata produced by `prepareToolCall`.
 * @param rawResult - Raw MCP `result` payload returned by `yasamcp`.
 * @param listIndexed - Optional subproject cache lookup override (defaults to `findIndexedSubprojects`).
 * @returns Transformed MCP `result` payload.
 */
export function transformToolResult(
  prepared: PreparedToolCall,
  rawResult: Record<string, unknown>,
  listIndexed: (root: string) => string[] = findIndexedSubprojects,
): Record<string, unknown> {
  const content: unknown[] = Array.isArray(rawResult.content) ? rawResult.content : []
  const first = content[0]
  const firstText = isRecord(first) && typeof first.text === 'string' ? first.text : ''

  // Enrich missing project_config.json / uninitialized errors with already-indexed and recommended subprojects.
  if (
    prepared.projectPath
    && (firstText.includes('project_config.json') || firstText.includes('无分析结果') || firstText.includes('yasamcp init'))
  ) {
    const ready = listIndexed(prepared.projectPath)
    const recommended = existsSync(prepared.projectPath)
      ? inspectRepoScope(prepared.projectPath, 4000).recommended_subprojects.slice(0, 8)
      : []
    const hintParts: string[] = []
    if (ready.length > 0) {
      hintParts.push(`Ready indexed subprojects under this root: ${ready.join(', ')}. Pass one of these as project_path.`)
    }
    if (recommended.length > 0) {
      hintParts.push(`High-priority workspace subprojects: ${recommended.join(', ')} (initialize missing ones via yasa_audit_bootstrap or yasa_init_async with subproject_paths).`)
    }
    if (hintParts.length === 0) {
      hintParts.push('Call yasa_init_async(project_path=...) or yasa_audit_bootstrap first (use subproject_path / subproject_paths for monorepos).')
    }
    const hint = `\n[yasa-mcp hint] ${hintParts.join(' ')}`
    const nextContent = [{ ...(isRecord(first) ? first : {}), type: 'text', text: `${firstText}${hint}` }, ...content.slice(1)]
    return { ...rawResult, content: nextContent }
  }

  const jsonPayload = isRecord(rawResult.structuredContent)
    ? { ...rawResult.structuredContent }
    : parseJsonObject(firstText)

  if (!jsonPayload) return rawResult

  let modified = false
  const pathFilter = prepared.pathFilter

  if (pathFilter && Array.isArray(jsonPayload.results)) {
    const filtered = jsonPayload.results.filter(item => matchesPathFilter(extractItemFilePath(item), pathFilter))
    const limited = prepared.originalMaxResults !== undefined && prepared.originalMaxResults > 0
      ? filtered.slice(0, prepared.originalMaxResults)
      : filtered
    jsonPayload.results = limited
    jsonPayload.total_count = filtered.length
    jsonPayload.truncated = limited.length < filtered.length
    jsonPayload.path_filter = pathFilter
    modified = true
  }

  if (
    FQN_TOOLS.has(prepared.toolName)
    && Array.isArray(jsonPayload.results)
    && jsonPayload.results.length === 0
    && jsonPayload.hint === undefined
  ) {
    const hasExactAnchor = typeof prepared.forwardArgs.function_fqn === 'string' && prepared.forwardArgs.function_fqn.trim().length > 0
    jsonPayload.hint = hasExactAnchor
      ? 'No static edges found. In JS/TS or decorator/DI frameworks (Express/NestJS/event buses), use mcp__yasa__get_api_by_name, mcp__yasa__get_import_by_file, mcp__yasa__get_file_by_keyword, or grep to trace dynamic dispatch.'
      : 'No static edges matched without exact function_fqn. First call mcp__yasa__get_function(file_path=..., detail_level="summary") or mcp__yasa__search_symbol to grab exact function_fqn and line, then retry; for JS/TS decorator/DI dynamic dispatch also check mcp__yasa__get_api_by_name and mcp__yasa__get_file_by_keyword.'
    modified = true
  }

  return modified ? applyJsonUpdate(rawResult, jsonPayload) : rawResult
}

function resolveYasaHome(argv: readonly string[]): string {
  const idx = argv.indexOf('--yasa-home')
  const nextArg = idx >= 0 ? argv[idx + 1] : undefined
  if (typeof nextArg === 'string' && nextArg.trim()) {
    return resolve(nextArg.trim())
  }
  return resolve(process.env.YASA_HOME?.trim() || DEFAULT_YASA_HOME)
}

/**
 * Start the stdio JSON-RPC proxy over `yasamcp server -t stdio`.
 * @param argv - CLI arguments (`--yasa-home <dir>`).
 */
export function runProxyStdio(argv: readonly string[] = process.argv.slice(2)): void {
  const yasaHome = resolveYasaHome(argv)
  const yasamcpBin = join(yasaHome, 'yasamcp')

  const child = spawn(yasamcpBin, ['server', '-t', 'stdio', '-b', yasaHome], {
    stdio: ['pipe', 'pipe', 'inherit'],
  })

  const pendingMethods = new Map<string, { method: string; prepared?: PreparedToolCall }>()

  const clientRl = createInterface({ input: process.stdin, crlfDelay: Infinity })
  clientRl.on('line', (line) => {
    if (!line.trim()) return
    let msg: unknown
    try {
      msg = JSON.parse(line)
    } catch {
      child.stdin.write(`${line}\n`)
      return
    }
    if (!isRecord(msg) || typeof msg.method !== 'string') {
      child.stdin.write(`${line}\n`)
      return
    }

    const reqId = msg.id !== undefined ? JSON.stringify(msg.id) : undefined
    if (reqId !== undefined) {
      if (msg.method === 'tools/call' && isRecord(msg.params) && typeof msg.params.name === 'string') {
        const rawArgs = isRecord(msg.params.arguments) ? msg.params.arguments : {}
        const prepared = prepareToolCall(msg.params.name, rawArgs)
        pendingMethods.set(reqId, { method: 'tools/call', prepared })
        const forwarded = {
          ...msg,
          params: {
            ...msg.params,
            arguments: prepared.forwardArgs,
          },
        }
        child.stdin.write(`${JSON.stringify(forwarded)}\n`)
        return
      }
      pendingMethods.set(reqId, { method: msg.method })
    }
    child.stdin.write(`${line}\n`)
  })

  const serverRl = createInterface({ input: child.stdout, crlfDelay: Infinity })
  serverRl.on('line', (line) => {
    if (!line.trim()) return
    let msg: unknown
    try {
      msg = JSON.parse(line)
    } catch {
      process.stdout.write(`${line}\n`)
      return
    }
    if (!isRecord(msg) || msg.id === undefined) {
      process.stdout.write(`${line}\n`)
      return
    }

    const reqId = JSON.stringify(msg.id)
    const pending = pendingMethods.get(reqId)
    pendingMethods.delete(reqId)

    if (pending && isRecord(msg.result)) {
      if (pending.method === 'tools/list' && Array.isArray(msg.result.tools)) {
        const enhanced = {
          ...msg,
          result: {
            ...msg.result,
            tools: enhanceToolsList(msg.result.tools as ProxyToolSchema[]),
          },
        }
        process.stdout.write(`${JSON.stringify(enhanced)}\n`)
        return
      }
      if (pending.method === 'tools/call' && pending.prepared) {
        const transformed = {
          ...msg,
          result: transformToolResult(pending.prepared, msg.result),
        }
        process.stdout.write(`${JSON.stringify(transformed)}\n`)
        return
      }
    }
    process.stdout.write(`${line}\n`)
  })

  const shutdown = (): void => {
    if (!child.killed) child.kill('SIGTERM')
  }
  clientRl.on('close', () => {
    child.stdin.end()
    shutdown()
  })
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
  child.on('exit', (code) => {
    process.exit(code ?? 0)
  })
}
