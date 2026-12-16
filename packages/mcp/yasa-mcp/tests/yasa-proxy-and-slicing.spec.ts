import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import { createMcpToolDefinition } from '@deepseek-ai/dsh-mcp-client'
import SkillRegistry from '@deepseek-ai/dsh-skill'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as NativeToolExecutor from '@deepseek-ai/dsh-tool-executor-native'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import { executeToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm/types'
import { seedAuditLedgerCandidates } from '@deepseek-ai/dsh-audit-ledger'
import { describe, expect, it } from 'vitest'
import * as YasaMcpSkill from '../src/index.ts'
import {
  enhanceToolsList,
  findIndexedSubprojects,
  inspectRepoScope,
  prepareToolCall,
  resolveScopedProjectPath,
  runYasamcpPreTriageRadar,
  transformToolResult,
} from '../src/index.ts'

function firstText(res: { content?: unknown }): string {
  const arr = Array.isArray(res.content) ? res.content : []
  const first = arr[0] as { text?: string } | undefined
  return typeof first?.text === 'string' ? first.text : ''
}

describe('yasa-mcp repo slicing, proxy normalization, and scan seeding', () => {
  it('enforces slicing gate on oversized repos, reuses existing caches, and routes pure C/C++ to codeql', async () => {
    const ctx = new Context()
    const root = mkdtempSync(join(tmpdir(), 'dsh-yasa-scope-'))
    const signal = new AbortController().signal
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)
      await ctx.plugin(YasaMcpSkill)

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__yasa__search_symbol',
        rawName: 'search_symbol',
        description: 'Search symbols.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => ({ content: [{ type: 'text', text: '{}' }] }),
      }))

      // 1. Pure C/C++ subproject recommends CodeQL
      const cppDir = join(root, 'native-c')
      mkdirSync(cppDir, { recursive: true })
      writeFileSync(join(cppDir, 'main.c'), 'int main(void) { return 0; }\n')
      const cppRes = await executeToolFixture(ctx, {
        name: 'yasa_init_async',
        callId: brandString<ToolCallId>('c1'),
        arguments: { project_path: root, subproject_path: 'native-c' },
        signal,
      })
      const cppJson = JSON.parse((cppRes.content[0] as { text: string }).text) as { status: string }
      expect(cppJson.status).toBe('recommend_codeql')

      // 2. Ready .yasa cache is reused without spawning yasamcp
      const readyDir = join(root, 'packages', 'cli')
      mkdirSync(join(readyDir, '.yasa', 'yasamcp'), { recursive: true })
      writeFileSync(join(readyDir, 'package.json'), '{"name":"cli"}')
      writeFileSync(join(readyDir, 'index.ts'), 'export const x = 1\n')
      writeFileSync(join(readyDir, '.yasa', 'yasamcp', 'project_config.json'), '{"version":"1.0.0"}')

      const reuseRes = await executeToolFixture(ctx, {
        name: 'yasa_init_async',
        callId: brandString<ToolCallId>('c2'),
        arguments: { project_path: root, subproject_path: 'packages/cli' },
        signal,
      })
      const reuseJson = JSON.parse((reuseRes.content[0] as { text: string }).text) as { status: string; reused: boolean }
      expect(reuseJson.status).toBe('completed')
      expect(reuseJson.reused).toBe(true)

      // 3. Large monorepo triggers needs_slicing with recommended & indexed subprojects (including depth-3 @scope/*)
      const scopedRunner = join(root, 'packages', '@n8n', 'task-runner')
      mkdirSync(join(scopedRunner, '.yasa', 'yasamcp'), { recursive: true })
      writeFileSync(join(scopedRunner, 'package.json'), '{"name":"@n8n/task-runner"}')
      writeFileSync(join(scopedRunner, 'runner.ts'), 'export const run = () => {}\n')
      writeFileSync(join(scopedRunner, '.yasa', 'yasamcp', 'project_config.json'), '{"version":"1.0.0"}')
      writeFileSync(join(root, 'pnpm-workspace.yaml'), 'packages:\n  - "packages/*"\n  - "packages/@n8n/*"\n')

      const docsDir = join(root, 'packages', 'docs')
      mkdirSync(docsDir, { recursive: true })
      writeFileSync(join(docsDir, 'package.json'), '{"name":"docs"}')
      for (let i = 0; i < 6; i++) {
        writeFileSync(join(docsDir, `file${i}.ts`), `export const v${i} = ${i}\n`)
      }
      const sliceRes = await executeToolFixture(ctx, {
        name: 'yasa_init_async',
        callId: brandString<ToolCallId>('c3'),
        arguments: { project_path: root, max_files: 3 },
        signal,
      })
      const sliceJson = JSON.parse((sliceRes.content[0] as { text: string }).text) as {
        status: string
        recommended_subprojects: string[]
        indexed_subprojects: string[]
      }
      expect(sliceJson.status).toBe('needs_slicing')
      expect(sliceJson.recommended_subprojects).toContain('packages/@n8n/task-runner')
      expect(sliceJson.indexed_subprojects).toContain(readyDir)
      expect(sliceJson.indexed_subprojects).toContain(scopedRunner)
      expect(findIndexedSubprojects(root)).toContain(scopedRunner)

      // Batch subproject_paths reuses ready indexes and skips pure C/C++ packages
      const batchReuse = await executeToolFixture(ctx, {
        name: 'yasa_init_async',
        callId: brandString<ToolCallId>('c4'),
        arguments: { project_path: root, subproject_paths: ['packages/cli', 'packages/@n8n/task-runner', 'native-c'] },
        signal,
      })
      const batchJson = JSON.parse((batchReuse.content[0] as { text: string }).text) as {
        status: string
        reused_subprojects: string[]
        skipped_cpp_subprojects: string[]
      }
      expect(batchJson.status).toBe('completed')
      expect(batchJson.reused_subprojects).toEqual([readyDir, scopedRunner])
      expect(batchJson.skipped_cpp_subprojects).toEqual([cppDir])

      // Path escape in subproject_path is rejected
      expect(() => resolveScopedProjectPath(root, '../outside')).toThrow()
      expect(inspectRepoScope(root).yasa_file_count).toBeGreaterThanOrEqual(7)
    } finally {
      await ctx.fiber.dispose()
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('normalizes proxy schemas, regex arrays, FQN delimiters, path filters, and missing-cache hints', () => {
    const enhanced = enhanceToolsList([
      {
        name: 'get_file_by_keyword',
        description: 'Search files.',
        inputSchema: { type: 'object', properties: { keyword: { type: 'string' } }, required: ['project_path'] },
      },
      {
        name: 'get_call_graph',
        description: 'Trace graph.',
        inputSchema: { type: 'object', properties: { name: { type: 'string' } }, required: ['project_path'] },
      },
    ])
    expect(enhanced[0]?.inputSchema?.properties?.path).toBeDefined()
    expect(enhanced[1]?.description).toContain('::')

    // Strip detail_level on get_class_by_name + join regex array
    const clsCall = prepareToolCall('get_class_by_name', {
      project_path: '/repo',
      name: ['FooService', 'BarController'],
      use_regex: true,
      detail_level: 'full',
    })
    expect(clsCall.forwardArgs.detail_level).toBeUndefined()
    expect(clsCall.forwardArgs.name).toBe('(?:FooService)|(?:BarController)')

    // Normalize :: FQN and Class.method passed in `name`
    const cgCall = prepareToolCall('get_call_graph', {
      project_path: '/repo',
      name: 'demo::Controller::run',
    })
    expect(cgCall.forwardArgs.name).toBe('run')
    expect(cgCall.forwardArgs.function_fqn).toBe('demo.Controller.run')

    // Extract path filter (trimming stray backticks), parse JSON-stringified arrays, and post-filter results
    const kwCall = prepareToolCall('get_file_by_keyword', {
      project_path: '/repo',
      keyword: '["execSync", "spawnSync"]',
      use_regex: true,
      path: '`./packages/cli/src/`',
      max_results: 2,
    })
    expect(kwCall.forwardArgs.path).toBeUndefined()
    expect(kwCall.forwardArgs.keyword).toBe('(?:execSync)|(?:spawnSync)')
    expect(kwCall.forwardArgs.max_results).toBe(100)
    expect(kwCall.pathFilter).toBe('packages/cli/src')

    const filteredRes = transformToolResult(kwCall, {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            total_count: 3,
            results: [
              { file_path: 'packages/cli/src/a.ts' },
              { file_path: 'packages/editor-ui/src/b.ts' },
              { file_path: 'packages/cli/src/c.ts' },
            ],
          }),
        },
      ],
    })
    const filteredJson = JSON.parse(firstText(filteredRes)) as {
      total_count: number
      results: Array<{ file_path: string }>
    }
    expect(filteredJson.total_count).toBe(2)
    expect(filteredJson.results.map(r => r.file_path)).toEqual(['packages/cli/src/a.ts', 'packages/cli/src/c.ts'])

    // Missing cache error enrichment lists ready subprojects
    const missingRes = transformToolResult(
      prepareToolCall('search_symbol', { project_path: '/repo', search: 'foo' }),
      {
        isError: true,
        content: [{ type: 'text', text: '分析数据不完整：缺少 project_config.json' }],
      },
      () => ['/repo/packages/cli', '/repo/packages/core'],
    )
    expect(firstText(missingRes)).toContain('/repo/packages/cli')

    // Empty call graph returns FQN/dynamic-dispatch guidance depending on supplied anchor
    const emptyCgRes = transformToolResult(cgCall, {
      content: [{ type: 'text', text: JSON.stringify({ total_count: 0, results: [] }) }],
    })
    const emptyCgJson = JSON.parse(firstText(emptyCgRes)) as { hint: string }
    expect(emptyCgJson.hint).toContain('get_api_by_name')

    const unanchoredCgRes = transformToolResult(
      prepareToolCall('get_call_graph', { project_path: '/repo', name: 'run' }),
      { content: [{ type: 'text', text: JSON.stringify({ total_count: 0, results: [] }) }] },
    )
    const unanchoredCgJson = JSON.parse(firstText(unanchoredCgRes)) as { hint: string }
    expect(unanchoredCgJson.hint).toContain('get_function')
  })

  it('runs pure-yasamcp pre-triage radar (sinks, callers, callgraph, auth surfaces) and seeds audit_ledger', async () => {
    const root = mkdtempSync(join(tmpdir(), 'dsh-yasa-radar-'))
    const subDir = join(root, 'packages', 'task-runner')
    try {
      mkdirSync(join(subDir, 'src'), { recursive: true })
      const recordedCalls: string[] = []
      const stubCaller = {
        async callTool(name: string, args: Record<string, unknown>) {
          recordedCalls.push(name)
          const kw = Array.isArray(args.keyword)
            ? args.keyword.join('|')
            : (typeof args.keyword === 'string' ? args.keyword : '')
          if (name === 'get_file_by_keyword' && kw.includes('runInContext')) {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  results: [
                    {
                      file_path: 'src/__tests__/ignored.test.ts',
                      matches: [{ line: 10, content: 'vm.runInContext(code, ctx)' }],
                    },
                    {
                      file_path: 'src/js-runner.ts',
                      matches: [{ line: 42, content: 'return vm.runInContext(wrappedCode, context)' }],
                    },
                  ],
                }),
              }],
            }
          }
          if (name === 'get_file_by_keyword' && kw.includes('@SkipAuth')) {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  results: [
                    {
                      file_path: 'src/invite.controller.ts',
                      matches: [{ line: 18, content: '@SkipAuth() async acceptInvite()' }],
                    },
                  ],
                }),
              }],
            }
          }
          if (name === 'get_function') {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  results: [
                    {
                      name: 'executeCode',
                      function_fqn: 'JsTaskRunner.executeCode',
                      function_signature: 'executeCode(code: string, ctx: Record<string, unknown>)',
                      location: { start_line: 30, end_line: 60 },
                    },
                  ],
                }),
              }],
            }
          }
          if (name === 'get_reference_by_function') {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  results: [
                    {
                      call_site: { file_path: 'src/broker.ts', line: 15, content: 'await runner.executeCode(msg.code, hostCtx)' },
                      caller: { function_fqn: 'TaskBroker.dispatchTask' },
                    },
                  ],
                }),
              }],
            }
          }
          if (name === 'get_call_graph') {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  results: [
                    {
                      name: 'executeCode',
                      callees: [{ function_fqn: 'vm.runInContext' }],
                    },
                  ],
                }),
              }],
            }
          }
          return { content: [{ type: 'text', text: JSON.stringify({ results: [] }) }] }
        },
      }

      const radar = await runYasamcpPreTriageRadar(stubCaller, {
        targetDirs: [subDir],
        ledgerRoot: root,
        language: 'typescript',
      })
      expect(radar.stats.sink_hits).toBe(1)
      expect(radar.stats.callers_resolved).toBe(1)
      expect(radar.stats.callgraphs_resolved).toBe(1)
      expect(radar.stats.auth_files).toBe(1)
      expect(radar.candidates).toHaveLength(2)

      const vmFinding = radar.candidates.find(c => c.rule_id === 'yasamcp.js.sandbox-vm-eval')
      expect(vmFinding?.severity).toBe('High')
      expect(vmFinding?.sink_file).toBe('packages/task-runner/src/js-runner.ts')
      expect(vmFinding?.sink_line).toBe(42)
      expect(vmFinding?.entry_file).toBe('packages/task-runner/src/broker.ts')
      expect(vmFinding?.entry_line).toBe(15)
      expect(vmFinding?.parameter_chain?.join('\n')).toContain('TaskBroker.dispatchTask')
      expect(vmFinding?.parameter_chain?.join('\n')).toContain('vm.runInContext')

      const seeded = await seedAuditLedgerCandidates(root, 'run-radar-seed', radar.candidates)
      expect(seeded.added).toBe(2)
      expect(recordedCalls).not.toContain('yasa_scan_rules')
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
