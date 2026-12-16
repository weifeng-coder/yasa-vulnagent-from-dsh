import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm/types'
import { createMcpToolDefinition } from '@deepseek-ai/dsh-mcp-client'
import SkillRegistry from '@deepseek-ai/dsh-skill'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as NativeToolExecutor from '@deepseek-ai/dsh-tool-executor-native'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import { executeToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { describe, expect, it } from 'vitest'
import * as CodeqlMcpSkill from '../src/index.ts'

describe('codeql-mcp dynamic skill registration and audit bootstrap', () => {
  it('registers codeql-mcp skill and bootstrap tools only while mcp__codeql__* tools are active', async () => {
    const ctx = new Context()
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)
      await ctx.plugin(CodeqlMcpSkill)

      expect(await ctx.skills.list()).toEqual([])

      const disposeTool = ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_scan',
        rawName: 'codeql_scan',
        description: 'Run CodeQL scan.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => ({ content: [{ type: 'text', text: '{}' }] }),
      }))

      const activeSkills = await ctx.skills.list()
      expect(activeSkills.map(skill => skill.name)).toEqual(['codeql-mcp', 'large-repo-audit'])
      expect(ctx.tools.get('codeql_audit_bootstrap')).toBeDefined()
      expect(ctx.tools.get('codeql_bootstrap_status')).toBeDefined()
      expect(ctx.tools.get('audit_ledger_init')).toBeDefined()
      const loaded = await ctx.skills.get('codeql-mcp')
      expect(loaded?.content).toContain('codeql_audit_bootstrap')

      disposeTool()
      expect(await ctx.skills.list()).toEqual([])
      expect(ctx.tools.get('codeql_audit_bootstrap')).toBeUndefined()
      expect(ctx.tools.get('audit_ledger_init')).toBeUndefined()
      expect(await ctx.skills.get('codeql-mcp')).toBeUndefined()
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('auto-slices oversized C++ repos, invokes scan + taint presets with bounds_assert barrier, and seeds audit_ledger', async () => {
    const ctx = new Context()
    const root = mkdtempSync(join(tmpdir(), 'dsh-codeql-boot-'))
    const signal = new AbortController().signal
    const recordedBarriers: string[] = []
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)
      await ctx.plugin(CodeqlMcpSkill)

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_init_db',
        rawName: 'codeql_init_db',
        description: 'Init DB.',
        inputSchema: { type: 'object', properties: {} },
        call: async (args) => {
          const sub = typeof args.subproject_path === 'string' ? args.subproject_path : ''
          if (!sub) {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  status: 'needs_slicing',
                  recommended_subprojects: ['src/mongo/transport', 'src/mongo/bson'],
                }),
              }],
            }
          }
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({
                status: 'ready',
                build_mode: 'none',
                subproject_path: sub,
              }),
            }],
          }
        },
      }))

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_scan',
        rawName: 'codeql_scan',
        description: 'Scan DB.',
        inputSchema: { type: 'object', properties: {} },
        call: async (args) => {
          const results = args.subproject_path === 'src/mongo/transport'
            ? [{
              rule_id: 'cpp/overrun-write',
              level: 'error',
              cwe: ['CWE-119'],
              message: 'Unbounded memcpy from header length',
              locations: [{ file: 'proxy_protocol_header_parser.cpp', start_line: 177 }],
              code_flows: [[
                { step: 1, file: 'proxy_protocol_header_parser.cpp', line: 120, message: 'read header len' },
                { step: 2, file: 'proxy_protocol_header_parser.cpp', line: 177, message: 'memcpy size' },
              ]],
            }]
            : []
          return {
            content: [{
              type: 'text',
              text: JSON.stringify({ status: 'ok', results }),
            }],
          }
        },
      }))

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_taint_path',
        rawName: 'codeql_taint_path',
        description: 'Taint path.',
        inputSchema: { type: 'object', properties: {} },
        call: async (args) => {
          if (typeof args.barrier_preset === 'string') {
            recordedBarriers.push(args.barrier_preset)
          }
          if (args.subproject_path === 'src/mongo/bson' && args.source_preset === 'rpc_bson' && args.sink_preset === 'memory') {
            return {
              content: [{
                type: 'text',
                text: JSON.stringify({
                  status: 'ok',
                  results: [{
                    message: 'Taint from bson validate to memcpy',
                    sink_location: { file: 'bson_validate.cpp', line: 340 },
                    hops: [[
                      { step: 1, file: 'bson_validate.cpp', line: 290, message: 'parse size' },
                      { step: 2, file: 'bson_validate.cpp', line: 340, message: 'memcpy arg' },
                    ]],
                  }],
                }),
              }],
            }
          }
          return { content: [{ type: 'text', text: JSON.stringify({ status: 'ok', results: [] }) }] }
        },
      }))

      const bootRes = await executeToolFixture(ctx, {
        name: 'codeql_audit_bootstrap',
        callId: brandString<ToolCallId>('cql-boot-1'),
        arguments: {
          project_path: root,
          run_id: 'run-cql-boot',
          max_subprojects: 2,
          wait_seconds: 15,
        },
        signal,
      })
      const bootJson = JSON.parse((bootRes.content[0] as { text: string }).text) as {
        status: string
        subprojects: Array<{ subproject_path: string; build_mode?: string; scan_count: number; taint_count: number }>
        total_candidates_found: number
        seeded_to_ledger?: { added: number }
      }
      expect(bootJson.status).toBe('completed')
      expect(bootJson.subprojects.map(s => s.subproject_path)).toEqual(['src/mongo/transport', 'src/mongo/bson'])
      expect(bootJson.total_candidates_found).toBe(2)
      expect(bootJson.seeded_to_ledger?.added).toBe(2)
      expect(recordedBarriers).toContain('bounds_assert')

      const ledgerPath = join(root, '.audit-runs', 'run-cql-boot', 'ledger.json')
      expect(existsSync(ledgerPath)).toBe(true)
      const ledger = JSON.parse(readFileSync(ledgerPath, 'utf8')) as {
        candidates: Array<{ sink_file: string; sink_line: number; parameter_chain: string[] }>
      }
      expect(ledger.candidates.map(c => c.sink_file)).toEqual([
        'src/mongo/transport/proxy_protocol_header_parser.cpp',
        'src/mongo/bson/bson_validate.cpp',
      ])
      expect(ledger.candidates[0]?.parameter_chain.length).toBe(2)
    } finally {
      await ctx.fiber.dispose()
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('unwraps FastMCP structuredContent.result wrappers across init_db running -> job_status -> scan', async () => {
    const ctx = new Context()
    const root = mkdtempSync(join(tmpdir(), 'dsh-codeql-fastmcp-'))
    const signal = new AbortController().signal
    const fastmcpWrap = (payload: Record<string, unknown>) => {
      const json = JSON.stringify(payload)
      return {
        content: [{ type: 'text', text: json }],
        structuredContent: { result: json },
      }
    }
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)
      await ctx.plugin(CodeqlMcpSkill)

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_init_db',
        rawName: 'codeql_init_db',
        description: 'Init DB.',
        inputSchema: { type: 'object', properties: {} },
        call: async args => fastmcpWrap({
          status: 'running',
          job_id: 'init_db-fastmcp-1',
          subproject_path: args.subproject_path,
        }),
      }))

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_job_status',
        rawName: 'codeql_job_status',
        description: 'Job status.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => fastmcpWrap({
          status: 'ready',
          build_mode: 'none',
          subproject_path: 'src/mongo/rpc',
        }),
      }))

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_scan',
        rawName: 'codeql_scan',
        description: 'Scan DB.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => fastmcpWrap({
          status: 'ok',
          results: [{
            rule_id: 'cpp/integer-overflow',
            level: 'warning',
            cwe: ['CWE-190'],
            message: 'Potential overflow before allocation',
            locations: [{ file: 'message.cpp', start_line: 88 }],
          }],
        }),
      }))

      const bootRes = await executeToolFixture(ctx, {
        name: 'codeql_audit_bootstrap',
        callId: brandString<ToolCallId>('cql-boot-fastmcp'),
        arguments: {
          project_path: root,
          run_id: 'run-cql-fastmcp',
          subproject_paths: ['src/mongo/rpc'],
          run_taint_presets: false,
          wait_seconds: 15,
        },
        signal,
      })
      const bootJson = JSON.parse((bootRes.content[0] as { text: string }).text) as {
        status: string
        subprojects: Array<{
          subproject_path: string
          db_status: string
          build_mode?: string
          scan_status?: string
          scan_count: number
          taint_count: number
        }>
        total_candidates_found: number
        seeded_to_ledger?: { added: number }
      }
      expect(bootJson.status).toBe('completed')
      expect(bootJson.subprojects).toEqual([{
        subproject_path: 'src/mongo/rpc',
        db_status: 'ready',
        build_mode: 'none',
        scan_status: 'ok',
        scan_count: 1,
        taint_count: 0,
      }])
      expect(bootJson.total_candidates_found).toBe(1)
      expect(bootJson.seeded_to_ledger?.added).toBe(1)
    } finally {
      await ctx.fiber.dispose()
      rmSync(root, { recursive: true, force: true })
    }
  }, 15_000)

  it('surfaces scan_error and taint_errors in outcomes instead of silently claiming zero findings', async () => {
    const ctx = new Context()
    const root = mkdtempSync(join(tmpdir(), 'dsh-codeql-err-'))
    const signal = new AbortController().signal
    let recordedSuite = ''
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)
      await ctx.plugin(CodeqlMcpSkill)

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_init_db',
        rawName: 'codeql_init_db',
        description: 'Init DB.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => ({
          content: [{ type: 'text', text: JSON.stringify({ status: 'ready', build_mode: 'none' }) }],
        }),
      }))

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_scan',
        rawName: 'codeql_scan',
        description: 'Scan DB.',
        inputSchema: { type: 'object', properties: {} },
        call: async (args) => {
          recordedSuite = typeof args.suite === 'string' ? args.suite : ''
          return {
            content: [{ type: 'text', text: JSON.stringify({ status: 'error', error: 'CodeQL is out of memory' }) }],
          }
        },
      }))

      ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__codeql__codeql_taint_path',
        rawName: 'codeql_taint_path',
        description: 'Taint path.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => ({
          content: [{ type: 'text', text: JSON.stringify({ status: 'error', error: 'taint failed' }) }],
        }),
      }))

      const bootRes = await executeToolFixture(ctx, {
        name: 'codeql_audit_bootstrap',
        callId: brandString<ToolCallId>('cql-boot-err'),
        arguments: {
          project_path: root,
          subproject_paths: ['src/mongo/transport'],
          wait_seconds: 15,
        },
        signal,
      })
      const bootJson = JSON.parse((bootRes.content[0] as { text: string }).text) as {
        status: string
        subprojects: Array<{
          subproject_path: string
          db_status: string
          scan_status?: string
          scan_error?: string
          taint_errors?: string[]
        }>
      }
      expect(recordedSuite).toBe('code-scanning')
      expect(bootJson.status).toBe('completed')
      expect(bootJson.subprojects[0]).toMatchObject({
        subproject_path: 'src/mongo/transport',
        db_status: 'ready',
        scan_status: 'error',
        scan_error: 'CodeQL is out of memory',
      })
      expect(bootJson.subprojects[0]?.taint_errors?.length).toBe(3)
    } finally {
      await ctx.fiber.dispose()
      rmSync(root, { recursive: true, force: true })
    }
  })
})
