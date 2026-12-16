import { Context } from '@deepseek-ai/cordis'
import { createMcpToolDefinition } from '@deepseek-ai/dsh-mcp-client'
import SkillRegistry from '@deepseek-ai/dsh-skill'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as NativeToolExecutor from '@deepseek-ai/dsh-tool-executor-native'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import { describe, expect, it } from 'vitest'
import * as YasaMcpSkill from '../src/index.ts'

describe('yasa-mcp dynamic skill registration', () => {
  it('registers yasa-mcp skill only while mcp__yasa__* tools are active', async () => {
    const ctx = new Context()
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)
      await ctx.plugin(YasaMcpSkill)

      expect(await ctx.skills.list()).toEqual([])

      const disposeTool = ctx.tools.register(createMcpToolDefinition(ctx, {
        name: 'mcp__yasa__search_symbol',
        rawName: 'search_symbol',
        description: 'Search symbols.',
        inputSchema: { type: 'object', properties: {} },
        call: async () => ({ content: [{ type: 'text', text: '{}' }] }),
      }))

      const activeSkills = await ctx.skills.list()
      expect(activeSkills.map(skill => skill.name)).toEqual(['large-repo-audit', 'yasa-mcp'])
      expect(ctx.tools.get('yasa_init_async')).toBeDefined()
      expect(ctx.tools.get('yasa_audit_bootstrap')).toBeDefined()
      expect(ctx.tools.get('yasa_scan_rules')).toBeUndefined()
      expect(ctx.tools.get('audit_ledger_init')).toBeDefined()
      const loaded = await ctx.skills.get('yasa-mcp')
      expect(loaded?.content).toContain('mcp__yasa__search_symbol')

      disposeTool()
      expect(await ctx.skills.list()).toEqual([])
      expect(ctx.tools.get('yasa_init_async')).toBeUndefined()
      expect(ctx.tools.get('audit_ledger_init')).toBeUndefined()
      expect(await ctx.skills.get('yasa-mcp')).toBeUndefined()
    } finally {
      await ctx.fiber.dispose()
    }
  })
})
