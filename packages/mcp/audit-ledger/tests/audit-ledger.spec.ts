import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Context } from '@deepseek-ai/cordis'
import SkillRegistry from '@deepseek-ai/dsh-skill'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as NativeToolExecutor from '@deepseek-ai/dsh-tool-executor-native'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import { executeToolFixture, defineContentToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm/types'
import { describe, expect, it } from 'vitest'
import * as AuditLedgerPlugin from '../src/index.ts'
import { retainAuditLedgerSuite } from '../src/index.ts'

/** Extract and parse JSON from the first text block of a tool fixture result. */
function parseFirstText(content: ReadonlyArray<{ type: string; text?: string }>): Record<string, unknown> {
  const block = content[0]
  if (block === undefined || block.type !== 'text' || typeof block.text !== 'string') {
    throw new Error(`Expected first content block to be text, got ${block?.type ?? 'undefined'}`)
  }
  const parsed: unknown = JSON.parse(block.text)
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Expected JSON object payload')
  }
  return Object.fromEntries(Object.entries(parsed))
}

describe('shared audit-ledger lifecycle and triage flow', () => {
  it('reference-counts shared tools across backends and persists concurrent claims/exports', async () => {
    const ctx = new Context()
    const proj = mkdtempSync(join(tmpdir(), 'dsh-ledger-'))
    const signal = new AbortController().signal
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)

      const releaseYasa = retainAuditLedgerSuite(ctx, 'yasa')
      const releaseCodeql = retainAuditLedgerSuite(ctx, 'codeql')
      expect((await ctx.skills.list()).map(s => s.name)).toEqual(['large-repo-audit'])

      // Releasing one holder preserves shared tools & skill
      releaseYasa()
      expect(ctx.tools.get('audit_ledger_init')).toBeDefined()
      expect((await ctx.skills.list()).map(s => s.name)).toEqual(['large-repo-audit'])

      // Run init -> add (noise + dedup) -> claim -> update -> export
      const initRes = await executeToolFixture(ctx, {
        name: 'audit_ledger_init',
        callId: brandString<ToolCallId>('c1'),
        arguments: { project_path: proj, run_id: 'r1', scope_note: 'core/rpc' },
        signal,
      })
      expect(initRes.isError).toBe(false)

      const addRes = await executeToolFixture(ctx, {
        name: 'audit_ledger_add',
        callId: brandString<ToolCallId>('c2'),
        arguments: {
          project_path: proj,
          run_id: 'r1',
          candidates: [
            { source_engine: 'codeql', rule_id: 'cpp/cmd', sink_file: 'src/rpc.c', sink_line: 42, summary: 'system(cmd)' },
            { source_engine: 'codeql', rule_id: 'cpp/cmd', sink_file: 'src/rpc.c', sink_line: 42, summary: 'dup' },
            { source_engine: 'codeql', rule_id: 'cpp/cmd', sink_file: 'tests/test_rpc.c', sink_line: 10, summary: 'noise' },
          ],
        },
        signal,
      })
      const addData = parseFirstText(addRes.content)
      expect(addData.added).toBe(1)
      expect(addData.skipped_duplicates).toBe(1)
      expect(addData.skipped_noise).toBe(1)

      const claimRes = await executeToolFixture(ctx, {
        name: 'audit_ledger_claim',
        callId: brandString<ToolCallId>('c3'),
        arguments: { project_path: proj, run_id: 'r1', worker_id: 'w1', batch_size: 2 },
        signal,
      })
      const claimData = parseFirstText(claimRes.content) as { claimed: Array<{ id: string }> }
      expect(claimData.claimed).toHaveLength(1)
      expect(claimData.claimed[0]?.id).toBe('VULN-0001')

      const staticVerifyRes = await executeToolFixture(ctx, {
        name: 'audit_ledger_update',
        callId: brandString<ToolCallId>('c4'),
        arguments: {
          project_path: proj,
          run_id: 'r1',
          candidate_id: 'VULN-0001',
          status: 'verified',
          poc_status: 'static-only',
          confidence: 0.9,
          root_cause: 'Unsanitized RPC arg passed to system().',
        },
        signal,
      })
      const staticVerifyData = parseFirstText(staticVerifyRes.content) as {
        candidate: { status: string }
        status_adjusted?: string
      }
      expect(staticVerifyData.candidate.status).toBe('confirmed_static')
      expect(staticVerifyData.status_adjusted).toContain('confirmed_static')

      const exportRes = await executeToolFixture(ctx, {
        name: 'audit_ledger_export',
        callId: brandString<ToolCallId>('c5'),
        arguments: { project_path: proj, run_id: 'r1' },
        signal,
      })
      const exportData = parseFirstText(exportRes.content) as {
        counts: { confirmed_static: number; verified: number }
        report_preview: string
      }
      expect(exportData.counts.confirmed_static).toBe(1)
      expect(exportData.counts.verified).toBe(0)
      expect(exportData.report_preview).toContain('VULN-0001')
      expect(exportData.report_preview).toContain('静态已确证')

      const execVerifyRes = await executeToolFixture(ctx, {
        name: 'audit_ledger_update',
        callId: brandString<ToolCallId>('c6'),
        arguments: {
          project_path: proj,
          run_id: 'r1',
          candidate_id: 'VULN-0001',
          status: 'verified',
          poc_status: 'executed',
          poc: 'curl http://127.0.0.1:8080/exec?cmd=id',
        },
        signal,
      })
      const execVerifyData = parseFirstText(execVerifyRes.content) as {
        candidate: { status: string }
        status_adjusted?: string
      }
      expect(execVerifyData.candidate.status).toBe('verified')
      expect(execVerifyData.status_adjusted).toBeUndefined()

      // Releasing last holder cleans up tools & skill
      releaseCodeql()
      expect(ctx.tools.get('audit_ledger_init')).toBeUndefined()
      expect(await ctx.skills.list()).toEqual([])

      // Standalone Cordis plugin mounting works for baseline ablation runs
      await ctx.plugin(AuditLedgerPlugin)
      expect(ctx.tools.get('audit_ledger_init')).toBeDefined()
      expect((await ctx.skills.list()).map(s => s.name)).toEqual(['large-repo-audit'])
    } finally {
      await ctx.fiber.dispose()
      rmSync(proj, { recursive: true, force: true })
    }
  })

  it('enforces audit bash search guardrails, duplicate-init warning, and 16-read convergence checkpoint', async () => {
    const ctx = new Context()
    const proj = mkdtempSync(join(tmpdir(), 'dsh-ledger-guard-'))
    const signal = new AbortController().signal
    try {
      await ctx.plugin(SystemPrompt)
      await ctx.plugin(ToolRuntime)
      await ctx.plugin(NativeToolExecutor)
      await ctx.plugin(SkillRegistry)

      ctx.tools.register(defineContentToolFixture({
        name: 'bash',
        description: 'Run shell command.',
        parameters: { command: { type: 'string', required: true } },
        execute: async args => [{ type: 'text', text: `ran:${args.command}` }],
      }))
      ctx.tools.register(defineContentToolFixture({
        name: 'read',
        description: 'Read file.',
        parameters: { file_path: { type: 'string', required: true } },
        execute: async args => [{ type: 'text', text: `read:${args.file_path}` }],
      }))

      await ctx.plugin(AuditLedgerPlugin)

      const init1 = await executeToolFixture(ctx, {
        name: 'audit_ledger_init',
        callId: brandString<ToolCallId>('g-init-1'),
        arguments: { project_path: proj, run_id: 'r-guard', scope_note: 'initial scope' },
        signal,
      })
      expect(parseFirstText(init1.content).already_initialized).toBe(false)

      const init2 = await executeToolFixture(ctx, {
        name: 'audit_ledger_init',
        callId: brandString<ToolCallId>('g-init-2'),
        arguments: { project_path: proj, run_id: 'r-guard', scope_note: 'worker overwrite' },
        signal,
      })
      const init2Data = parseFirstText(init2.content)
      expect(init2Data.already_initialized).toBe(true)
      expect(init2Data.existing_scope_note).toBe('initial scope')

      const deniedBash = await executeToolFixture(ctx, {
        name: 'bash',
        callId: brandString<ToolCallId>('g-bash-1'),
        arguments: { command: 'cd src/mongo && grep -rn parseProxyProtocolHeader .' },
        signal,
      })
      expect(deniedBash.isError).toBe(true)

      const allowedBash = await executeToolFixture(ctx, {
        name: 'bash',
        callId: brandString<ToolCallId>('g-bash-2'),
        arguments: { command: 'g++ -fsanitize=address repro.cpp -o repro && ./repro' },
        signal,
      })
      expect(allowedBash.isError).toBe(false)

      for (let i = 1; i <= 15; i += 1) {
        const res = await executeToolFixture(ctx, {
          name: 'read',
          callId: brandString<ToolCallId>(`g-read-${i}`),
          arguments: { file_path: `file_${i}.cpp` },
          signal,
        })
        expect(res.isError).toBe(false)
      }

      const checkpointRes = await executeToolFixture(ctx, {
        name: 'read',
        callId: brandString<ToolCallId>('g-read-16'),
        arguments: { file_path: 'file_16.cpp' },
        signal,
      })
      expect(checkpointRes.isError).toBe(true)
      expect((checkpointRes.content[0] as { text?: string }).text).toContain('Convergence checkpoint')

      await executeToolFixture(ctx, {
        name: 'audit_ledger_add',
        callId: brandString<ToolCallId>('g-add-1'),
        arguments: {
          project_path: proj,
          run_id: 'r-guard',
          candidates: [{ sink_file: 'src/a.cpp', sink_line: 10, summary: 'checked' }],
        },
        signal,
      })
      const afterWrite = await executeToolFixture(ctx, {
        name: 'read',
        callId: brandString<ToolCallId>('g-read-17'),
        arguments: { file_path: 'file_17.cpp' },
        signal,
      })
      expect(afterWrite.isError).toBe(false)
    } finally {
      await ctx.fiber.dispose()
      rmSync(proj, { recursive: true, force: true })
    }
  })
})
