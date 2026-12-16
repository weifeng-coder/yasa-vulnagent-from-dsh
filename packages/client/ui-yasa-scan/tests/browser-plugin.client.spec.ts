/**
 * ui-yasa-scan plugin halves: the browser entry's slot registrations over the
 * real SlotRegistry (with fiber teardown proving removal), and the injected
 * scan flow calling the Workspace, Session, and navigation services.
 */
import { createSnapshotStore } from '@deepseek-ai/dsh-client-store'
import { Context } from '@deepseek-ai/cordis'
import { describe, expect, it } from 'vitest'
import { SlotRegistry } from '@deepseek-ai/dsh-client-ui-renderer/client'
import { stubConfigForm } from '@deepseek-ai/dsh-client-test-runtime'
import { apply as applyLocale, inject as localeInject } from '@deepseek-ai/dsh-client-locale/client'
import { apply, inject } from '../src/client/index.ts'
import type { ScanHeroActions } from '../src/client/ScanHeroEntry.tsx'
import type { ScanPageActions } from '../src/client/YasaScanPage.tsx'
import { en, NS, zh } from '../src/client/locales.ts'
import { apply as applyNode } from '../src/index.ts'

/** Calls the stubbed services received, in order. */
const calls: string[] = []

/** Boot the browser half over a slot tree that declares its three positions. */
async function bench() {
  calls.length = 0
  const ctx = new Context()
  await ctx.plugin(SlotRegistry).await()
  ctx.slots.register({
    name: 'root',
    children: {
      'main': { kind: 'keyed', scope: 'root' },
      'sidebar.panellist': { kind: 'list', scope: 'root' },
      'conversation.hero.options': { kind: 'list', scope: 'session' },
    },
  } as never, () => null)
  ctx.provide('sessions', {
    create: async (options: { workspaceId?: string; agentPreset?: string }) => {
      calls.push(`session:${options.workspaceId ?? ''}:${options.agentPreset ?? ''}`)
      return 'session-1'
    },
    using: async (_id: string, _options: unknown, operation: (reference: unknown) => Promise<void>) => {
      await operation({ binding: { sessionId: 'session-1' } })
    },
  } as never)
  ctx.provide('conversation', {
    input: {
      requestDraftInitialization: (binding: { sessionId: string }, options: { prompt: string }) => {
        calls.push(`draft:${binding.sessionId}:${options.prompt}`)
        return 'applied'
      },
    },
  } as never)
  ctx.provide('uiWorkspace', {
    openSession: (id: string) => { calls.push(`open:${id}`) },
  } as never)
  ctx.provide('layout', { selectPanel: (id: string) => { calls.push(`panel:${id}`) } } as never)
  ctx.provide('connection', { api: { settings: {} }, isLoopback: false } as never)
  ctx.provide('remote', { $on: () => () => {} } as never)
  ctx.provide('configForms', { developerTools: { enabled: createSnapshotStore(true) }, get: () => stubConfigForm().scope } as never)
  await ctx.plugin({ inject: localeInject, apply: applyLocale }).await()
  ctx.locale.setLocale('zh')
  const config = {
    promptTemplate: { get: () => '扫描 {path}，报告写入 {path}/{reportFile}，PoC 写入 {pocFile}' },
    reportFile: { get: () => 'report.md' },
    pocFile: { get: () => 'poc.md' },
    agentPreset: { get: () => 'standard' },
  }
  const fiber = ctx.plugin({ inject: [...inject], apply }, config as never)
  await fiber.await()
  return { ctx, fiber }
}

describe('ui-yasa-scan browser half', () => {
  it('declares the services it binds', () => {
    expect(inject).toEqual(['slots', 'locale', 'layout', 'sessions', 'conversation', 'uiWorkspace'])
  })

  it('keeps the node entry inert', () => {
    expect(() => { applyNode() }).not.toThrow()
  })

  it('registers dictionaries under its own namespace', async () => {
    const { ctx } = await bench()
    expect(zh.panel).toBe('漏洞扫描')
    expect(en.panel).toBe('Vulnerability scan')
    expect(NS).toBe('yasaScan')
    expect(ctx.locale.bind(NS)('start')).toBe('打开审查会话')
  })

  it('fills the three positions and withdraws them with the fiber', async () => {
    const { ctx, fiber } = await bench()
    expect(ctx.slots.entries('main')).toHaveLength(1)
    expect(ctx.slots.entries('sidebar.panellist')).toHaveLength(1)
    expect(ctx.slots.entries('conversation.hero.options')).toHaveLength(1)
    await fiber.dispose()
    expect(ctx.slots.entries('main')).toHaveLength(0)
    expect(ctx.slots.entries('sidebar.panellist')).toHaveLength(0)
    expect(ctx.slots.entries('conversation.hero.options')).toHaveLength(0)
  })

  it('substitutes the chosen directory and output names into the brief', async () => {
    const { ctx } = await bench()
    const entry = ctx.slots.entries('main')[0]
    const face = (entry?.inject as (() => ScanPageActions) | undefined)?.()
    if (face === undefined) throw new Error('scan page registered no inject face')
    expect(face.fillTemplate('/repo')).toBe('扫描 /repo，报告写入 /repo/report.md，PoC 写入 poc.md')
  })

  it('opens a new Session with an unsent review draft', async () => {
    const { ctx } = await bench()
    const entry = ctx.slots.entries('main')[0]
    const face = (entry?.inject as (() => ScanPageActions) | undefined)?.()
    if (face === undefined) throw new Error('scan page registered no inject face')
    await face.openReview('ws-1' as Parameters<ScanPageActions['openReview']>[0], 'Review /home/u/repo')
    expect(calls).toEqual([
      'session:ws-1:standard',
      'draft:session-1:Review /home/u/repo',
      'open:session-1',
    ])
  })

  it('lists the scan panel and offers the same flow from the empty home', async () => {
    const { ctx } = await bench()
    const panel = ctx.slots.entries('sidebar.panellist')[0]
    expect(panel?.options.id).toBe('yasa-scan')
    const entry = ctx.slots.entries('conversation.hero.options')[0]
    const face = (entry?.inject as (() => ScanHeroActions) | undefined)?.()
    if (face === undefined) throw new Error('hero entry registered no inject face')
    face.openReviewPanel()
    expect(calls).toEqual(['panel:yasa-scan'])
  })
})
