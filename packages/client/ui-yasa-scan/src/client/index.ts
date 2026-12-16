/**
 * YASA vulnerability-scan page, browser half: a sidebar panel that turns a
 * chosen directory into a new Session with an unsent review draft, plus
 * the same panel as one empty-home button.
 * @module @deepseek-ai/dsh-client-ui-yasa-scan/client
 */
import type { Context as ClientContext } from '@deepseek-ai/cordis'
import type { SyncedConfig } from '@deepseek-ai/dsh-client-config/types'
import type { MainPanelId } from '@deepseek-ai/dsh-client-ui-layout/client'
import type {} from '@deepseek-ai/dsh-client-locale/client'
import type {} from '@deepseek-ai/dsh-client-ui-conversation/client'
import type {} from '@deepseek-ai/dsh-client-ui-renderer/client'
import type {} from '@deepseek-ai/dsh-client-ui-sidebar/client'
import type {} from '@deepseek-ai/dsh-client-ui-workspace/client'
import { DEFAULT_PROMPT } from '../defaults.ts'
import type { ScanPageConfig } from '../types.ts'
import { NS, en, zh, type ScanKey } from './locales.ts'
import { ScanIcon } from './ScanIcon.tsx'
import { ScanHeroEntry, type ScanHeroActions } from './ScanHeroEntry.tsx'
import { YasaScanPage, type ScanPageActions } from './YasaScanPage.tsx'

export type { ScanKey }
export type { ScanHeroActions, ScanPageActions }

declare module '@deepseek-ai/dsh-api-session-controller/client' {
  interface SessionReferenceSourceMap {
    /** The scan page sending one Session's first turn. */
    yasaScan: unknown
  }
}

/** The sidebar panel and its keyed main-panel body. */
const PANEL_ID = 'yasa-scan' as MainPanelId

/** Required services: slots, dictionaries, navigation, Workspaces, and the Session controller. */
export const inject = ['slots', 'locale', 'layout', 'sessions', 'conversation', 'uiWorkspace']

/**
 * Register the scan page, its sidebar entry, and its empty-home shortcut.
 * @param ctx - client root context.
 * @param config - Host-synced scan brief and output file names.
 */
export function apply(ctx: ClientContext, config: SyncedConfig<ScanPageConfig>): void {
  ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'ui-yasa-scan: dictionaries')
  const t = ctx.locale.bind(NS)

  /** Substitute the chosen directory and output names into the configured brief. */
  const fillTemplate = (path: string): string => {
    const template = config.promptTemplate.get() ?? DEFAULT_PROMPT
    const reportFile = config.reportFile.get() ?? 'report.md'
    const pocFile = config.pocFile.get() ?? 'poc.md'
    return template
      .replaceAll('{path}', path)
      .replaceAll('{reportFile}', reportFile)
      .replaceAll('{pocFile}', pocFile)
  }

  const openReview: ScanPageActions['openReview'] = async (workspaceId, prompt) => {
    const agentPreset = config.agentPreset.get()
    const sessionId = await ctx.sessions.create({
      workspaceId,
      ...(agentPreset === undefined ? {} : { agentPreset }),
    })
    await ctx.sessions.using(sessionId, { source: 'yasaScan' }, async ({ binding }) => {
      if (ctx.conversation.input.requestDraftInitialization(binding, { prompt }) !== 'applied') {
        throw new Error(t('draftUnavailable'))
      }
      ctx.uiWorkspace.openSession(sessionId)
    })
  }

  ctx.slots.inject('main', () => ctx.slots.register({
    name: 'main',
    key: PANEL_ID,
    locale: NS,
    inject: (): ScanPageActions => ({
      fillTemplate,
      openReview,
    }),
  }, YasaScanPage))

  ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
    name: 'sidebar.panellist',
    id: PANEL_ID,
    // After the scheduled-task panel (10).
    order: 20,
    locale: NS,
    label: () => t('panel'),
  }, ScanIcon))

  ctx.slots.inject('conversation.hero.options', () => ctx.slots.register({
    name: 'conversation.hero.options',
    id: 'yasa-scan',
    order: 100,
    locale: NS,
    inject: (): ScanHeroActions => ({
      openReviewPanel: () => { ctx.layout.selectPanel(PANEL_ID) },
    }),
  }, ScanHeroEntry))
}
