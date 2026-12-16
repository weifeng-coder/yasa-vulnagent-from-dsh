/**
 * The scan page: choose a repository directory, review the prewritten brief,
 * and prepare a draft in a new Session.
 */
import { useRef, useState } from 'react'
import { Button } from '@deepseek-ai/dsh-client-ui-primitives'
import type { InjectFace, PropsLocale, PropsRenderFactories, PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots'
import type {} from '@deepseek-ai/dsh-client-ui-layout/client'
import type { WorkspaceId } from '@deepseek-ai/dsh-api-workspace-controller/client'
import type {} from '@deepseek-ai/dsh-client-ui-workspace/client'
import type { ScanKey } from './locales.ts'
import css from './YasaScanPage.module.css'

/** Registration-side actions for the scan page. */
export interface ScanPageActions {
  /** Render the configured brief with one directory's paths substituted. */
  fillTemplate: (path: string) => string
  /** Prepare a new Session with the brief in its composer, without sending it. */
  openReview: (workspaceId: WorkspaceId, prompt: string) => Promise<void>
}

/** Root-scoped scan page props derived from the framework and injected actions. */
export type YasaScanPageProps =
  PropsRuntime<'main'>
  & PropsRenderFactories
  & InjectFace<ScanPageActions>
  & PropsLocale<'yasaScan'>

/**
 * Render the target row, the editable brief, and the review action.
 * @param props - localized copy and the injected directory and scan actions.
 * @returns the scan page.
 */
export function YasaScanPage({ fillTemplate, openReview, renderFactorySlot, useWorkspaces, t }: YasaScanPageProps) {
  const anchorRef = useRef<HTMLButtonElement>(null)
  const [pickerOpen, setPickerOpen] = useState(false)
  const [picking, setPicking] = useState(false)
  const [workspaceId, setWorkspaceId] = useState<WorkspaceId>()
  const path = useWorkspaces(snapshot => snapshot.items.find(row => row.workspaceId === workspaceId)?.path) ?? ''
  const [editedPrompt, setEditedPrompt] = useState<string>()
  const prompt = editedPrompt ?? (path === '' ? '' : fillTemplate(path))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (): Promise<void> => {
    if (workspaceId === undefined || path === '') {
      setError(t('needPath' satisfies ScanKey))
      return
    }
    setBusy(true)
    setError(null)
    try {
      await openReview(workspaceId, prompt)
    } catch (reason) {
      const detail = reason instanceof Error ? reason.message : String(reason)
      setError(`${t('failed' satisfies ScanKey)}: ${detail}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className={css.root}>
      <header className={css.header}>
        <h1 className={css.title}>{t('title' satisfies ScanKey)}</h1>
        <p className={css.subtitle}>{t('subtitle' satisfies ScanKey)}</p>
      </header>

      <section className={css.field}>
        <span className={css.label}>{t('target' satisfies ScanKey)}</span>
        <div className={css.row}>
          <span className={css.path} title={path}>
            {path === ''
              ? <span className={css.empty}>{t('targetPlaceholder' satisfies ScanKey)}</span>
              : path}
          </span>
          <Button ref={anchorRef} variant="outline" size="sm" disabled={busy || picking} onClick={() => {
            setError(null)
            setPickerOpen(true)
          }}>
            {t('choose' satisfies ScanKey)}
          </Button>
        </div>
        {renderFactorySlot('workspace.picker', {
          addOnly: true,
          open: pickerOpen,
          anchorRef,
          onBusyChange: setPicking,
          onClose: () => { setPickerOpen(false) },
          onPick: id => {
            setWorkspaceId(id)
            setEditedPrompt(undefined)
          },
        })}
      </section>

      <section className={css.field}>
        <span className={css.label}>{t('prompt' satisfies ScanKey)}</span>
        <textarea
          className={css.prompt}
          value={prompt}
          spellCheck={false}
          placeholder={fillTemplate('')}
          aria-label={t('prompt')}
          onChange={(event) => { setEditedPrompt(event.target.value) }}
        />
        <span className={css.hint}>{t('promptHint' satisfies ScanKey)}</span>
      </section>

      <div className={css.actions}>
        <Button
          variant="primary"
          disabled={busy || picking || path === '' || prompt.trim() === ''}
          onClick={() => { void submit() }}
        >
          {busy ? t('starting' satisfies ScanKey) : t('start' satisfies ScanKey)}
        </Button>
        {path === '' ? null : (
          <Button variant="ghost" size="sm" onClick={() => { setEditedPrompt(undefined) }}>
            {t('reset' satisfies ScanKey)}
          </Button>
        )}
        {error === null ? null : <span className={css.error} role="alert">{error}</span>}
      </div>
    </div>
  )
}
