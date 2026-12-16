/** Open the repository review panel from the empty home. */
import { Button } from '@deepseek-ai/dsh-client-ui-primitives'
import type { InjectFace, PropsLocale, PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots'
import type {} from '@deepseek-ai/dsh-client-ui-conversation/client'
import type { ScanKey } from './locales.ts'

/** Registration-side actions for the empty-home shortcut. */
export interface ScanHeroActions {
  /** Navigate to the repository review panel. */
  openReviewPanel: () => void
}

/** Empty-home shortcut props derived from the framework and injected actions. */
export type ScanHeroEntryProps =
  PropsRuntime<'conversation.hero.options'>
  & InjectFace<ScanHeroActions>
  & PropsLocale<'yasaScan'>

/**
 * Render the scan button for the empty home.
 * @param props - localized copy and the injected navigation action.
 * @returns the scan button.
 */
export function ScanHeroEntry({ openReviewPanel, t }: ScanHeroEntryProps) {
  return (
    <Button
      variant="outline"
      size="sm"
      onClick={openReviewPanel}
    >
      {t('hero' satisfies ScanKey)}
    </Button>
  )
}
