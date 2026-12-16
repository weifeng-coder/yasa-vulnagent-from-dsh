/** Decorative occupant for the vulnerability-scan sidebar entry. */
import { IconShieldOutlineRegular } from '@deepseek-ai/dsh-client-ui-primitives'
import type { PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots'
import type {} from '@deepseek-ai/dsh-client-ui-sidebar/client'

/**
 * Render the shield glyph at the size the sidebar asks for; the sidebar owns
 * the accessible navigation label.
 * @param props - the sidebar's icon share: the requested edge and selection state.
 * @returns decorative shield icon.
 */
export function ScanIcon({ size }: PropsRuntime<'sidebar.panellist'>) {
  return <IconShieldOutlineRegular size={size} />
}
