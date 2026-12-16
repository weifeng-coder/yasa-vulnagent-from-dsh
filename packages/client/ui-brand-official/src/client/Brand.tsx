import type { HeroBrandMarkOwnerProps } from '@deepseek-ai/dsh-client-ui-conversation/client'
import { BRAND_WORDMARK } from './locales.ts'

/**
 * Render the YASA mark with the presentation requested by its host surface.
 * @param props - Host-supplied mark presentation.
 * @returns the YASA shield mark.
 */
export function YasaBrandMark({ size, className }: HeroBrandMarkOwnerProps) {
  return (
    <svg
      className={className}
      data-yasa-brand-mark=""
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M12 2.6 20.4 5.9V11.6C20.4 16.3 16.7 19.9 12 21.4 7.3 19.9 3.6 16.3 3.6 11.6V5.9L12 2.6Z"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path d="M8.2 8.8 12 15.4 15.8 8.8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="12" cy="17.2" r="1.05" fill="currentColor" />
    </svg>
  )
}

/**
 * Render the YASA product name without its independently slotted mark.
 * @returns the YASA wordmark text.
 */
export function YasaBrandName() {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'baseline', gap: 5, color: 'currentColor', lineHeight: 1 }}>
      <span style={{ fontSize: 15, fontWeight: 700, letterSpacing: '0.06em' }}>{BRAND_WORDMARK.primary}</span>
      <span style={{ fontSize: 13, fontWeight: 500, letterSpacing: '0.01em', opacity: 0.72 }}>{BRAND_WORDMARK.secondary}</span>
    </span>
  )
}
