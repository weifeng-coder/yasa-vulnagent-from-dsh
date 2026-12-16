/** Keyless check that the assembled home uses static YASA marks and has no whale decoration. */
import { chromium } from 'playwright'
import { expect, it } from 'vitest'
import { launchWebScaffold, watchConsole } from './scaffold.ts'
import { newEnglishPage } from './support.ts'

it.each(['light', 'dark'] as const)('keeps the %s blank chat clear after clicking the background', async (colorScheme) => {
  const scaffold = await launchWebScaffold({ firstUse: true })
  try {
    const browser = await chromium.launch()
    try {
      const page = await newEnglishPage(browser)
      await page.emulateMedia({ colorScheme, reducedMotion: 'no-preference' })
      const console = watchConsole(page)
      const whaleRequests: string[] = []
      page.on('request', (request) => {
        if (request.url().includes('breach-atlas') || request.url().includes('running-whale')) whaleRequests.push(request.url())
      })
      await page.goto(scaffold.authenticatedUrl)
      await page.locator('[data-composer-input]').waitFor()
      const heroMark = page.getByText('Into the attack surface', { exact: true })
        .locator('xpath=../..').locator('[data-yasa-brand-mark]')
      await heroMark.hover()
      expect(await heroMark.evaluate(node => getComputedStyle(node).animationName)).toBe('none')
      expect(await heroMark.locator('animate').count()).toBe(0)
      await page.locator('div[data-phase="hero"] [data-conversation-content]').click({ position: { x: 20, y: 100 } })
      expect(await page.locator('[data-home-whale]').count()).toBe(0)
      expect(whaleRequests).toEqual([])
      expect(console.pageErrors).toEqual([])
    } finally { await browser.close() }
  } finally { await scaffold.close() }
})
