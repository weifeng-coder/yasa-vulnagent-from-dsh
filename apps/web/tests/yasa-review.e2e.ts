/** Exercise the review panel with the real in-browser directory chooser and an unsent draft. */
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { chromium } from 'playwright'
import { expect, it } from 'vitest'
import { launchWebScaffold } from './scaffold.ts'
import { newEnglishPage } from './support.ts'

it('selects a host directory, preserves it on cancel, and opens an unsent draft', async () => {
  const scaffold = await launchWebScaffold({ firstUse: true })
  try {
    const repo = join(scaffold.workspaceCwd, 'review example')
    await mkdir(repo, { recursive: true })
    const browser = await chromium.launch()
    try {
      const page = await newEnglishPage(browser)
      await page.goto(scaffold.authenticatedUrl)
      await page.getByRole('button', { name: 'Vulnerability scan', exact: true }).click()
      const choose = page.getByRole('button', { name: 'Choose directory', exact: true })
      const dialog = page.getByRole('dialog', { name: 'Select Workspace Directory' })
      const draft = page.getByRole('textbox', { name: 'Review draft' })
      const open = page.getByRole('button', { name: 'Open review session' })
      expect(await open.isEnabled()).toBe(false)
      await choose.click()
      await dialog.getByRole('button', { name: 'Edit path' }).click()
      const pathInput = dialog.getByRole('textbox', { name: 'Edit path' })
      await pathInput.fill(repo)
      await pathInput.press('Enter')
      await dialog.getByRole('button', { name: 'Open', exact: true }).click()
      await expect.poll(() => draft.inputValue()).toContain(repo)
      await choose.click()
      await dialog.getByRole('button', { name: 'Cancel' }).click()
      expect(await draft.inputValue()).toContain(repo)

      const text = 'Read only the README and summarize it without editing any files.'
      await draft.fill(text)
      await open.click()
      const composer = page.locator('[data-composer-input][contenteditable="true"]')
      await expect.poll(() => composer.textContent()).toBe(text)
      expect(await page.locator('[data-chat-running]').count()).toBe(0)
    } finally { await browser.close() }
  } finally { await scaffold.close() }
})
