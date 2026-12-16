/**
 * The public-only fetch row over the real `web` service.
 *
 * The destination decision has to survive the trip the product takes: the
 * shipped bundle patch states the row, the `web` service selects a provider from
 * that configuration, and only then does `web_fetch` reach a transport.
 * Asserting `PublicFetchProvider.fetch` in isolation would pass even if the row
 * registered into a service the tool never consults, or if the pin that selects
 * it silently fell back to another provider.
 *
 * Row declarations are read from the shipped patch files rather than restated,
 * so a key renamed there fails here instead of silently re-enabling the
 * unrestricted provider. The specifier a row names is left to
 * `verify-cordis-config`, which resolves every declared name from the package
 * manifest.
 */

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context } from '@deepseek-ai/cordis'
import { parseEntryYaml } from '@deepseek-ai/cordis-plugin-include'
import WebRuntime from '@deepseek-ai/dsh-web'
import { afterEach, describe, expect, it } from 'vitest'
import { PUBLIC_FETCH_PROVIDER_ID, apply, inject, name } from '../src/fetch-public.ts'
import { Config } from '../src/fetch-public.ts'

const here = dirname(fileURLToPath(import.meta.url))
const packageRoot = join(here, '..')

/** One loader row as a shipped patch file declares it. */
interface PatchRow {
  id?: string
  name?: string
  disabled?: boolean
  config?: Record<string, unknown>
}

const disposers: (() => Promise<void>)[] = []

afterEach(async () => {
  for (const dispose of disposers.splice(0)) await dispose()
})

/**
 * Find one declared row anywhere in a patch file's nested values.
 *
 * A patch nests rows through `insert` and, for an agent preset, through
 * `config.plugins`, so every nested list and object is searched.
 * @param node - parsed entry, entry list, or nested value.
 * @param id - row id to find.
 * @returns the first declared row with that id, or undefined.
 */
function findRow(node: unknown, id: string): PatchRow | undefined {
  if (Array.isArray(node)) {
    for (const item of node) {
      const found = findRow(item, id)
      if (found !== undefined) return found
    }
    return undefined
  }
  if (typeof node !== 'object' || node === null) return undefined
  const row = node as PatchRow
  if (row.id === id) return row
  for (const value of Object.values(row)) {
    const found = findRow(value, id)
    if (found !== undefined) return found
  }
  return undefined
}

/**
 * Read one declared row out of a shipped patch file.
 * @param file - patch file path relative to the package root.
 * @param id - row id to find.
 * @returns the declared row.
 */
function rowOf(file: string, id: string): PatchRow {
  const declared = findRow(parseEntryYaml(readFileSync(join(packageRoot, file), 'utf8')), id)
  if (declared === undefined) throw new Error(`${file} declares no row ${JSON.stringify(id)}`)
  return declared
}

/**
 * Mount the real `web` service and this row on one context.
 * @param fetchProvider - value for the service's provider selection.
 * @returns the context, with the service resolved.
 */
async function boot(fetchProvider: unknown): Promise<{ ctx: Context; web: WebRuntime }> {
  const ctx = new Context()
  await ctx.plugin(WebRuntime, { fetchProvider: String(fetchProvider) })
  await ctx.plugin({ name, inject, Config, apply })
  disposers.push(async () => { await ctx.fiber.dispose() })
  const web = ctx.get('web')
  if (web === undefined) throw new Error('the web service did not mount')
  return { ctx, web }
}

describe('the shipped public-only fetch rows', () => {
  it('registers the provider under the specifier the manifest resolves', () => {
    expect(rowOf('cordis.patch.yml', 'web-fetch-public').name).toBe('@deepseek-ai/dsh-web-audit/fetch-public')
  })

  it('keeps the unrestricted provider out of the roster', () => {
    expect(rowOf('cordis.patch.yml', 'web-fetch-http').disabled).toBe(true)
  })

  it('pins the provider selection instead of leaving it ambiguous', () => {
    expect(rowOf('cordis.patch.yml', 'web').config?.fetchProvider).toBe(PUBLIC_FETCH_PROVIDER_ID)
  })

  it('keeps web_fetch off until a destination judgement works under fake-IP DNS', () => {
    // The tool row is declared with fetch: false here; see the acceptance doc's P0-6.
    expect(rowOf('presets/web-audit.patch.yml', 'tool-web').config?.fetch).toBe(false)
  })
})

describe('the public-only provider over the real web service', () => {
  it('refuses the audit host through the seam the fetch tool calls', async () => {
    const { web } = await boot(PUBLIC_FETCH_PROVIDER_ID)

    await expect(web.fetch({ url: 'http://127.0.0.1:18000/actuator' })).rejects.toThrow(/loopback/)
  })

  it('refuses the local network through that same seam', async () => {
    const { web } = await boot(PUBLIC_FETCH_PROVIDER_ID)

    await expect(web.fetch({ url: 'http://169.254.169.254/latest/meta-data/' })).rejects.toThrow(/link-local/)
  })

  it('fails loud instead of falling back when the pin names no usable provider', async () => {
    // The pin decides the provider; a name that registers nothing must not fall
    // back to whichever provider happens to be usable.
    const { web } = await boot('http')

    await expect(web.fetch({ url: 'http://127.0.0.1:18000/actuator' })).rejects.toMatchObject({
      code: 'WEB_PROVIDER_CONFIGURED_MISSING',
    })
  })
})
