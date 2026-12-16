/**
 * The preset this bundle ships is the one a fresh session starts on.
 *
 * `agent-preset-registry` decides the default; a preset's `order` only sorts the
 * picker. The web app ships `default: standard`, so before this bundle restated
 * the row, a session on the audit profile booted on the generic preset: the
 * audit identity and its four skills never entered the request, and the
 * procedure had to be recovered from the skill files on disk. These assertions
 * read the shipped patches rather than restating their values, so a row that
 * loses the pin fails here instead of silently reselecting `standard`.
 */

import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseEntryYaml } from '@deepseek-ai/cordis-plugin-include'
import { describe, expect, it } from 'vitest'

const here = dirname(fileURLToPath(import.meta.url))
const packageRoot = join(here, '..')

/** One loader row as a shipped patch file declares it. */
interface PatchRow {
  id?: string
  name?: string
  disabled?: boolean
  config?: Record<string, unknown>
}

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

describe('the shipped audit preset selection', () => {
  it('pins the registry default instead of inheriting the web app value', () => {
    expect(rowOf('cordis.patch.yml', 'agent-preset-registry').config?.default).toBe('web-audit')
  })

  it('names a preset this bundle declares', () => {
    expect(rowOf('presets/web-audit.patch.yml', 'preset-web-audit').config?.id).toBe('web-audit')
  })

  it('still sorts ahead of the shipped presets in the picker', () => {
    expect(rowOf('presets/web-audit.patch.yml', 'preset-web-audit').config?.order).toBe(0)
  })
})
