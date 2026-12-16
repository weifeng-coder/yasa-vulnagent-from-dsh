/**
 * The PoC templates the `poc-writer` skill dispatches to.
 *
 * The skill names template paths in prose, so a rename that misses the table
 * would surface only when a model follows a path that is not there. These
 * assertions run the other way: every path the skill names is resolved against
 * the package, and every shipped template carries the file contract the skill
 * relies on when it fills the placeholders.
 */

import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

/** Languages the skill dispatches to, each with a library and a service route. */
const LANGUAGES = ['java', 'php', 'node', 'python']
/** The two routes every supported language offers. */
const ROUTES = ['lib', 'web']

/**
 * Every template path the `poc-writer` skill names, in backticks, deduplicated.
 * @returns package-relative paths, without a trailing slash.
 */
function namedTemplates(): string[] {
  const skill = readFileSync(join(packageRoot, 'skills', 'poc-writer', 'SKILL.md'), 'utf8')
  const named = [...skill.matchAll(/`(templates\/[^`]+)`/g)].flatMap(match => match[1] ?? [])
  return [...new Set(named.map(path => path.replace(/\/$/, '')))]
}

/**
 * Every `.tmpl` file under `templates/`.
 * @returns package-relative paths.
 */
function shippedTemplates(): string[] {
  const found: string[] = []
  const walk = (relative: string): void => {
    for (const entry of readdirSync(join(packageRoot, relative), { withFileTypes: true })) {
      const child = `${relative}/${entry.name}`
      if (entry.isDirectory()) walk(child)
      else found.push(child)
    }
  }
  walk('templates')
  return found
}

describe('the poc-writer templates', () => {
  it('resolve every path the skill names', () => {
    const named = namedTemplates()

    // A skill that names no template would pass every other assertion here.
    expect(named.length).toBeGreaterThan(0)
    for (const relative of named) {
      expect(existsSync(join(packageRoot, relative)), relative).toBe(true)
    }
  })

  it('offer a library and a service route for every supported language', () => {
    for (const language of LANGUAGES) {
      for (const route of ROUTES) {
        expect(existsSync(join(packageRoot, 'templates', language, route)), `${language}/${route}`).toBe(true)
      }
    }
  })

  it('end every template with exactly one trailing newline', () => {
    const templates = shippedTemplates()

    expect(templates.length).toBeGreaterThan(0)
    for (const relative of templates) {
      const text = readFileSync(join(packageRoot, relative), 'utf8')
      expect(text.endsWith('\n') && !text.endsWith('\n\n'), relative).toBe(true)
    }
  })
})
