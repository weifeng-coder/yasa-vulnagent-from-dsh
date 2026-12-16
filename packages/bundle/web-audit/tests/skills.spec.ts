/**
 * The audit skills, the order the preset's persona names them in, and that persona
 * as both READMEs quote it.
 *
 * The persona carries the order and each skill carries its own frontmatter, so
 * a skill added without a persona mention -- or renamed under a persona that
 * still points at the old name -- would surface only when a model followed the
 * order. These assertions run the other way: every shipped skill directory is
 * parsed, and the persona's flow line names exactly those skills in that order.
 */

import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

/**
 * The flow the persona declares, with `deep-exploit` between `poc-writer` and
 * `evidence-report` because it runs only when a PoC lands below code execution.
 */
const FLOW = ['yasa-intake', 'web-audit-triage', 'poc-writer', 'deep-exploit', 'evidence-report']

/** One skill's frontmatter fields, as the loader reads them. */
interface Skill {
  /** `name:` from the frontmatter, which the loader keys the skill by. */
  name: string
  /** `description:` from the frontmatter, which the model routes on. */
  description: string
}

/**
 * Parse every `skills/<dir>/SKILL.md` frontmatter block.
 * @returns one entry per shipped skill, in directory order.
 */
function shippedSkills(): Skill[] {
  return readdirSync(join(packageRoot, 'skills'), { withFileTypes: true })
    .filter(entry => entry.isDirectory())
    .map((entry) => {
      const text = readFileSync(join(packageRoot, 'skills', entry.name, 'SKILL.md'), 'utf8')
      const block = /^---\n([\s\S]*?)\n---/.exec(text)
      if (block === null) throw new Error(`${entry.name}/SKILL.md has no frontmatter block`)
      const frontmatter = block[1] ?? ''
      const field = (key: string): string => new RegExp(`^${key}: (.*)$`, 'm').exec(frontmatter)?.[1] ?? ''
      return { name: field('name'), description: field('description') }
    })
}

/**
 * The preset's persona prefix, folded scalar and all. The block is the run of
 * lines indented past `prefix:`; anything at or left of that indentation is the
 * next mapping key.
 * @returns the prefix text, one folded line per source line.
 */
function persona(): string {
  const lines = readFileSync(join(packageRoot, 'presets', 'web-audit.patch.yml'), 'utf8').split('\n')
  const start = lines.findIndex(line => line.trimStart().startsWith('prefix:'))
  if (start < 0) throw new Error('the preset carries no persona prefix')
  const indent = (lines[start] ?? '').match(/^\s*/)?.[0].length ?? 0
  const body: string[] = []
  for (const line of lines.slice(start + 1)) {
    const leading = line.match(/^\s*/)?.[0].length ?? 0
    if (line.trim() === '' || leading <= indent) break
    body.push(line.trim())
  }
  return body.join('\n')
}

describe('the audit skills', () => {
  it('declare a frontmatter name and description for exactly the flow skills', () => {
    const skills = shippedSkills()

    expect(skills.length).toBeGreaterThan(0)
    for (const skill of skills) {
      expect(skill.name, skill.description).not.toBe('')
      expect(skill.description, skill.name).not.toBe('')
    }
    expect(skills.map(skill => skill.name).sort()).toEqual([...FLOW].sort())
  })

  it('name every shipped skill in the preset persona', () => {
    const text = persona()

    for (const skill of shippedSkills()) expect(text, skill.name).toContain(skill.name)
  })

  it('keep the persona flow in the shipped order', () => {
    const flowLine = persona().split('\n').find(line => line.includes('\u6d41\u7a0b\u89c1 skills'))

    expect(flowLine).toBeDefined()
    const positions = FLOW.map(name => (flowLine ?? '').indexOf(name))
    for (const [index, position] of positions.entries()) {
      expect(position, FLOW[index]).toBeGreaterThanOrEqual(0)
      if (index > 0) expect(position, FLOW[index]).toBeGreaterThan(positions[index - 1] ?? -1)
    }
  })

  it('route every templated language through the triage sink table', () => {
    // A language that ships PoC templates but no sink rows gets audited with
    // another language's keywords, finds nothing, and reports a clean repository.
    const triage = readFileSync(join(packageRoot, 'skills', 'web-audit-triage', 'SKILL.md'), 'utf8')
    const languages = readdirSync(join(packageRoot, 'templates'), { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => entry.name)

    expect(languages.length).toBeGreaterThan(0)
    for (const language of languages) {
      expect(new RegExp(`^\\s*\\| ${language} \\|`, 'm').test(triage), language).toBe(true)
    }
  })

  it('quote the preset identity verbatim in both READMEs', () => {
    // The READMEs carry the identity as a fenced block, so editing the persona
    // without it leaves a document that describes a different agent.
    const identity = persona().replace(/\n/g, ' ')

    for (const name of ['README.md', 'README.zh.md']) {
      const text = readFileSync(join(packageRoot, name), 'utf8')
      const quoted = [...text.matchAll(/```markdown\n([\s\S]*?)\n```/g)].map(match => match[1] ?? '')
      const identityBlocks = quoted.filter(block => block.startsWith('\u4f60\u662f\u672c\u5730\u4ee3\u7801\u4ed3\u5e93\u7684\u767d\u76d2\u5ba1\u8ba1 Agent'))

      expect(identityBlocks, name).toHaveLength(1)
      expect(identityBlocks[0], name).toBe(identity)
    }
  })
})
