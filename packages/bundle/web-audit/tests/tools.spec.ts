/**
 * The shell tools the audit skills invoke by absolute path.
 *
 * The skills call `"$BUNDLE/tools/<name>.sh"`, so a script that stopped parsing,
 * lost its strict-mode line, or lost its executable bit would fail only once a
 * model reached that step -- inside a running audit, where the failure reads as
 * "the tool is broken" rather than "the checkout is". These assertions move that
 * discovery to the test run, which is the only place it is cheap.
 */

import { execFileSync } from 'node:child_process'
import { accessSync, constants, readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const toolsDir = join(packageRoot, 'tools')

/** Whether a `bash` is available to parse the scripts. */
const hasBash = ((): boolean => {
  try {
    execFileSync('bash', ['--version'], { stdio: 'ignore' })
    return true
  } catch {
    return false
  }
})()

/**
 * Every tool script, by file name.
 * @returns sorted names, so failures read in a stable order.
 */
function toolScripts(): string[] {
  return readdirSync(toolsDir)
    .filter(entry => entry.endsWith('.sh'))
    .sort()
}

describe('the audit shell tools', () => {
  it('ship at least one script', () => {
    expect(toolScripts().length).toBeGreaterThan(0)
  })

  it('run under strict mode', () => {
    for (const name of toolScripts()) {
      const lines = readFileSync(join(toolsDir, name), 'utf8').split('\n')
      expect(lines.includes('set -euo pipefail'), name).toBe(true)
    }
  })

  it('end with exactly one trailing newline', () => {
    for (const name of toolScripts()) {
      const text = readFileSync(join(toolsDir, name), 'utf8')
      expect(text.endsWith('\n') && !text.endsWith('\n\n'), name).toBe(true)
    }
  })

  it('stay executable', () => {
    // Windows reports every readable file as X_OK, so this proves the bit only
    // where the platform carries one.
    for (const name of toolScripts()) {
      expect(() => { accessSync(join(toolsDir, name), constants.X_OK) }, name).not.toThrow()
    }
  })

  it.skipIf(!hasBash)('parse under bash', () => {
    for (const name of toolScripts()) {
      expect(() => execFileSync('bash', ['-n', join(toolsDir, name)], { stdio: 'ignore' }), name).not.toThrow()
    }
  })
})
