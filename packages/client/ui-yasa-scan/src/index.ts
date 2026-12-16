/**
 * YASA vulnerability-scan page, node half. The browser half ships through
 * exports["./client"] and discovers this row through package.json's `dsh.client`
 * declaration. This half owns the scan brief that reaches the agent, so a
 * deployment edits the prompt in its profile patch without rebuilding the client.
 * @module @deepseek-ai/dsh-client-ui-yasa-scan
 */
import z from '@deepseek-ai/schemastery'
import { DEFAULT_PROMPT } from './defaults.ts'
import type { ScanPageConfig } from './types.ts'

export type { ScanPageConfig }

/** Live scan-page values the browser receives through its synced Config. */
export type Config = ScanPageConfig

/** Resolved scan-page values; every field is volatile so the browser reads the current brief. */
export const Config = z.object({
  promptTemplate: z.string().default(DEFAULT_PROMPT).volatile(),
  reportFile: z.string().default('report.md').volatile(),
  pocFile: z.string().default('poc.md').volatile(),
  agentPreset: z.string().default('standard').volatile(),
})

/** Register the browser plugin without Host behavior. */
export function apply(): void {}
