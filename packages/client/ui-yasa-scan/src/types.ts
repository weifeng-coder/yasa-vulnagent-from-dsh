/** Configuration shared by the scan page's Host row and its browser half. */
import type { Volatile } from '@deepseek-ai/cordis'

/** Live scan values; the browser receives every field through its synced Config. */
export interface ScanPageConfig {
  /** Prompt template sent to the agent; `{path}`, `{reportFile}` and `{pocFile}` are substituted first. */
  promptTemplate: Volatile<string>
  /** Report file name the agent writes, relative to the scanned repository root. */
  reportFile: Volatile<string>
  /** Proof-of-concept file name the agent writes, relative to the scanned repository root. */
  pocFile: Volatile<string>
  /** Agent preset the scan Session runs. */
  agentPreset: Volatile<string>
}
