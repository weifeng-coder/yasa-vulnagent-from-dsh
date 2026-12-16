/**
 * Dedicated CLI entrypoint for the stdio YASA-MCP proxy (`lib/proxy.js`).
 *
 * Kept separate from `src/proxy.ts` so `tsdown` chunk splitting does not break
 * main-module startup when `dsh-mcp-client` spawns `lib/proxy.js`.
 *
 * @module @deepseek-ai/dsh-yasa-mcp/proxy-cli
 */

import { runProxyStdio } from './proxy.ts'

runProxyStdio()
