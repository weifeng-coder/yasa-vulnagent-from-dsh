/**
 * Emit the bundle entry beside the tsc-emitted tree.
 * @module tsdown.config
 */

import { defineConfig } from 'tsdown'

export default defineConfig({
  entry: {
    index: 'lib/types/index.js',
    proxy: 'lib/types/proxy-cli.js',
  },
  outDir: 'lib',
  format: ['esm'],
  platform: 'node',
  target: 'es2024',
  fixedExtension: false,
  dts: false,
  clean: false,
})
