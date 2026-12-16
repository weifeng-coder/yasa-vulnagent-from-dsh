/**
 * Emit the bundle entry beside the tsc-emitted tree.
 *
 * The root configuration's entry glob covers only `lib/types/{index,startup}.js`,
 * and its default output directory is not `lib`, so this package states both
 * explicitly. The allowlist subpath ships from `lib/types/` and is not rebuilt
 * here.
 * @module tsdown.config
 */

import { defineConfig } from 'tsdown'

export default defineConfig({
  entry: { index: 'lib/types/index.js' },
  outDir: 'lib',
  format: ['esm'],
  platform: 'node',
  target: 'es2024',
  fixedExtension: false,
  dts: false,
  clean: false,
  outputOptions: { chunkFileNames: 'shared-[hash].js' },
})
