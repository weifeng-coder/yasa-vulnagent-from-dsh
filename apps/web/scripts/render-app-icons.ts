/**
 * Rasterize the Web application tile for installation on desktop and mobile.
 * Regenerate the committed PNGs with `pnpm --filter @deepseek-ai/dsh-web-frontend run render:app-icons`.
 * @module render-app-icons
 */

import { readFile, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { assertNever } from '@deepseek-ai/dsh-util-values'

/** Square Web launcher tile with an independently scalable brand mark. */
export const TILE_SOURCE = fileURLToPath(new URL('./yasa-app-icon.svg', import.meta.url))

/** Directory the generated PNGs are committed to. */
export const ICON_OUTPUT_DIRECTORY = fileURLToPath(new URL('../public/', import.meta.url))

/** Tile edge in source units; every render density is expressed against it. */
const TILE_EDGE = 1024

/** Tile centre in source units, the fixed point of the maskable scale. */
const TILE_CENTER = TILE_EDGE / 2

/** Density at which the source's own 1:1 scale renders. */
const SOURCE_DENSITY = 72

/** Samples per output pixel along each axis before reduction. */
const RENDER_SCALE = 4

/**
 * Fraction of a maskable icon the artwork keeps: the platform may crop the
 * border outside it. `pwa-manifest.e2e.ts` checks the committed artwork
 * against the guaranteed circular safe zone.
 */
export const MASKABLE_ARTWORK_SCALE = 0.75

/** Radius a platform mask is guaranteed to show, as a fraction of the icon edge. */
export const MASKABLE_SAFE_RADIUS_RATIO = 0.4

const TILE_ARTWORK_GROUP = '<g id="app-mark"'

/** One committed install icon: the manifest or link member it serves and its edge in pixels. */
export interface AppIconVariant {
  /** File name inside `public/`. */
  readonly file: string
  /** Square edge in pixels. */
  readonly size: number
  /** Which rendering the platform receives. */
  readonly kind: 'tile' | 'maskable'
}

/**
 * Install icons the Web application ships. Chrome requires the 192px and 512px
 * raster pair to offer installation, prefers a maskable icon for the home
 * screen, and iOS reads the touch icon alone.
 */
export const APP_ICON_VARIANTS: readonly AppIconVariant[] = [
  { file: 'icon-192.png', size: 192, kind: 'tile' },
  { file: 'icon-512.png', size: 512, kind: 'tile' },
  { file: 'icon-maskable-512.png', size: 512, kind: 'maskable' },
  { file: 'apple-touch-icon.png', size: 180, kind: 'tile' },
]

/**
 * Read the unmasked tile document.
 * @param source - complete Web tile SVG.
 * @returns the tile with its brand artwork at full size.
 */
export function tileDocument(source: string): string {
  const tile = source.trim()
  if (!/^<svg\b/u.test(tile)) throw new Error('app icons: the tile source has no root element')
  if (!tile.includes(TILE_ARTWORK_GROUP)) throw new Error('app icons: the tile source has no artwork group')
  return tile
}

/**
 * Scale the mark about the tile centre without changing the background.
 * @param source - complete Web tile SVG.
 * @returns a tile whose mark fits inside the maskable safe zone.
 */
export function maskableDocument(source: string): string {
  const offset = (1 - MASKABLE_ARTWORK_SCALE) * TILE_CENTER
  return tileDocument(source).replace(
    /(<g id="app-mark" transform=")/u,
    `$1translate(${offset.toFixed(1)} ${offset.toFixed(1)}) scale(${MASKABLE_ARTWORK_SCALE}) `,
  )
}

async function renderPng(document: string, size: number): Promise<Buffer> {
  const { default: sharp } = await import('sharp')
  const renderSize = Math.max(TILE_EDGE, size * RENDER_SCALE)
  const raster = await sharp(Buffer.from(document), { density: SOURCE_DENSITY * renderSize / TILE_EDGE })
    .png()
    .toBuffer()
  return sharp(raster).resize(size, size, { kernel: 'lanczos3' }).png().toBuffer()
}

function documentForVariant(source: string, kind: AppIconVariant['kind']): string {
  switch (kind) {
    case 'tile': return tileDocument(source)
    case 'maskable': return maskableDocument(source)
    default: return assertNever(kind)
  }
}

/**
 * Render every install icon from the tile source.
 * @param source - complete Web tile SVG.
 * @returns one PNG per {@link APP_ICON_VARIANTS} entry, in declaration order.
 */
export async function renderAppIcons(source: string): Promise<readonly { variant: AppIconVariant; png: Buffer }[]> {
  return Promise.all(APP_ICON_VARIANTS.map(async variant => ({
    variant,
    png: await renderPng(
      documentForVariant(source, variant.kind),
      variant.size,
    ),
  })))
}

async function main(): Promise<void> {
  const icons = await renderAppIcons(await readFile(TILE_SOURCE, 'utf8'))
  await Promise.all(icons.map(async ({ variant, png }) => {
    await writeFile(resolve(ICON_OUTPUT_DIRECTORY, variant.file), png)
  }))
  console.info(`app icons: wrote ${icons.map(icon => icon.variant.file).join(', ')} to ${ICON_OUTPUT_DIRECTORY}`)
}

if (process.argv[1] !== undefined && import.meta.filename === resolve(process.argv[1])) await main()
