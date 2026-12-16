/**
 * The `web-fetch-public` row: the fetch provider the audit's research lane uses.
 *
 * The audit needs the public web — CVE advisories, upstream issues, dependency
 * documentation — while a fetch that reaches the audit host or the local network
 * is the one thing it must never do. DSH's local provider validates URL hygiene,
 * same-origin redirects, transport, and response size and then connects wherever
 * the name points, so this row decides the destination first and delegates the
 * request to that provider instead of restating its transport.
 *
 * A redirect is followed only within the origin, so the host the destination was
 * judged on cannot change under the request. A name that resolves to a public
 * address here and to a private one at the connection is the residual gap;
 * closing it needs a connector that pins the judged address, which this row does
 * not install.
 *
 * @module @deepseek-ai/dsh-web-audit/fetch-public
 */

import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type { WebFetchProvider, WebFetchRequest, WebFetchResult } from '@deepseek-ai/dsh-web'
import { DEFAULT_USER_AGENT, HttpFetchProvider, type HttpFetchLimits } from '@deepseek-ai/dsh-web-fetch-http'
import { fetchHostname, resolvePublicHost } from './fetch-address.ts'

/** Registry id this provider registers under; `web.fetchProvider` selects it. */
export const PUBLIC_FETCH_PROVIDER_ID = 'public'

/** Cordis plugin name. */
export const name = 'web-fetch-public'

/** The web seam this row contributes a provider to. */
export const inject = ['web']

/** Node coerces a larger timer delay to 1 ms, so reject it at configuration time. */
const MAX_NODE_TIMER_DELAY_MS = 2_147_483_647

/** Plugin config: the transport limits of the provider this row registers. */
export interface Config {
  /** Maximum response body size in bytes. */
  maxResponseBytes?: number
  /** Maximum decoded body length in characters. */
  maxBodyChars?: number
  /** Default fetch timeout in milliseconds, within Node's timer range. */
  timeoutMs?: number
  /** Maximum number of same-origin redirect hops to follow. */
  maxRedirects?: number
  /** `User-Agent` header sent on every request. */
  userAgent?: string
}

/** Runtime schema for the public-only fetch row. */
export const Config: z<Config> = z.object({
  maxResponseBytes: z.number().default(5_000_000),
  maxBodyChars: z.number().default(100_000),
  timeoutMs: z.number().default(30_000),
  maxRedirects: z.number().default(5),
  userAgent: z.string().default(DEFAULT_USER_AGENT),
})

/** Reject a resource cap that would disable the limit it configures. */
function requirePositive(label: string, value: number): void {
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`${name}: ${label} must be a positive number`)
  }
}

/**
 * Resolve the transport limits, rejecting a cap that cannot bound anything.
 * @param config - the row's config, which schemastery fills in production.
 * @returns the transport limits for the wrapped provider.
 * @throws Error when a stated cap is not a usable bound.
 */
export function resolveLimits(config: Config): HttpFetchLimits {
  const limits: HttpFetchLimits = {
    maxResponseBytes: config.maxResponseBytes ?? 5_000_000,
    maxBodyChars: config.maxBodyChars ?? 100_000,
    timeoutMs: config.timeoutMs ?? 30_000,
    maxRedirects: config.maxRedirects ?? 5,
    userAgent: config.userAgent ?? DEFAULT_USER_AGENT,
  }
  requirePositive('maxResponseBytes', limits.maxResponseBytes)
  requirePositive('maxBodyChars', limits.maxBodyChars)
  requirePositive('timeoutMs', limits.timeoutMs)
  if (!Number.isInteger(limits.maxRedirects) || limits.maxRedirects < 0) {
    throw new Error(`${name}: maxRedirects must be a non-negative integer`)
  }
  if (limits.timeoutMs > MAX_NODE_TIMER_DELAY_MS) {
    throw new Error(`${name}: timeoutMs must be no greater than ${MAX_NODE_TIMER_DELAY_MS}`)
  }
  return limits
}

/**
 * A `WebFetchProvider` that reaches only globally routable destinations.
 *
 * The wrapped provider owns URL hygiene, redirects, size caps, and decoding;
 * this class owns the single decision it cannot make, so the two cannot drift on
 * transport behavior.
 */
export class PublicFetchProvider implements WebFetchProvider {
  /** Registry id this provider registers under. */
  readonly id = PUBLIC_FETCH_PROVIDER_ID
  /** Display name for a provider picker. */
  readonly title = 'Public web'
  /** What the provider is suited for and what it cannot do. */
  readonly description = {
    en: 'Free, and restricted to globally routable destinations: the audit host and the local network are refused. Does not support pages that need JavaScript or sign-in, or PDFs.',
    zh: '免费，且只访问公网目的地：本机与内网地址会被拒绝。不支持需要 JavaScript 或登录的页面，也不支持 PDF。',
  }

  /** @param inner - the provider that performs the request once the destination is allowed. */
  constructor(private readonly inner: HttpFetchProvider) {}

  /** The wrapped provider needs no credentials, so this row is always usable. */
  available(): boolean {
    return this.inner.available()
  }

  /**
   * Refuse a destination that is not public, then retrieve it.
   * @param request - the URL to retrieve.
   * @param signal - cancellation for the retrieval.
   * @returns the wrapped provider's result.
   */
  async fetch(request: WebFetchRequest, signal?: AbortSignal): Promise<WebFetchResult> {
    const host = fetchHostname(request.url)
    if (host !== undefined) await resolvePublicHost(host)
    return await this.inner.fetch(request, signal)
  }
}

/**
 * Register the public-only fetch provider with `ctx.web`.
 * @param ctx - the scope this row mounts into.
 * @param config - the row's transport limits.
 */
export function apply(ctx: Context, config: Config): void {
  const provider = new PublicFetchProvider(new HttpFetchProvider(resolveLimits(config)))
  // A registry contribution is an effect: disposing the row removes the provider.
  ctx.effect(() => ctx.web.registerFetchProvider(provider))
}
