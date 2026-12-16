/**
 * The public-only fetch row: its limits, its provider identity, and the
 * destination decision it puts in front of the wrapped transport.
 *
 * The wrapped provider is mocked because the transport it owns has its own spec;
 * what this row can get wrong is the decision and the registration.
 */

import type { Context } from '@deepseek-ai/cordis'
import type { WebFetchProvider } from '@deepseek-ai/dsh-web'
import { HttpFetchProvider } from '@deepseek-ai/dsh-web-fetch-http'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  PUBLIC_FETCH_PROVIDER_ID,
  PublicFetchProvider,
  apply,
  inject,
  name,
  resolveLimits,
} from '../src/fetch-public.ts'

const transport = vi.hoisted(() => ({
  DEFAULT_USER_AGENT: 'dsh-test-agent',
  available: true,
  fetched: [] as string[],
}))

vi.mock('@deepseek-ai/dsh-web-fetch-http', () => ({
  DEFAULT_USER_AGENT: transport.DEFAULT_USER_AGENT,
  HttpFetchProvider: class {
    /** Report the availability the test set. */
    available(): boolean {
      return transport.available
    }

    /**
     * Record the request and answer it without a network call.
     * @param request - the request the row passed through.
     * @returns a fixed successful result.
     */
    fetch(request: { url: string }): Promise<{ url: string; statusCode: number; body: { kind: 'text'; content: string }; truncated: boolean }> {
      transport.fetched.push(request.url)
      return Promise.resolve({
        url: request.url,
        statusCode: 200,
        body: { kind: 'text', content: 'ok' },
        truncated: false,
      })
    }
  },
}))

/** A row instance whose transport is the mocked one. */
function providerOf(): PublicFetchProvider {
  return new PublicFetchProvider(new HttpFetchProvider(resolveLimits({})))
}

/**
 * A context carrying only what the row reads, recording both the registration
 * and the effect it arrived through.
 * @param registered - collects the providers the row registers.
 * @param effects - collects the disposers the row hands to `ctx.effect`.
 * @returns the context to mount the row into.
 */
function contextOf(registered: WebFetchProvider[], effects: (() => void)[]): Context {
  const ctx = {
    effect: (effect: () => () => void): (() => void) => {
      const dispose = effect()
      effects.push(dispose)
      return dispose
    },
    web: {
      registerFetchProvider: (provider: WebFetchProvider): (() => void) => {
        registered.push(provider)
        return () => {}
      },
    },
    // The row needs `ctx.effect` and `ctx.web.registerFetchProvider` and nothing
    // else. The repository forbids asserting to `unknown`, so `never` is the
    // narrowest source type that reaches the parameter type.
  } as never as Context
  return ctx
}

beforeEach(() => {
  transport.available = true
  transport.fetched.length = 0
})

describe('the public-only fetch row identity', () => {
  it('declares the web injection and the registry id it registers under', () => {
    expect(name).toBe('web-fetch-public')
    expect(inject).toEqual(['web'])
    expect(PUBLIC_FETCH_PROVIDER_ID).toBe('public')
  })

  it('describes what the provider cannot reach', () => {
    const provider = providerOf()
    expect(provider.id).toBe('public')
    expect(provider.title).toBe('Public web')
    expect(provider.description.en).toContain('globally routable')
    expect(provider.description.zh).not.toBe('')
  })
})

describe('resolveLimits', () => {
  it('applies the stated limits', () => {
    expect(resolveLimits({
      maxResponseBytes: 1_000,
      maxBodyChars: 2_000,
      timeoutMs: 3_000,
      maxRedirects: 0,
      userAgent: 'audit-agent',
    })).toEqual({
      maxResponseBytes: 1_000,
      maxBodyChars: 2_000,
      timeoutMs: 3_000,
      maxRedirects: 0,
      userAgent: 'audit-agent',
    })
  })

  it.each([
    [{ maxResponseBytes: 0 }, /maxResponseBytes/],
    [{ maxBodyChars: -1 }, /maxBodyChars/],
    [{ timeoutMs: Number.NaN }, /timeoutMs/],
    [{ maxRedirects: 1.5 }, /maxRedirects/],
    [{ maxRedirects: -1 }, /maxRedirects/],
    [{ timeoutMs: 2_147_483_648 }, /no greater than/],
  ])('refuses %j', (config, message) => {
    expect(() => resolveLimits(config)).toThrow(message)
  })
})

describe('PublicFetchProvider', () => {
  it('reports the wrapped provider availability', () => {
    expect(providerOf().available()).toBe(true)
    transport.available = false
    expect(providerOf().available()).toBe(false)
  })

  it('refuses a loopback destination before the transport runs', async () => {
    await expect(providerOf().fetch({ url: 'http://127.0.0.1:18000/actuator' })).rejects.toThrow(/loopback/)
    expect(transport.fetched).toEqual([])
  })

  it('refuses the IPv6 loopback destination', async () => {
    await expect(providerOf().fetch({ url: 'http://[::1]:18000/' })).rejects.toThrow(/loopback/)
  })

  it('retrieves a globally routable destination', async () => {
    await expect(providerOf().fetch({ url: 'http://8.8.8.8/' })).resolves.toMatchObject({ statusCode: 200 })
    expect(transport.fetched).toEqual(['http://8.8.8.8/'])
  })

  it('leaves URL validity to the wrapped provider', async () => {
    await expect(providerOf().fetch({ url: 'not a url' })).resolves.toMatchObject({ statusCode: 200 })
    expect(transport.fetched).toEqual(['not a url'])
  })
})

describe('apply', () => {
  it('registers one public provider through an effect', () => {
    const registered: WebFetchProvider[] = []
    const effects: (() => void)[] = []
    apply(contextOf(registered, effects), {})
    expect(registered.map(provider => provider.id)).toEqual(['public'])
    expect(effects).toHaveLength(1)
  })

  it('registers a provider that refuses a loopback destination', async () => {
    const registered: WebFetchProvider[] = []
    apply(contextOf(registered, []), {})
    const [provider] = registered
    if (provider === undefined) throw new Error('apply registered no provider')
    await expect(provider.fetch({ url: 'http://127.0.0.1:18000/' })).rejects.toThrow(/loopback/)
  })

  it('refuses a stated limit that cannot bound anything', () => {
    expect(() => apply(contextOf([], []), { maxRedirects: -1 })).toThrow(/maxRedirects/)
  })
})
