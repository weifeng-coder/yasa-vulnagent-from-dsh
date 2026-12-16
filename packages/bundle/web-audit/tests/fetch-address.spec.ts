/**
 * The public-only address policy: the literals it refuses, the literals it
 * admits, and how it refuses a host.
 *
 * The table is the security surface itself. A range missing from it is a fetch
 * that reaches the audit host or the local network, so every range that matters
 * has its own row rather than one representative per address family.
 */

import { WebError } from '@deepseek-ai/dsh-web'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  assertPublicAddresses,
  classifyAddress,
  fetchHostname,
  resolvePublicHost,
} from '../src/fetch-address.ts'

const dns = vi.hoisted(() => ({ lookup: vi.fn() }))
vi.mock('node:dns/promises', () => dns)

/**
 * Resolve one host through the mocked resolver and report its refusal code.
 * @param host - the hostname to judge.
 * @returns the `WebError` code the host raises, or `allowed` when it raises none.
 */
async function refusalOf(host: string): Promise<string> {
  try {
    await resolvePublicHost(host)
  } catch (error: unknown) {
    if (error instanceof WebError) return error.code
    throw error
  }
  return 'allowed'
}

beforeEach(() => {
  dns.lookup.mockReset()
})

describe('classifyAddress', () => {
  it.each([
    ['0.0.0.0', 'unspecified'],
    ['0.9.9.9', 'unspecified'],
    ['10.0.0.1', 'private'],
    ['10.255.255.255', 'private'],
    ['127.0.0.1', 'loopback'],
    ['127.255.255.254', 'loopback'],
    ['172.16.0.1', 'private'],
    ['172.31.255.255', 'private'],
    ['172.15.0.1', undefined],
    ['172.32.0.1', undefined],
    ['192.168.0.1', 'private'],
    ['169.254.169.254', 'link-local'],
    ['169.253.0.1', undefined],
    ['100.64.0.1', 'reserved'],
    ['100.127.255.255', 'reserved'],
    ['100.128.0.1', undefined],
    ['192.0.0.1', 'reserved'],
    ['192.0.2.5', 'reserved'],
    ['192.88.99.1', 'reserved'],
    ['192.88.98.1', undefined],
    ['198.18.0.1', 'reserved'],
    ['198.19.255.255', 'reserved'],
    ['198.20.0.1', undefined],
    ['198.51.100.1', 'reserved'],
    ['198.51.99.1', undefined],
    ['203.0.113.9', 'reserved'],
    ['203.0.114.1', undefined],
    ['224.0.0.1', 'multicast'],
    ['239.255.255.255', 'multicast'],
    ['240.0.0.1', 'reserved'],
    ['255.255.255.255', 'reserved'],
    ['8.8.8.8', undefined],
    ['93.184.216.34', undefined],
    ['::', 'unspecified'],
    ['::1', 'loopback'],
    ['::2', 'reserved'],
    ['::ffff:127.0.0.1', 'loopback'],
    ['::ffff:169.254.169.254', 'link-local'],
    ['::ffff:8.8.8.8', undefined],
    ['::8.8.8.8', undefined],
    ['::ffff:0:1.2.3.4', 'reserved'],
    ['fe80::1', 'link-local'],
    ['febf::1', 'link-local'],
    ['fec0::1', 'reserved'],
    ['fc00::1', 'unique-local'],
    ['fdff::1', 'unique-local'],
    ['ff02::1', 'multicast'],
    ['2001:db8::1', 'reserved'],
    ['2001::1', 'reserved'],
    ['2001:0:1::1', 'reserved'],
    ['2002::1', 'reserved'],
    ['64:ff9b::1', 'reserved'],
    ['2606:4700::1111', undefined],
    ['[::1]', 'loopback'],
    ['FE80::1', 'link-local'],
    ['fe80::1%eth0', 'link-local'],
    ['  8.8.8.8  ', undefined],
    ['not-an-address', 'reserved'],
    ['999.1.1.1', 'reserved'],
    ['::ffff:999.1.1.1', 'reserved'],
    ['1.2.3', 'reserved'],
    ['1.2.3.4.5', 'reserved'],
    ['gggg::1', 'reserved'],
    ['1::2::3', 'reserved'],
    ['', 'reserved'],
  ])('classifies %s as %s', (address, refusal) => {
    expect(classifyAddress(address)).toBe(refusal)
  })
})

describe('resolvePublicHost', () => {
  it('refuses a loopback literal without asking the resolver', async () => {
    expect(await refusalOf('127.0.0.1')).toBe('WEB_BLOCKED_URL')
    expect(dns.lookup).not.toHaveBeenCalled()
  })

  it('refuses an IPv6 loopback literal', async () => {
    expect(await refusalOf('::1')).toBe('WEB_BLOCKED_URL')
  })

  it('admits a public literal without asking the resolver', async () => {
    expect(await refusalOf('8.8.8.8')).toBe('allowed')
    expect(dns.lookup).not.toHaveBeenCalled()
  })

  it('admits a name that resolves only to public addresses', async () => {
    dns.lookup.mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
      { address: '2606:4700::1111', family: 6 },
    ])
    expect(await refusalOf('docs.example.test')).toBe('allowed')
  })

  it('refuses a name whose addresses include the loopback interface', async () => {
    dns.lookup.mockResolvedValue([
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ])
    expect(await refusalOf('rebind.example.test')).toBe('WEB_BLOCKED_URL')
  })

  it('refuses a name that resolves to no address', async () => {
    dns.lookup.mockResolvedValue([])
    expect(await refusalOf('empty.example.test')).toBe('WEB_BLOCKED_URL')
  })

  it('refuses a name that does not resolve', async () => {
    dns.lookup.mockRejectedValue(new Error('ENOTFOUND'))
    expect(await refusalOf('gone.example.test')).toBe('WEB_BLOCKED_URL')
  })
})

describe('assertPublicAddresses', () => {
  it('admits a set of public addresses', () => {
    expect(() => assertPublicAddresses('ok.test', ['93.184.216.34', '2606:4700::1111'])).not.toThrow()
  })

  it('names the refused range in the failure', () => {
    expect(() => assertPublicAddresses('bad.test', ['169.254.169.254'])).toThrow(/link-local/)
  })

  it('refuses an empty address set', () => {
    expect(() => assertPublicAddresses('none.test', [])).toThrow(/resolved to no address/)
  })
})

describe('fetchHostname', () => {
  it.each([
    ['http://127.0.0.1:18000/health', '127.0.0.1'],
    ['http://[::1]:18000/', '::1'],
    ['https://docs.spring.io/spring-boot/docs/current/reference/html/', 'docs.spring.io'],
    ['ftp://example.test/x', 'example.test'],
    ['not a url', undefined],
    ['', undefined],
  ])('reads %s as %s', (url, host) => {
    expect(fetchHostname(url)).toBe(host)
  })
})
