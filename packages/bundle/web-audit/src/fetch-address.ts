/**
 * The destination-address policy of the bundle's public-only fetch provider.
 *
 * The decision belongs to the address a connection would use, not to the URL
 * text, so a public-looking name that resolves to the audit host or the local
 * network is refused. That is the one judgement DSH's own local fetch provider
 * leaves to its caller: it validates URL hygiene, redirects, transport, and
 * response size, then connects wherever the name points.
 *
 * @module @deepseek-ai/dsh-web-audit/fetch-address
 */

import { lookup } from 'node:dns/promises'
import { isIP } from 'node:net'
import { WebError } from '@deepseek-ai/dsh-web'

/**
 * Why an address may not be a fetch destination. Every member either reaches
 * infrastructure the audit does not own (the loopback interface, the local
 * network) or cannot serve a public HTTP origin.
 */
export type AddressRefusal =
  | 'unspecified'
  | 'loopback'
  | 'private'
  | 'link-local'
  | 'unique-local'
  | 'multicast'
  | 'reserved'

/**
 * Read the destination host of one request URL.
 *
 * Text that is not a URL has no host to judge, and the wrapped provider owns URL
 * validity: it reports malformed text with its own `WEB_INVALID_URL`.
 * @param rawUrl - the URL as the caller stated it.
 * @returns the hostname without the brackets around an IPv6 literal, or undefined when the text is not a URL.
 */
export function fetchHostname(rawUrl: string): string | undefined {
  let host: string
  try {
    host = new URL(rawUrl).hostname
  } catch (_error: unknown) {
    return undefined
  }
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
}

/**
 * Read one capture group of a successful match.
 *
 * A matched pattern's mandatory groups are always present, while
 * `noUncheckedIndexedAccess` types every indexed read as possibly missing. One
 * shared reader keeps that assumption in a single place.
 * @param match - a successful match of a pattern whose mandatory groups are present.
 * @param index - the group index to read.
 * @returns the captured text, or an empty string when the group did not capture.
 */
function group(match: RegExpExecArray, index: number): string {
  /* v8 ignore next -- a mandatory group is present whenever the pattern matched */
  return match[index] ?? ''
}

/**
 * Read the four octets of a matched dotted quad.
 * @param match - a successful match of a four-group dotted-quad pattern.
 * @returns the four octets in order, or undefined when one exceeds an octet.
 */
function quad(match: RegExpExecArray): [number, number, number, number] | undefined {
  /* v8 ignore next -- a four-group dotted-quad pattern captures all four octets */
  const [, a = '', b = '', c = '', d = ''] = match
  const octets: [number, number, number, number] = [Number(a), Number(b), Number(c), Number(d)]
  return octets.some(value => value > 255) ? undefined : octets
}

/** The four octets of a dotted-quad IPv4 literal, or undefined when the text is not one. */
function ipv4Octets(text: string): [number, number, number, number] | undefined {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)
  return match === null ? undefined : quad(match)
}

/** Judge one IPv4 address by the range it falls in. */
function classifyIpv4(octets: readonly [number, number, number, number]): AddressRefusal | undefined {
  const [a, b, c] = octets
  if (a === 0) return 'unspecified'
  if (a === 10) return 'private'
  if (a === 127) return 'loopback'
  if (a === 169 && b === 254) return 'link-local'
  if (a === 172 && b >= 16 && b <= 31) return 'private'
  if (a === 192 && b === 168) return 'private'
  if (a === 100 && b >= 64 && b <= 127) return 'reserved'
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return 'reserved'
  if (a === 192 && b === 88 && c === 99) return 'reserved'
  if (a === 198 && (b === 18 || b === 19)) return 'reserved'
  if (a === 198 && b === 51 && c === 100) return 'reserved'
  if (a === 203 && b === 0 && c === 113) return 'reserved'
  if (a >= 224 && a <= 239) return 'multicast'
  if (a >= 240) return 'reserved'
  return undefined
}

/**
 * Judge one IPv6 address by the range its leading group falls in.
 *
 * Every literal reaching it has passed `isIP`, so only its leading group
 * decides the range it falls in.
 */
function classifyIpv6(text: string): AddressRefusal | undefined {
  if (text === '::') return 'unspecified'
  if (text === '::1') return 'loopback'
  if (text.startsWith('2001:db8:')) return 'reserved'
  if (text.startsWith('2001::') || text.startsWith('2001:0:')) return 'reserved'
  if (text.startsWith('2002:')) return 'reserved'
  if (text.startsWith('64:ff9b:')) return 'reserved'
  if (text.startsWith('fec0:')) return 'reserved'
  const lead = /^([0-9a-f]{1,4})/.exec(text)
  if (lead === null) return 'reserved'
  const value = Number.parseInt(group(lead, 1), 16)
  if ((value & 0xffc0) === 0xfe80) return 'link-local'
  if ((value & 0xfe00) === 0xfc00) return 'unique-local'
  if ((value & 0xff00) === 0xff00) return 'multicast'
  return undefined
}

/**
 * Judge one address literal.
 *
 * An address this policy cannot parse is refused rather than admitted: an
 * unrecognized literal is exactly the input a permissive check waves through.
 * @param address - an IPv4 or IPv6 literal, as a resolver or a URL states it.
 * @returns the reason it is not a globally routable destination, or undefined when it is one.
 */
export function classifyAddress(address: string): AddressRefusal | undefined {
  const text = address.trim().toLowerCase()
  const bare = text.startsWith('[') && text.endsWith(']') ? text.slice(1, -1) : text
  const octets = ipv4Octets(bare)
  if (octets !== undefined) return classifyIpv4(octets)
  // The two forms that carry an IPv4 destination, ::ffff:a.b.c.d and the
  // deprecated ::a.b.c.d, are judged on the address they carry.
  const embedded = /^::(?:ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(bare)
  if (embedded !== null) {
    const carried = quad(embedded)
    return carried === undefined ? 'reserved' : classifyIpv4(carried)
  }
  // Anything else that is not a valid literal is refused rather than admitted:
  // an unparseable address is exactly what a permissive check waves through.
  if (isIP(bare) !== 6) return 'reserved'
  return classifyIpv6(bare)
}

/**
 * Refuse a destination whose resolved addresses are not all globally routable.
 *
 * Every address has to be acceptable, not merely one of them: a name that also
 * resolves to the loopback interface can be connected to there, so admitting it
 * on the strength of its public address would leave the decision to the
 * resolver's ordering.
 * @param host - the requested hostname, for the failure message.
 * @param addresses - every address the name resolved to.
 * @throws WebError `WEB_BLOCKED_URL` when any address is not globally routable.
 */
export function assertPublicAddresses(host: string, addresses: readonly string[]): void {
  if (addresses.length === 0) {
    throw new WebError(`refusing to fetch ${host}: it resolved to no address`, 'WEB_BLOCKED_URL')
  }
  for (const address of addresses) {
    const refusal = classifyAddress(address)
    if (refusal === undefined) continue
    throw new WebError(
      `refusing to fetch ${host}: ${address} is a ${refusal} address, and this provider reaches only globally routable destinations`,
      'WEB_BLOCKED_URL',
    )
  }
}

/**
 * Refuse a host that does not resolve solely to globally routable addresses.
 *
 * An address literal is judged directly, so `http://127.0.0.1:18000/` is refused
 * without a resolver round trip. A name that does not resolve is refused too:
 * the destination could not be established, so it cannot be admitted.
 * @param host - the requested hostname, without brackets around an IPv6 literal.
 * @throws WebError `WEB_BLOCKED_URL` when the destination is not public.
 */
export async function resolvePublicHost(host: string): Promise<void> {
  if (isIP(host) !== 0) {
    assertPublicAddresses(host, [host])
    return
  }
  let resolved: readonly { address: string }[]
  try {
    resolved = await lookup(host, { all: true, verbatim: true })
  } catch (error: unknown) {
    throw new WebError(`refusing to fetch ${host}: the name did not resolve`, 'WEB_BLOCKED_URL', { cause: error })
  }
  assertPublicAddresses(host, resolved.map(entry => entry.address))
}
