// Look up URLs in SURBL

import dns from 'node:dns/promises'
import net from 'node:net'

import { parseFrom, parseReplyTo } from '@haraka/email-address'
import * as net_utils from '@haraka/net-utils'
import * as tlds from '@haraka/tld'
import * as utils from '@haraka/utils'

/**
 * @typedef {object} ResultStore
 * @property {(plugin: object, obj: object) => unknown} add
 */

/**
 * @typedef {object} ZoneConfig
 * @property {string} [validate] regex an A record must match to count as listed
 * @property {string | number} [bitmask] bits of the last octet that mean listed
 * @property {string} [custom_msg] reject message; {uri} and {zone} are substituted
 * @property {string} [dqs_key]
 * @property {string} [no_ip_lookups]
 * @property {string} [not_ipv6_compatible]
 * @property {string} [strip_to_domain]
 */

/**
 * @typedef {object} DenyResult
 * @property {number} code
 * @property {string} msg
 */

/** @typedef {(code?: number, msg?: string) => void} Next */

// A blocked/dropped DNSBL query hangs on the c-ares default for ~25s; a bounded
// resolver rejects it in a few seconds so a slow zone can't stall the whole
// transaction (the hook timeout is the overall budget, this caps each lookup).
export const resolver = new dns.Resolver({ tries: 2, timeout: 1500 })

// Regexps to extract URIs from the message.
const numeric_ip =
  /\w{3,16}:\/{1,3}(?:[^\s/@]{1,64}@)?(\d+|0[xX][0-9A-Fa-f]+)\.(\d+|0[xX][0-9A-Fa-f]+)\.(\d+|0[xX][0-9A-Fa-f]+)\.(\d+|0[xX][0-9A-Fa-f]+)/gi
let schemeless =
  /(?:%(?:25)?(?:2F|3D|40))?((?:www\.)?[a-zA-Z0-9][a-zA-Z0-9\-.]{0,250}\.(?:aero|arpa|asia|biz|cat|com|coop|edu|gov|info|int|jobs|mil|mobi|museum|name|net|org|pro|tel|travel|xxx|[a-zA-Z]{2}))(?!\w)/gi
let schemed =
  /(\w{3,16}:\/{1,3}(?:[^\s/@]{1,64}@)?([a-zA-Z0-9][a-zA-Z0-9\-.]{0,250}\.(?:aero|arpa|asia|biz|cat|com|coop|edu|gov|info|int|jobs|mil|mobi|museum|name|net|org|pro|tel|travel|xxx|[a-zA-Z]{2})))(?!\w)/gi
const isTruthy = (val) => /^(?:1|true|yes|enabled|on)$/i.test(val)

/** Load the config and register the lookup hooks. */
export function register() {
  // the TLD lists load async; rebuild once they have
  this.buildExtractRegexps()
  if (typeof tlds.ready?.then === 'function') {
    tlds.ready.then(() => this.buildExtractRegexps())
  }

  this.load_uribl_ini()
  this.load_uribl_exludes()

  if (this.zones.length === 0) {
    this.logerror('aborting: no zones configured')
  } else {
    this.register_hook('lookup_rdns', 'lookup_remote_ip')
    this.register_hook('helo', 'lookup_ehlo')
    this.register_hook('ehlo', 'lookup_ehlo')
    this.register_hook('mail', 'lookup_mailfrom')
    this.register_hook('data', 'enable_body_parsing')
    this.register_hook('data_post', 'lookup_header_zones')
  }
}

/**
 * Widen the body URL extractors to every known TLD. Without this they only
 * match the ~25 hardcoded TLDs plus any 2-letter ccTLD, missing modern gTLDs.
 */
export function buildExtractRegexps() {
  if (!tlds.top_level_tlds?.size) return
  this.logdebug('Building new regexps from TLD file')
  const alt = [...tlds.top_level_tlds].join('|')
  schemeless = new RegExp(
    `(?:%(?:25)?(?:2F|3D|40))?((?:www\\.)?[a-zA-Z0-9][a-zA-Z0-9\\-.]{0,250}\\.(?:${alt}))(?!\\w)`,
    'gi',
  )
  schemed = new RegExp(
    `(\\w{3,16}:\\/{1,3}(?:[^\\s/@]{1,64}@)?([a-zA-Z0-9][a-zA-Z0-9\\-.]{0,250}\\.(?:${alt})))(?!\\w)`,
    'gi',
  )
}

/** Load uribl.ini; reloads on change. */
export function load_uribl_ini() {
  this.cfg = this.config.get(
    'uribl.ini',
    { booleans: ['+check.relay', '+check.authenticated'] },
    () => {
      this.load_uribl_ini()
    },
  )

  this.zones = Object.keys(this.cfg).filter(
    (a) => a !== 'main' && a !== 'check',
  )

  // defaults
  if (!this.cfg.main.max_uris_per_list) {
    this.cfg.main.max_uris_per_list = 20
  }
}

/** Load uribl.excludes; reloads on change. */
export function load_uribl_exludes() {
  const newExcludes = new Set()
  const rawDomains = this.config.get('uribl.excludes', 'list', () => {
    this.load_uribl_exludes()
  })
  for (const d of rawDomains) {
    newExcludes.add(d.toLowerCase())
  }
  this.excludes = newExcludes
}

/**
 * @param {string} host
 * @returns {boolean} true when host or a parent domain is in uribl.excludes
 */
export function isExcluded(host) {
  const parts = host.split('.')
  for (let i = parts.length - 1; i >= 0; i--) {
    // host.example.com (i=1,0): example.com -> host.example.com
    if (this.excludes.has(parts.slice(i).join('.'))) return true
  }
  return false
}

/**
 * @param {string} host
 * @returns {boolean}
 */
export function isValidTLD(host) {
  if (net.isIPv4(host) || net.isIPv6(host)) return false
  // Lists load asynchronously; until they are ready, don't filter by TLD.
  if (!tlds.top_level_tlds.size) return true
  const tld = host.split('.').slice(-1)[0].toLowerCase()
  return tlds.top_level_tlds.has(tld)
}

/**
 * @param {string} host
 * @returns {string} the IP of a full in-addr.arpa or ip6.arpa name, else host
 */
export function inAddrArpaToIP(host) {
  const strippedHost = host.replace(/^\d+(?:\.\d+)?\//, '')
  const arpa = strippedHost.split(/\./).reverse()
  if (arpa.shift() !== 'arpa') return host
  const ip_format = arpa.shift()
  if (ip_format === 'in-addr') {
    if (arpa.length < 4) return host // Only full IP addresses
    host = arpa.join('.')
  } else if (ip_format === 'ip6') {
    const nibbles = arpa.join('')
    if (arpa.length !== 32 || !/^[0-9a-f]{32}$/i.test(nibbles)) return host
    host = nibbles.match(/.{4}/g).join(':')
  }
  return host
}

/**
 * @param {string} host
 * @param {string} zone
 * @param {ResultStore} results
 * @returns {string | undefined} the reversed IP, or undefined when skipped
 */
export function getIPv4Lookup(host, zone, results) {
  if (isTruthy(this.cfg[zone].no_ip_lookups)) {
    results.add(this, {
      skip: `IP (${host}) disabled for ${zone}`,
    })
    return
  }

  if (net_utils.is_private_ip(host)) {
    results.add(this, { skip: 'private IP' })
    return
  }

  return host.split(/\./).reverse().join('.')
}

/**
 * @param {string} host
 * @param {string} zone
 * @param {ResultStore} results
 * @returns {string | undefined} the nibble-reversed IP, or undefined when skipped
 */
export function getIPv6Lookup(host, zone, results) {
  if (
    isTruthy(this.cfg[zone].not_ipv6_compatible) ||
    isTruthy(this.cfg[zone].no_ip_lookups)
  ) {
    results.add(this, {
      skip: `IP (${host}) disabled for ${zone}`,
    })
    return
  }

  if (net_utils.is_private_ip(host)) {
    results.add(this, { skip: 'private IP' })
    return
  }

  return net_utils.ipv6_reverse(host)
}

/**
 * Which [check] setting exempts this session from lookups, if any.
 * relay=false exempts sessions relaying without AUTH (e.g. relay ACL hosts),
 * authenticated=false exempts authenticated sessions.
 *
 * @param {any} connection
 * @returns {'authenticated' | 'relay' | undefined}
 */
export function should_skip(connection) {
  const check = this.cfg.check ?? {}
  const authed = Boolean(connection?.notes?.auth_user)
  if (authed) return check.authenticated === false ? 'authenticated' : undefined
  if (connection?.relaying && check.relay === false) return 'relay'
}

/**
 * Resolves to { code, msg } when a host is listed (the caller should DENY),
 * or undefined when nothing matched.
 *
 * @param {any} connection
 * @param {string | string[]} hosts
 * @param {string} type
 * @returns {Promise<DenyResult | undefined>}
 */
export async function do_lookups(connection, hosts, type) {
  const results = connection?.transaction?.results || connection?.results
  if (!results) return

  const skip = this.should_skip(connection)
  if (skip) {
    results.add(this, { skip: `${type} (${skip})` })
    return
  }

  if (typeof hosts === 'string') hosts = [hosts]

  if (!hosts || !hosts.length) {
    connection.logdebug(this, `(${type}) no items found for lookup`)
    results.add(this, { skip: type })
    return
  }

  connection.logdebug(this, `(${type}) found ${hosts.length} items for lookup`)

  const queries_to_run = this.collectQueries(connection, hosts, type, results)

  if (!queries_to_run.length) {
    results.add(this, { skip: `${type} (no queries)` })
    return
  }

  return this.runQueries(connection, queries_to_run, type, results)
}

/**
 * Turn the candidate hosts into a flat [lookup, zone] worklist, recording a
 * skip result for every host/zone pair that is filtered out along the way.
 *
 * @param {any} connection
 * @param {string[]} hosts
 * @param {string} type
 * @param {ResultStore} results
 * @returns {Array<[string, string]>} [lookup, zone] pairs
 */
export function collectQueries(connection, hosts, type, results) {
  utils.shuffle(hosts)

  const queries = {}
  for (let host of hosts) {
    host = host.toLowerCase()
    connection.logdebug(this, `(${type}) checking: ${host}`)

    if (!net.isIP(host) && !this.isValidTLD(host)) continue

    if (this.isExcluded(host)) {
      results.add(this, { skip: `excluded domain:${host}` })
      continue
    }

    for (const zone of this.zones) {
      if (zone === 'main') continue
      if (!this.cfg[zone] || !isTruthy(this.cfg[zone][type])) {
        results.add(this, { skip: `${type} disabled for ${zone}` })
        continue
      }

      const lookup = this.buildLookup(host, zone, results)
      if (!lookup) continue

      if (!queries[zone]) queries[zone] = {}
      if (
        Object.keys(queries[zone]).length >= this.cfg.main.max_uris_per_list
      ) {
        connection.logwarn(
          this,
          `discarding lookup ${lookup} for zone ${zone} maximum query limit reached`,
        )
        results.add(this, { skip: `max query limit for ${zone}` })
        continue
      }
      queries[zone][lookup] = 1
    }
  }

  const queries_to_run = []
  for (const zone of Object.keys(queries)) {
    for (const lookup of Object.keys(queries[zone])) {
      queries_to_run.push([lookup, zone])
    }
  }
  return queries_to_run
}

/**
 * Derive the name to look up for one host in one zone, or undefined when the
 * host should be skipped for that zone (private/disabled IP, etc).
 *
 * @param {string} host
 * @param {string} zone
 * @param {ResultStore} results
 * @returns {string | undefined}
 */
export function buildLookup(host, zone, results) {
  host = this.inAddrArpaToIP(host)

  let lookup
  if (net.isIPv4(host)) {
    lookup = this.getIPv4Lookup(host, zone, results)
  } else if (net.isIPv6(host)) {
    lookup = this.getIPv6Lookup(host, zone, results)
  } else if (isTruthy(this.cfg[zone].strip_to_domain)) {
    lookup = tlds.split_hostname(host, 3)[1]
  } else {
    lookup = host
  }

  return lookup
}

/**
 * Decide what a zone's A record means: 'listed' rejects, 'validate-fail' and
 * 'bitmask-miss' ignore the answer.
 *
 * @param {ZoneConfig} zoneCfg
 * @param {string[]} addrs
 * @returns {'listed' | 'validate-fail' | 'bitmask-miss'}
 */
export function classifyResult(zoneCfg = {}, addrs) {
  if (zoneCfg.validate && !new RegExp(zoneCfg.validate).test(addrs[0])) {
    return 'validate-fail'
  }

  // A bitmask zone returns a single result; we only support a bitmask of up
  // to 128 in a single octet.
  if (zoneCfg.bitmask) {
    const last_octet = Number(addrs[0].split('.')[3])
    return (last_octet & Number(zoneCfg.bitmask)) > 0
      ? 'listed'
      : 'bitmask-miss'
  }

  return 'listed'
}

/**
 * @param {string} zone
 * @param {string} uri
 * @returns {string}
 */
export function formatRejectMessage(zone, uri) {
  const custom_msg = this.cfg[zone]?.custom_msg
  if (custom_msg) {
    return custom_msg.replace(/\{uri\}/g, uri).replace(/\{zone\}/g, zone)
  }
  return `${uri} blacklisted in ${zone}`
}

/**
 * Resolve one zone lookup. Returns { uri, zone } when the host is listed, and
 * throws otherwise (DNS miss, failed validation, unmatched bitmask) so
 * Promise.any() yields the first hit and discards the rest.
 *
 * @param {any} connection
 * @param {string} uri
 * @param {string} zone
 * @returns {Promise<{ uri: string, zone: string }>}
 */
export async function checkQuery(connection, uri, zone) {
  // the DQS key goes only into the DNS name: uri reaches the SMTP reply
  const dqs_key = this.cfg[zone]?.dqs_key
  let lookup = dqs_key ? `${uri}.${dqs_key}.${zone}` : `${uri}.${zone}`
  if (lookup[lookup.length - 1] !== '.') lookup = `${lookup}.`

  let addrs
  try {
    addrs = await resolver.resolve4(lookup)
  } catch (err) {
    connection.logdebug(this, `${lookup} => (${err})`)
    throw err
  }
  connection.logdebug(this, `${lookup} => (${addrs.join(', ')})`)

  const verdict = this.classifyResult(this.cfg[zone], addrs)
  if (verdict === 'validate-fail') {
    connection.logwarn(
      this,
      `ignoring result (${addrs[0]}) for: ${lookup} as it did not match validation rule`,
    )
    throw new Error(verdict)
  }
  if (verdict === 'bitmask-miss') {
    connection.logdebug(
      this,
      `ignoring result (${addrs[0]}) for: ${lookup} as the bitmask did not match`,
    )
    throw new Error(verdict)
  }

  connection.loginfo(this, `found ${uri} in zone ${zone} (${addrs.join(',')})`)
  return { uri, zone }
}

/**
 * @param {any} connection
 * @param {Array<[string, string]>} queries_to_run
 * @param {string} type
 * @param {ResultStore} results
 * @returns {Promise<DenyResult | undefined>}
 */
export async function runQueries(connection, queries_to_run, type, results) {
  utils.shuffle(queries_to_run)

  try {
    const { uri, zone } = await Promise.any(
      queries_to_run.map(([uri, zone]) =>
        this.checkQuery(connection, uri, zone),
      ),
    )
    results.add(this, { fail: [type, uri, zone].join('/') })
    return { code: DENY, msg: this.formatRejectMessage(zone, uri) }
  } catch {
    // AggregateError: nothing was listed
    results.add(this, { pass: type })
  }
}

// Race a lookup against the configured timeout. The lookup resolves to a DENY
// payload or undefined; on timeout (or an unexpected error) we resolve
// undefined so the caller continues — a URIBL fails open rather than block mail.
function withTimeout(plugin, connection, type, work) {
  const ms = Math.max(0, (Number(plugin.cfg.main?.timeout) || 30) - 2) * 1000

  let timer
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => {
      connection.logdebug(plugin, 'timeout')
      connection.results.add(plugin, { err: `${type} timeout` })
      resolve()
    }, ms)
  })

  const lookup = Promise.resolve()
    .then(work)
    .catch((err) => {
      connection.results.add(plugin, { err })
    })

  return Promise.race([lookup, timeout]).finally(() => clearTimeout(timer))
}

/**
 * @param {Next} next
 * @param {any} connection
 */
export async function lookup_remote_ip(next, connection) {
  const result = await withTimeout(this, connection, 'rdns', async () => {
    let rdns
    try {
      rdns = await resolver.reverse(connection.remote.ip)
    } catch (err) {
      // ENOTFOUND covers both NXDOMAIN and a name with no PTR record
      if (err.code !== dns.NOTFOUND) connection.results.add(this, { err })
      return
    }
    this.logdebug(
      `lookup_remote_ip, ${connection.remote.ip} resolves to ${rdns}`,
    )
    return this.do_lookups(connection, rdns, 'rdns')
  })
  next(result?.code, result?.msg)
}

/**
 * @param {Next} next
 * @param {any} connection
 * @param {string} helo
 */
export async function lookup_ehlo(next, connection, helo) {
  const literal = net_utils
    .get_ipany_re('^\\[(?:IPv6:)?', '\\]$', '')
    .exec(helo)
  const host = literal ? literal[1] : helo
  const result = await withTimeout(this, connection, 'helo', () =>
    this.do_lookups(connection, host, 'helo'),
  )
  next(result?.code, result?.msg)
}

/**
 * @param {Next} next
 * @param {any} connection
 * @param {any[]} params
 */
export async function lookup_mailfrom(next, connection, params) {
  const result = await withTimeout(this, connection, 'envfrom', () =>
    this.do_lookups(connection, params[0].host, 'envfrom'),
  )
  next(result?.code, result?.msg)
}

/**
 * @param {Next} next
 * @param {any} connection
 */
export function enable_body_parsing(next, connection) {
  if (connection?.transaction) connection.transaction.parse_body = true
  next()
}

/**
 * @param {Next} next
 * @param {any} connection
 */
export async function lookup_header_zones(next, connection) {
  const trans = connection.transaction

  const header_hosts = (parse, value) => {
    if (!value) return []
    try {
      return parse(value)
        .map((addr) => addr.host)
        .filter(Boolean)
    } catch {
      return []
    }
  }

  const tasks = []
  const from = header_hosts(parseFrom, trans.header.get_decoded('from'))
  if (from.length) tasks.push([from, 'from'])
  const reply = header_hosts(parseReplyTo, trans.header.get_decoded('reply-to'))
  if (reply.length) tasks.push([reply, 'replyto'])
  const msgid = /@([^@>\s]+)>/.exec(trans.header.get('message-id'))
  if (msgid) tasks.push([[msgid[1]], 'msgid'])
  const urls = {}
  extract_urls(urls, trans.body, connection, this)
  tasks.push([Object.keys(urls), 'body'])

  const result = await withTimeout(this, connection, 'data', async () => {
    for (const [hosts, type] of tasks) {
      const hit = await this.do_lookups(connection, hosts, type)
      if (hit) return hit
    }
  })
  next(result?.code, result?.msg)
}

function extract_urls(urls, body, connection, self) {
  // extract from body.bodytext
  let match
  if (!body || !body.bodytext) {
    return
  }

  let uri
  // extract numeric URIs
  while ((match = numeric_ip.exec(body.bodytext))) {
    try {
      // Don't reverse the IPs here; we do it in the lookup
      uri = new URL(match[0])
      if (uri.hostname) urls[uri.hostname] = uri
    } catch (error) {
      connection.logerror(self, `parse error: ${match[0]} ${error.message}`)
    }
  }

  // match plain hostname.tld
  while ((match = schemeless.exec(body.bodytext))) {
    try {
      uri = new URL(`http://${match[1]}`)
      if (uri.hostname) urls[uri.hostname] = uri
    } catch (error) {
      connection.logerror(self, `parse error: ${match[1]} ${error.message}`)
    }
  }

  // match scheme:// URI
  while ((match = schemed.exec(body.bodytext))) {
    try {
      uri = new URL(match[1])
      if (uri.hostname) urls[uri.hostname] = uri
    } catch (error) {
      connection.logerror(self, `parse error: ${match[1]} ${error.message}`)
    }
  }

  // TODO: URIHASH
  // TODO: MAILHASH

  for (let i = 0, l = body.children.length; i < l; i++) {
    extract_urls(urls, body.children[i], connection, self)
  }
}
