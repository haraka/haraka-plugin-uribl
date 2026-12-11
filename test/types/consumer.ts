import * as uribl from 'haraka-plugin-uribl'

const ip: string = uribl.inAddrArpaToIP('4.3.2.1.in-addr.arpa')
const verdict: 'listed' | 'validate-fail' | 'bitmask-miss' =
  uribl.classifyResult({ bitmask: 2 }, ['127.0.0.2'])
const msg: string = uribl.formatRejectMessage('multi.uribl.com', 'example.com')
const servers: string[] = uribl.resolver.getServers()
const lookup: Promise<uribl.DenyResult | undefined> = uribl.do_lookups(
  {},
  'example.com',
  'body',
)

const helpers: Array<(...args: any[]) => unknown> = [
  uribl.buildExtractRegexps,
  uribl.load_uribl_ini,
  uribl.load_uribl_exludes,
  uribl.isExcluded,
  uribl.isValidTLD,
  uribl.getIPv4Lookup,
  uribl.getIPv6Lookup,
  uribl.collectQueries,
  uribl.buildLookup,
  uribl.checkQuery,
  uribl.runQueries,
]

const hooks: Array<(...args: any[]) => unknown> = [
  uribl.register,
  uribl.lookup_remote_ip,
  uribl.lookup_ehlo,
  uribl.lookup_mailfrom,
  uribl.enable_body_parsing,
  uribl.lookup_header_zones,
]

// @ts-expect-error inAddrArpaToIP needs a host
uribl.inAddrArpaToIP()

export { ip, verdict, msg, servers, lookup, helpers, hooks }
