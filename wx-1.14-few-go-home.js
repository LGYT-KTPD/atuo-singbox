// Windows SFW · sing-box 1.14 系列 RealIP Few · WireGuard 回家版
// 维护版本：2026-12-16（DNS 重叠清理与路由顺序修复）
// 适配基线：1.14.0-alpha.44；本次不迁移到 1.15.x
// 功能：RealIP / DNS Hijack / Sniff / Reverse Mapping / HTTP Client v2 / DNS 分流
// 保留：微信进程与域名 Direct、微信 IPv6 限制、Microsoft Store Direct、UDP/QUIC
// 修复：移除被完全覆盖的微信 DNS 规则；调整 DNS Hijack、STUN/TURN、route-options 顺序
// 说明：保留 resolve 作为未提前终结的连接的兜底解析，不强制所有目标提前解析
// 节点：JS 动态注入、代理服务器 IPv4 /32 直连防回环
// 回家：WireGuard Endpoint / home-dns / 家庭网段与域名；通过环境变量填写密钥
// 上线前：用当前客户端生成完整 JSON 后执行 sing-box check 与实际联网测试

log('🚀 开始')

let { type, name, includeUnsupportedProxy, url } = $arguments
type = /^1$|col|组合/i.test(type) ? 'collection' : 'subscription'

const parser = ProxyUtils.JSON5 || JSON
let config



function removeDnsRuleStrategy(rule) {
  if (!rule || typeof rule !== 'object') return rule
  delete rule.strategy
  if (Array.isArray(rule.rules)) rule.rules = rule.rules.map(removeDnsRuleStrategy)
  return rule
}

const microsoftDirectDomains = [
  'microsoft.com',
  'msedge.net',
  'windowsupdate.com',
  'windows.com',
  'windows.net',
  'microsoftonline.com',
  'microsoftonline-p.com',
  'msauth.net',
  'msftauth.net',
  'msauthimages.net',
  'msftauthimages.net',
  'msftconnecttest.com',
  'msftncsi.com'
]

function applyMicrosoftDirectRules() {
  if (!config.dns) config.dns = {}
  if (!Array.isArray(config.dns.rules)) config.dns.rules = []
  if (!config.route) config.route = {}
  if (!Array.isArray(config.route.rules)) config.route.rules = []

  const insertManagedRule = (rules, isManagedRule, buildRule, isFallbackRule) => {
    const existingIndex = rules.findIndex(isManagedRule)
    const existing = existingIndex >= 0 ? rules.splice(existingIndex, 1)[0] : null
    const rule = buildRule(existing)
    const insertIndex = rules.findIndex(isFallbackRule)
    rules.splice(insertIndex >= 0 ? insertIndex : rules.length, 0, rule)
  }

  // DNS：微软域名优先使用国内 local-dns，避免命中 proxy-dns
  insertManagedRule(
    config.dns.rules,
    r => r?.server === 'local-dns' &&
      Array.isArray(r?.domain_suffix) &&
      r.domain_suffix.some(d => microsoftDirectDomains.includes(d)),
    existing => ({
      ...(existing || {}),
      domain_suffix: [...new Set([...(existing?.domain_suffix || []), ...microsoftDirectDomains])],
      action: 'route',
      server: 'local-dns'
    }),
    r => r?.clash_mode === 'global' ||
      r?.rule_set === 'geosite-geolocation-!cn'
  )

  // 路由：微软域名优先 DIRECT，排在 global / geolocation-!cn 代理规则之前
  insertManagedRule(
    config.route.rules,
    r => r?.outbound === 'direct' &&
      Array.isArray(r?.domain_suffix) &&
      r.domain_suffix.some(d => microsoftDirectDomains.includes(d)),
    existing => ({
      ...(existing || {}),
      domain_suffix: [...new Set([...(existing?.domain_suffix || []), ...microsoftDirectDomains])],
      outbound: 'direct'
    }),
    r => r?.clash_mode === 'global' ||
      r?.rule_set === 'geosite-geolocation-!cn' ||
      (Array.isArray(r?.rule_set) && r.rule_set.includes('geosite-geolocation-!cn'))
  )
}

function applyAlpha44PkOptimizations() {
  if (!config.experimental) config.experimental = {}
  if (!config.experimental.cache_file) config.experimental.cache_file = {}
  if (!config.experimental.clash_api) config.experimental.clash_api = {}
  if (!config.dns) config.dns = {}
  if (!config.route) config.route = {}
  if (!Array.isArray(config.dns.rules)) config.dns.rules = []
  if (!Array.isArray(config.route.rule_set)) config.route.rule_set = []
  if (!Array.isArray(config.http_clients)) config.http_clients = []

  delete config.experimental.clash_api.external_ui_download_detour
  delete config.experimental.clash_api.external_ui_http_client

config.experimental.clash_api.external_ui_download_url = 'https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip'

  config.experimental.cache_file.enabled = true
  delete config.experimental.cache_file.store_dns
  delete config.experimental.cache_file.store_fakeip

  config.dns.reverse_mapping = true
  config.dns.strategy = 'prefer_ipv4'
  config.dns.timeout = '3s'
  config.dns.cache_capacity = 65536
  config.dns.optimistic = { enabled: true, timeout: '5m' }
  config.dns.final = 'proxy-dns'
  config.dns.rules = config.dns.rules.map(removeDnsRuleStrategy)

  config.http_clients = config.http_clients.filter(c =>
    !['direct-download', 'proxy-download'].includes(c?.tag)
  )
  config.http_clients.unshift(
    { tag: 'direct-download', version: 2 },
    { tag: 'proxy-download', version: 2, detour: 'Proxy' }
  )

  config.route.default_domain_resolver = 'local-dns'
  config.route.default_http_client = 'proxy-download'

  config.route.rule_set = config.route.rule_set.map(rs => {
    if (rs?.type === 'remote') {
      delete rs.download_detour
    rs.http_client = 'proxy-download'
    }
    return rs
  })

  if (Array.isArray(config.inbounds)) {
    config.inbounds = config.inbounds.map(i => {
      if (i?.type !== 'tun') return i
      return {
        ...i,
        stack: 'system',
        auto_route: true,
        strict_route: true,
        dns_mode: 'hijack',
        dns_address: '172.19.0.2',
        endpoint_independent_nat: true,
        udp_timeout: i.udp_timeout || '5m0s'
      }
    })
  }
}


function env(name, fallback = undefined) {
  const v = process?.env?.[name]
  if (v === undefined || v === null || String(v).trim() === '') return fallback
  return String(v).trim()
}
function envNumber(name, fallback = undefined) {
  const raw = env(name, fallback === undefined ? undefined : String(fallback))
  const n = Number(raw)
  if (!Number.isFinite(n)) throw new Error(`${name} 必须是数字，当前值=${raw}`)
  return n
}
function envList(name, fallback = '') {
  return String(env(name, fallback) || '').split(',').map(s => s.trim()).filter(Boolean)
}
function requireEnv(names) {
  const missing = names.filter(n => !env(n))
  if (missing.length) throw new Error(`.env 缺少变量：${missing.join(', ')}`)
}
function applyWgHome() {
  requireEnv(['WG_PRIVATE_KEY','WG_PEER_ADDRESS','WG_PEER_PORT','WG_PEER_PUBLIC_KEY', 'WG_HOME_DNS', 'WG_HOME_DOMAINS'])
  if (!envList('WG_HOME_DOMAINS').length) throw new Error('WG_HOME_DOMAINS must contain at least one domain')
  const homeCidrs = envList('WG_HOME_CIDRS', '192.168.1.0/24')
  const homeDomains = envList('WG_HOME_DOMAINS')
  if (!Array.isArray(config.endpoints)) config.endpoints = []
  config.endpoints = config.endpoints.filter(e => e?.tag !== 'wg-home')
  config.endpoints.unshift({
    type:'wireguard',
    tag:'wg-home',
    system:false,
    address:envList('WG_ADDRESS', '10.14.0.2/32'),
    private_key:env('WG_PRIVATE_KEY'),
    mtu:envNumber('WG_MTU', 1420),
    peers:[{
      address:env('WG_PEER_ADDRESS'),
      port:envNumber('WG_PEER_PORT'),
      public_key:env('WG_PEER_PUBLIC_KEY'),
      allowed_ips:envList('WG_ALLOWED_IPS', homeCidrs.join(',')),
      persistent_keepalive_interval:envNumber('WG_KEEPALIVE', 25)
    }]
  })

  if (!Array.isArray(config.dns.servers)) config.dns.servers = []
  config.dns.servers = config.dns.servers.filter(s => s?.tag !== 'home-dns')
  config.dns.servers.push({
    tag:'home-dns', type:'udp',
    server:env('WG_HOME_DNS'),
    detour:'wg-home'
  })
  config.dns.rules = config.dns.rules.filter(r =>
    r?.server !== 'home-dns' && !JSON.stringify(r).includes('__WG_HOME_DOMAIN_PLACEHOLDER__')
  )
  if (homeDomains.length) {
    config.dns.rules.unshift({ domain_suffix:homeDomains, action:'route', server:'home-dns' })
  }

  config.route.rules = config.route.rules.filter(r =>
    r?.outbound !== 'wg-home' && !JSON.stringify(r).includes('__WG_HOME_DOMAIN_PLACEHOLDER__')
  )
  const homeRules = []
  if (homeDomains.length) homeRules.push({ domain_suffix:homeDomains, outbound:'wg-home' })
  if (homeCidrs.length) homeRules.push({ ip_cidr:homeCidrs, outbound:'wg-home' })
  const i = config.route.rules.findIndex(r => r?.ip_is_private === true)
  config.route.rules.splice(i >= 0 ? i : 0, 0, ...homeRules)
}

function isIPv4(value) {
  return typeof value === 'string' &&
    /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(value)
}

function isPublicIPv4(value) {
  if (!isIPv4(value)) return false

  const [a, b] = value.split('.').map(Number)

  if (a === 0 || a === 10 || a === 127) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  if (a === 169 && b === 254) return false
  if (a >= 224) return false

  return true
}

function getProxyServerIPv4List(proxies) {
  const servers = []

  for (const proxy of proxies || []) {
    const candidates = [
      proxy?.server,
      proxy?.address,
      proxy?.host,
      proxy?.server_address
    ]

    for (const item of candidates) {
      if (isPublicIPv4(item)) {
        servers.push(item)
      }
    }
  }

  return [...new Set(servers)]
}

function ensureSelfBuiltServerDirectRule(proxies) {
  if (!config.route) config.route = {}
  if (!Array.isArray(config.route.rules)) config.route.rules = []

  const servers = getProxyServerIPv4List(proxies)

  if (!servers.length) {
    throw new Error('自建 VPS 配置未能从代理节点中提取 IPv4 server，无法生成 server/32 direct')
  }

  const managedCidrs = servers.map(server => `${server}/32`)

  config.route.rules = config.route.rules.filter(rule => {
    if (rule?.outbound !== 'direct') return true

    const ipCidr = rule?.ip_cidr

    if (typeof ipCidr === 'string') {
      return !managedCidrs.includes(ipCidr)
    }

    if (Array.isArray(ipCidr)) {
      return !ipCidr.some(item => managedCidrs.includes(item))
    }

    return true
  })

  const serverDirectRules = managedCidrs.map(cidr => ({
    ip_cidr: cidr,
    outbound: 'direct'
  }))

  config.route.rules.unshift(...serverDirectRules)
}

try {
  config = parser.parse($content ?? $files[0])
} catch (e) {
  throw new Error(`配置解析失败: ${e.message}`)
}

applyAlpha44PkOptimizations()
applyWgHome()
applyMicrosoftDirectRules()

if (!config.experimental) config.experimental = {}
if (!config.experimental.clash_api) config.experimental.clash_api = {}
delete config.experimental.clash_api.external_ui_http_client

// alpha44：保留 http_clients

if (!config.route) config.route = {}
config.route.default_domain_resolver = 'local-dns'
// alpha44：保留 default_http_client

if (!config.dns) config.dns = {}
if (!Array.isArray(config.dns.rules)) config.dns.rules = []

if (Array.isArray(config.dns.servers)) {
  config.dns.servers = config.dns.servers.map(s => {
    if (s?.tag === 'google' || s?.tag === 'proxy-dns') {
      return {
        ...s,
        detour: 'Proxy'
      }
    }

    if (s?.tag === 'public') {
      return {
        ...s,
        domain_resolver: 'local'
      }
    }

    return s
  })
}


const downloadDomains = [
  'github.com',
  'githubusercontent.com',
  'githubassets.com',
  'github.io',
  'raw.githubusercontent.com',
  'objects.githubusercontent.com',
  'ghproxy.net',
  'cdn.jsdelivr.net',
  'testingcf.jsdelivr.net'
]

let downloadDnsRule = config.dns.rules.find(r =>
  r?.server === 'local-dns' &&
  Array.isArray(r?.domain_suffix) &&
  (
    r.domain_suffix.includes('ghfast.top') ||
    r.domain_suffix.includes('testingcf.jsdelivr.net') ||
    r.domain_suffix.includes('raw.githubusercontent.com')
  )
)

if (!downloadDnsRule) {
  downloadDnsRule = {
    domain_suffix: [],
    action: 'route',
    server: 'local-dns'
  }

  config.dns.rules.splice(
    Math.min(2, config.dns.rules.length),
    0,
    downloadDnsRule
  )
}

downloadDomains.forEach(d => {
  if (!downloadDnsRule.domain_suffix.includes(d)) {
    downloadDnsRule.domain_suffix.push(d)
  }
})

if (Array.isArray(config.route.rule_set)) {
  config.route.rule_set = config.route.rule_set.map(rs => {
    if (rs?.type === 'remote' && typeof rs.url === 'string') {
      rs.url = rs.url
        .replace(
          'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/',
          'https://ghfast.top/raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/'
        )
        .replace(
          'https://testingcf.jsdelivr.net/gh/Toperlock/sing-box-geosite@main/',
          'https://ghfast.top/raw.githubusercontent.com/Toperlock/sing-box-geosite/main/'
        )

    }

    delete rs.download_detour
    rs.http_client = 'proxy-download'

    if (rs?.type === 'remote') {
      rs.http_client = 'proxy-download'
    }

    return rs
  })
}

let proxies

if (url) {
  proxies = await produceArtifact({
    name,
    type,
    platform: 'sing-box',
    produceType: 'internal',
    produceOpts: {
      'include-unsupported-proxy': includeUnsupportedProxy,
    },
    subscription: {
      name,
      url,
      source: 'remote',
    },
  })
} else {
  proxies = await produceArtifact({
    name,
    type,
    platform: 'sing-box',
    produceType: 'internal',
    produceOpts: {
      'include-unsupported-proxy': includeUnsupportedProxy,
    },
  })
}

const proxyTags = proxies.map(p => p.tag)

if (proxyTags.length === 0) {
  throw new Error('没有获取到代理节点')
}

config.outbounds = config.outbounds.filter(o => {
  if (!o?.tag) return true
  if (o.tag === 'Proxy') return true
  if (o.tag === 'direct') return true
  return !proxyTags.includes(o.tag)
})

config.outbounds.push(...proxies)

const proxyGroup = config.outbounds.find(o =>
  o?.tag === 'Proxy' &&
  Array.isArray(o?.outbounds)
)

if (!proxyGroup) {
  throw new Error('模板中未找到 tag=Proxy 的 selector')
}

proxyGroup.outbounds = [
  ...proxyTags,
  'direct'
]

// Windows Few 默认选择第一个代理节点，避免默认直连
proxyGroup.default = proxyTags[0] || 'direct'

config.outbounds = config.outbounds.filter(o => o?.tag !== 'auto')

const proxyGroupCheck = config.outbounds.find(o => o?.tag === 'Proxy')

if (!proxyGroupCheck || !Array.isArray(proxyGroupCheck.outbounds)) {
  throw new Error('最终配置中缺少有效的 Proxy selector')
}

if (proxyGroupCheck.outbounds.length === 0) {
  throw new Error('最终配置中 Proxy 组为空')
}

if (proxyGroupCheck.outbounds.includes('auto')) {
  throw new Error('最终配置中 Proxy 组不应包含 auto')
}

if (
  proxyGroupCheck.outbounds.includes('home') ||
  proxyGroupCheck.outbounds.includes('wg-home')
) {
  throw new Error('Go Home 配置中 Proxy 组不应包含旧 home / wg-home 出站')
}

const proxyDns = config.dns?.servers?.find(s =>
  s?.tag === 'google' ||
  s?.tag === 'proxy-dns'
)

if (proxyDns && proxyDns.detour !== 'Proxy') {
  throw new Error(`DNS 服务器 ${proxyDns.tag} 必须 detour 到 Proxy`)
}

const localDns = config.dns?.servers?.find(s => s?.tag === 'local-dns')
if (!localDns) {
  throw new Error('缺少 local-dns，route.default_domain_resolver 会失效')
}

const homeDns = config.dns?.servers?.find(s => s?.tag === 'home-dns')
if (!homeDns || homeDns.detour !== 'wg-home') {
  throw new Error('home-dns 必须存在并 detour 到 wg-home')
}

const homeDnsRule = config.dns?.rules?.find(r =>
  r?.server === 'home-dns' &&
  Array.isArray(r?.domain_suffix) &&
  r.domain_suffix.length > 0
)
if (!homeDnsRule) {
  throw new Error('缺少内网域名 -> home-dns 规则')
}

const homeRouteRule = config.route?.rules?.find(r =>
  r?.outbound === 'wg-home' &&
  Array.isArray(r?.domain_suffix) &&
  r.domain_suffix.length > 0
)
if (!homeRouteRule) {
  throw new Error('缺少内网域名 -> wg-home 路由规则')
}



ensureSelfBuiltServerDirectRule(proxies)


const directDownloadClient = config.http_clients?.find(c => c?.tag === 'direct-download')
if (directDownloadClient?.detour !== undefined) {
  throw new Error('direct-download HTTP client 不应设置 detour；留空即直接连接')
}

if (config.route?.rule_set?.some(rs => rs?.download_detour !== undefined)) {
  throw new Error('alpha44 最终配置不应包含 download_detour')
}
if (config.dns?.servers?.some(s => s?.strategy !== undefined)) {
  throw new Error('Windows SFW 配置中 dns.servers 不支持 strategy 字段')
}

if (config.dns?.rules?.some(r => JSON.stringify(r).includes('"strategy"'))) {
  throw new Error('DNS rule action 中不应包含已弃用 strategy')
}

if (config.experimental?.clash_api?.external_ui_http_client !== undefined) {
  throw new Error('当前 Windows SFW 客户端不支持 experimental.clash_api.external_ui_http_client')
}


// 最终规则整理：在 JS 动态注入完成后再处理，确保生成产物不重叠且顺序稳定。
function finalizeWindowsFewRules() {
  const dnsRules = []
  for (const rule of config.dns.rules || []) {
    if (dnsRules.some(previous => JSON.stringify(previous) === JSON.stringify(rule))) continue
    const suffix = Array.isArray(rule.domain_suffix) ? rule.domain_suffix : null
    const covered = suffix && suffix.length > 0 && dnsRules.some(previous =>
      previous.action === rule.action && previous.server === rule.server &&
      Array.isArray(previous.domain_suffix) &&
      suffix.every(domain => previous.domain_suffix.includes(domain))
    )
    if (!covered) dnsRules.push(rule)
  }
  config.dns.rules = dnsRules

  const prefix = []
  const stunRules = []
  const regular = []
  const resolves = []
  const seen = new Set()
  for (const rule of config.route.rules || []) {
    const signature = JSON.stringify(rule)
    if (seen.has(signature)) continue
    seen.add(signature)
    const action = rule.action
    if (action === 'resolve') resolves.push(rule)
    else if (action === 'sniff' || action === 'hijack-dns' || action === 'route-options') prefix.push(rule)
    else if (action === 'reject' && /stun|turn|dtls/i.test(signature)) stunRules.push(rule)
    else regular.push(rule)
  }
  // 全局 IPv6 条件规则与微信进程 IPv6 拦截是两种不同规则，必须都保留。
  const ipv6 = regular.filter(rule =>
    rule.type === 'logical' && rule.mode === 'and' &&
    Array.isArray(rule.rules) && rule.rules.some(inner => inner.ip_version === 6)
  )
  const rest = regular.filter(rule => !ipv6.includes(rule))
  const priority = { sniff: 0, 'hijack-dns': 1, 'route-options': 2 }
  prefix.sort((a, b) => priority[a.action] - priority[b.action])
  config.route.rules = [...ipv6, ...prefix, ...stunRules, ...rest, ...resolves]
}

finalizeWindowsFewRules()

$content = JSON.stringify(config, null, 2)

function log(v) {
  console.log(`[📦 Windows SFW 1.14 Few go-home · 2026-12-16 修复版] ${v}`)
}

log('✅ 完成')
