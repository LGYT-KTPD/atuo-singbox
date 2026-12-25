// iPhone / Mac · sing-box 1.14 系列 RealIP Few · 不回家版
// 维护版本：2026-12-16（规则去重与顺序修复版）
// 适配基线：原 1.14.0-alpha.44 配置；本次未迁移至 1.15.x
// 功能：RealIP（无 FakeIP）/ DNS Hijack / Sniff / DNS Reverse Mapping / HTTP Client v2
// 分流：Apple Direct / 微信 Direct / 国内直连 / 国外代理；保留 UDP/QUIC，不全局禁用 UDP 443
// 修复：避免 IPv6 条件拒绝与 DNS 分流重复；调整 STUN/TURN、route-options、resolve 的规则位置
// 保留：endpoint_independent_nat、代理服务器 IP 直连保护、远程规则集与动态节点注入
// 不回家：不生成 wg-home endpoint 和 home-dns，保留纯代理与直连分流
// 注意：这是配置生成脚本；上线前需检查生成后的完整 JSON 与实际联网行为

console.log('🚀 开始生成 no-home 配置（2026-12-16 RealIP Few 规则修复版）')

let { type, name, includeUnsupportedProxy, url } = $arguments
type = /^1$|col|组合/i.test(type) ? 'collection' : 'subscription'

const parser = ProxyUtils.JSON5 || JSON
let config = parser.parse($content ?? $files[0])

applyAlpha44PkStableOptimizations()

function removeDnsRuleStrategy(rule) {
  if (!rule || typeof rule !== 'object') return rule
  delete rule.strategy
  if (Array.isArray(rule.rules)) {
    rule.rules = rule.rules.map(removeDnsRuleStrategy)
  }
  return rule
}


function isUnconditionalIpv6Reject(rule) {
  return rule?.ip_version === 6 && rule?.action === 'reject'
}

function isManagedStunReject(rule) {
  if (!rule || rule?.action !== 'reject') return false
  const text = JSON.stringify(rule)
  return text.includes('"stun"') || text.includes('"turn"') || text.includes('"dtls"')
}

function applyAlpha44PkStableOptimizations() {
  if (!config.experimental) config.experimental = {}
  if (!config.experimental.cache_file) config.experimental.cache_file = {}
  if (!config.experimental.clash_api) config.experimental.clash_api = {}
  if (!config.dns) config.dns = {}
  if (!config.route) config.route = {}
  if (!Array.isArray(config.dns.servers)) config.dns.servers = []
  if (!Array.isArray(config.dns.rules)) config.dns.rules = []
  if (!Array.isArray(config.route.rules)) config.route.rules = []
  if (!Array.isArray(config.route.rule_set)) config.route.rule_set = []
  if (!Array.isArray(config.http_clients)) config.http_clients = []

  delete config.experimental.clash_api.external_ui_download_detour
  delete config.experimental.clash_api.external_ui_http_client

  config.experimental.cache_file.enabled = true
  config.experimental.cache_file.store_dns = true
  delete config.experimental.cache_file.store_fakeip

  config.dns.reverse_mapping = true
  config.dns.strategy = 'prefer_ipv4'
  config.dns.timeout = '3s'
  config.dns.cache_capacity = 65536
  config.dns.optimistic = { enabled: true, timeout: '5m' }
  config.dns.final = 'proxy-dns'
  config.dns.rules = config.dns.rules.map(removeDnsRuleStrategy)

  config.http_clients = config.http_clients.filter(c =>
    !['direct', 'proxy'].includes(c?.tag)
  )
  config.http_clients.unshift(
    { tag: 'direct', version: 2 },
    { tag: 'proxy', version: 2, detour: 'Proxy' }
  )

  config.route.default_domain_resolver = 'local-dns'
  config.route.default_http_client = 'proxy'
  config.route.auto_detect_interface = true
  config.route.final = 'Proxy'

  config.route.rule_set = config.route.rule_set.map(rs => {
    if (rs?.type === 'remote') {
      delete rs.download_detour
      rs.http_client = 'proxy'
    }
    return rs
  })

  // Route rules are assembled once below, after nodes and platform-specific routes are available.
  // Do not inject IPv6/STUN/route-options/resolve at this early stage.

  config.inbounds = (config.inbounds || []).map(i => {
    if (i?.type !== 'tun') return i
    const next = {
      ...i,
      stack: 'system',
      auto_route: true,
      strict_route: true,
      dns_mode: 'hijack',
      dns_address: '172.19.0.2',
      endpoint_independent_nat: true,
      udp_timeout: i.udp_timeout || '5m0s'
    }
    if (next.platform?.http_proxy) delete next.platform.http_proxy
    if (next.platform && Object.keys(next.platform).length === 0) delete next.platform
    return next
  })
}

function dedupe(arr) {
  return [...new Set((arr || []).filter(Boolean))]
}

function upsertByTag(arr, item) {
  const index = arr.findIndex(x => x?.tag === item.tag)
  if (index >= 0) {
    arr[index] = {
      ...arr[index],
      ...item
    }
  } else {
    arr.push(item)
  }
}

function normalizeDomainSuffix(value) {
  if (Array.isArray(value)) return value
  if (typeof value === 'string') return [value]
  return []
}

function isSameQueryReject(rule) {
  return (
    Array.isArray(rule?.query_type) &&
    rule.query_type.includes('SVCB') &&
    rule.query_type.includes('HTTPS') &&
    rule.query_type.includes('PTR') &&
    rule.action === 'reject'
  )
}

function isStunRejectRule(rule) {
  if (!rule || typeof rule !== 'object') return false

  if (
    Array.isArray(rule.protocol) &&
    rule.protocol.includes('stun') &&
    rule.protocol.includes('dtls') &&
    rule.action === 'reject'
  ) {
    return true
  }

  if (
    rule.type === 'logical' &&
    rule.action === 'reject' &&
    Array.isArray(rule.rules) &&
    JSON.stringify(rule).includes('stun') &&
    JSON.stringify(rule).includes('turn')
  ) {
    return true
  }

  return false
}

function isRouteOptionsRule(rule) {
  return rule?.action === 'route-options'
}

function isResolveRule(rule) {
  return rule?.action === 'resolve'
}

function enhanceProxyOutbound(outbound) {
  if (!outbound || typeof outbound !== 'object') return outbound

  const proxyTypes = [
    'vless',
    'vmess',
    'trojan',
    'shadowsocks',
    'hysteria2',
    'tuic'
  ]

  if (!proxyTypes.includes(outbound.type)) return outbound

  const next = { ...outbound }

  if (next.type === 'vless') {
    next.connect_timeout = next.connect_timeout || '5s'
    next.tcp_fast_open = true
    next.tcp_keep_alive = next.tcp_keep_alive || '30s'
    next.tcp_keep_alive_interval = next.tcp_keep_alive_interval || '5s'
    next.udp_fragment = true

    if (!next.packet_encoding) {
      next.packet_encoding = 'xudp'
    }
  }

  return next
}


function isIPv4(value) {
  return typeof value === 'string' &&
    /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(value)
}

function ensureProxyServerDirectRules(proxies) {
  if (!config.route) config.route = {}
  if (!Array.isArray(config.route.rules)) config.route.rules = []

  const serverDirectRules = []

  for (const proxy of proxies || []) {
    const server = proxy?.server

    if (!isIPv4(server)) {
      continue
    }

    serverDirectRules.push({
      ip_cidr: `${server}/32`,
      outbound: 'direct'
    })
  }

  if (!serverDirectRules.length) {
    return
  }

  const managedCidrs = serverDirectRules.map(rule => rule.ip_cidr)

  config.route.rules = config.route.rules.filter(rule => {
    if (rule?.outbound !== 'direct') {
      return true
    }

    const ipCidr = rule?.ip_cidr

    if (typeof ipCidr === 'string') {
      return !managedCidrs.includes(ipCidr)
    }

    if (Array.isArray(ipCidr)) {
      return !ipCidr.some(item => managedCidrs.includes(item))
    }

    return true
  })

  config.route.rules.unshift(...serverDirectRules)
}

if (config.experimental?.clash_api) {
  delete config.experimental.clash_api.external_ui_download_detour
  delete config.experimental.clash_api.external_ui_http_client
}

if (!config.experimental) config.experimental = {}
if (!config.experimental.cache_file) config.experimental.cache_file = {}
if (!config.dns) config.dns = {}
if (!config.route) config.route = {}

if (!Array.isArray(config.dns.servers)) config.dns.servers = []
if (!Array.isArray(config.dns.rules)) config.dns.rules = []
if (!Array.isArray(config.inbounds)) config.inbounds = []
if (!Array.isArray(config.outbounds)) config.outbounds = []
if (!Array.isArray(config.http_clients)) config.http_clients = []
if (!Array.isArray(config.route.rules)) config.route.rules = []

// cache_file：RealIP 版，只保留 DNS 缓存
config.experimental.cache_file.enabled = true
config.experimental.cache_file.store_dns = true
delete config.experimental.cache_file.store_fakeip

// Clash API
if (!config.experimental.clash_api) {
  config.experimental.clash_api = {
    external_controller: '127.0.0.1:9090',
    external_ui: 'ui',
    secret: '',
    default_mode: 'rule'
  }
}

// DNS 全局
config.dns.timeout = '3s'
config.dns.strategy = 'prefer_ipv4'
config.dns.cache_capacity = 65536
config.dns.reverse_mapping = true
config.dns.optimistic = {
  enabled: true,
  timeout: '5m'
}

// DNS-v2：启动/bootstrap 依赖 hosts-fix/local-dns，正常运行默认 DNS 走 proxy-dns，避免 BrowserLeaks 暴露国内 DNS
config.dns.final = 'proxy-dns'

// http client v2：区分 direct / proxy
config.http_clients = config.http_clients.filter(c =>
  c?.tag !== 'direct' &&
  c?.tag !== 'proxy'
)

config.http_clients.unshift(
  {
    tag: 'direct',
    version: 2
  },
  {
    tag: 'proxy',
    version: 2,
    detour: 'Proxy'
  }
)

config.route.default_http_client = 'proxy'
// route 解析器仍走 local-dns：用于启动期及直连域名解析；rule-set 下载通过 proxy；不作为 DNS final
config.route.default_domain_resolver = 'local-dns'
config.route.auto_detect_interface = true
config.route.final = 'Proxy'

// DNS servers：完全移除 fakeip / home-dns
config.dns.servers = config.dns.servers.filter(s =>
  ![
    'google',
    'public',
    'hosts-fix',
    'hosts_fix',
    'local',
    'mdns-server',
    'local-dns',
    'proxy-dns',
    'fakeip',
    'home-dns'
  ].includes(s?.tag)
)

config.dns.servers.unshift(
  {
    type: 'hosts',
    tag: 'hosts-fix',
    predefined: {
      'dns.google': ['8.8.8.8', '8.8.4.4'],
      'dns.alidns.com': ['223.5.5.5', '223.6.6.6'],
      'cloudflare-dns.com': ['104.16.248.249', '104.16.249.249'],
      'dns.cloudflare.com': ['104.16.248.249', '104.16.249.249'],
      'raw.githubusercontent.com': [
        '185.199.108.133',
        '185.199.109.133',
        '185.199.110.133',
        '185.199.111.133'
      ],
      'cdn.jsdelivr.net': [
        '104.16.89.20',
        '104.16.90.20'
      ]
    }
  },
  {
    type: 'local',
    tag: 'local',
    neighbor_domain: ['.local', '.lan']
  },
  {
    type: 'mdns',
    tag: 'mdns-server'
  },
  {
    tag: 'local-dns',
    type: 'udp',
    server: '223.5.5.5'
  },
  {
    tag: 'proxy-dns',
    type: 'tls',
    server: 'dns.google',
    server_port: 853,
    domain_resolver: 'hosts-fix',
    detour: 'Proxy'
  }
)

// tun-in：TUN + DNS hijack + endpoint_independent_nat
config.inbounds = config.inbounds.map(i => {
  if (i?.type === 'tun' && i?.tag === 'tun-in') {
    const tun = {
      ...i,
      stack: 'system',
      auto_route: true,
      strict_route: true,
      dns_mode: 'hijack',
      dns_address: '172.19.0.2',
      endpoint_independent_nat: true
    }

    if (tun.platform?.http_proxy) {
      delete tun.platform.http_proxy
    }

    if (tun.platform && Object.keys(tun.platform).length === 0) {
      delete tun.platform
    }

    return tun
  }

  return i
})

// DNS rules 清理
config.dns.rules = config.dns.rules
  .map(removeDnsRuleStrategy)
  .filter(r => {
    if (r?.ip_cidr && !r?.match_response) return false
    if (r?.server === 'fakeip') return false
    if (r?.server === 'home-dns') return false
    if (isSameQueryReject(r)) return false
    return true
  })
  .map(r => {
    if (r?.server === 'local') return { ...r, server: 'local-dns' }
    if (r?.server === 'google') return { ...r, server: 'proxy-dns' }
    return r
  })

// 去重核心 DNS 域名规则
const managedDnsDomains = [
  'google.com',
  'google.com.hk',
  'googleapis.com',
  'gstatic.com',
  'ggpht.com',
  'googleusercontent.com',
  'youtube.com',
  'ytimg.com',
  'googlevideo.com',
  'voice.google.com',
  'googlevoice.com',
  'telegram.org',
  't.me',
  'github.com',
  'githubusercontent.com',
  'githubassets.com',
  'github.io',
  'raw.githubusercontent.com',
  'objects.githubusercontent.com',
  'openai.com',
  'chatgpt.com',
  'oaistatic.com',
  'oaiusercontent.com'
]

config.dns.rules = config.dns.rules.filter(r => {
  const ds = normalizeDomainSuffix(r?.domain_suffix)
  return !ds.some(d => managedDnsDomains.includes(d))
})

// DNS 核心规则：RealIP，不使用 FakeIP
config.dns.rules.unshift(
  {
    query_type: [
      'SVCB',
      'HTTPS',
      'PTR'
    ],
    action: 'reject'
  },
  {
    domain_suffix: [
      'google.com',
      'google.com.hk',
      'googleapis.com',
      'gstatic.com',
      'ggpht.com',
      'googleusercontent.com',
      'youtube.com',
      'ytimg.com',
      'googlevideo.com',
      'voice.google.com',
      'googlevoice.com',
      'clients4.google.com',
      'clients6.google.com',
      'hangouts.google.com'
    ],
    action: 'route',
    server: 'proxy-dns'
  },
  {
    domain_suffix: [
      'telegram.org',
      't.me',
      'tdesktop.com',
      'telegra.ph'
    ],
    action: 'route',
    server: 'proxy-dns'
  },
  {
    domain_suffix: [
      'github.com',
      'githubusercontent.com',
      'githubassets.com',
      'github.io',
      'raw.githubusercontent.com',
      'objects.githubusercontent.com'
    ],
    action: 'route',
    server: 'proxy-dns'
  },
  {
    domain_suffix: [
      'openai.com',
      'chatgpt.com',
      'oaistatic.com',
      'oaiusercontent.com',
      'auth0.openai.com',
      'cdn.openai.com',
      'api.openai.com'
    ],
    action: 'route',
    server: 'proxy-dns'
  },
  {
    clash_mode: 'direct',
    action: 'route',
    server: 'local-dns'
  },
  {
    clash_mode: 'global',
    action: 'route',
    server: 'proxy-dns'
  },
  {
    domain_suffix: [
      'ghfast.top',
      'gh-proxy.com',
      'ghproxy.net',
      'testingcf.jsdelivr.net',
      'cdn.jsdelivr.net'
    ],
    action: 'route',
    server: 'local-dns'
  },
  {
    rule_set: 'geosite-cn',
    action: 'route',
    server: 'local-dns'
  },
  {
    rule_set: 'geosite-geolocation-!cn',
    action: 'route',
    server: 'proxy-dns'
  }
)

// no-home：删除 home / wg-home / endpoints
config.outbounds = config.outbounds.filter(o =>
  o?.tag !== 'home' &&
  o?.tag !== 'wg-home' &&
  o?.tag !== '__HOME_PLACEHOLDER__'
)

if (Array.isArray(config.endpoints)) {
  config.endpoints = config.endpoints.filter(e =>
    e?.tag !== 'wg-home' &&
    e?.tag !== '__WG_HOME_PLACEHOLDER__'
  )

  if (config.endpoints.length === 0) {
    delete config.endpoints
  }
}

config.route.rules = config.route.rules.filter(r =>
  r?.outbound !== 'home' &&
  r?.outbound !== 'wg-home'
)

// 删除旧 FakeIP 路由
config.route.rules = config.route.rules.filter(r => {
  if (Array.isArray(r?.ip_cidr) && r.ip_cidr.includes('198.18.0.0/15')) return false
  if (typeof r?.ip_cidr === 'string' && r.ip_cidr === '198.18.0.0/15') return false
  return true
})

// 删除旧 STUN / route-options / resolve，后面统一重建
config.route.rules = config.route.rules.filter(r =>
  !isStunRejectRule(r) &&
  !isRouteOptionsRule(r) &&
  !isResolveRule(r)
)

// 微信 Direct
const wechatDomains = [
  'weixin.qq.com',
  'wx.qq.com',
  'qpic.cn',
  'gtimg.com',
  'qlogo.cn',
  'tenpay.com',
  'wechat.com',
  'weixinbridge.com',
  'mmbiz.qpic.cn',
  'mmbiz.qlogo.cn'
]

config.route.rules = config.route.rules.filter(r => {
  const ds = normalizeDomainSuffix(r?.domain_suffix)
  return !(r?.outbound === 'direct' && ds.some(d => wechatDomains.includes(d)))
})

// Apple Direct 扩大
const appleDirectDomains = [
  'apple.com',
  'icloud.com',
  'apple-dns.net',
  'push.apple.com',
  'itunes.apple.com',
  'mzstatic.com',
  'apps.apple.com',
  'appstore.com',
  'aaplimg.com',
  'cdn-apple.com',
  'me.com',
  'mac.com'
]

config.route.rules = config.route.rules.filter(r => {
  const ds = normalizeDomainSuffix(r?.domain_suffix)
  return !(r?.outbound === 'direct' && ds.some(d => appleDirectDomains.includes(d)))
})

// 确保基础规则存在
const hasSniff = config.route.rules.some(r => r?.action === 'sniff')
const hasHijack = config.route.rules.some(r => r?.action === 'hijack-dns')

const baseRules = []

if (!hasSniff) {
  baseRules.push({
    inbound: [
      'tun-in',
      'mixed-in'
    ],
    action: 'sniff'
  })
}

if (!hasHijack) {
  baseRules.push({
    type: 'logical',
    mode: 'or',
    rules: [
      {
        port: 53
      },
      {
        protocol: 'dns'
      }
    ],
    action: 'hijack-dns'
  })
}

config.route.rules = [
  {
    type: 'logical',
    mode: 'and',
    rules: [
      { ip_version: 6 },
      { default_interface_address: '2000::/3', invert: true }
    ],
    action: 'reject'
  },
  ...baseRules,
  ...config.route.rules.filter(r => !isUnconditionalIpv6Reject(r))
]

// 插入微信 / Apple Direct
const privateRuleIndex = config.route.rules.findIndex(r => r?.ip_is_private === true)

const directRules = [
  {
    domain_suffix: wechatDomains,
    outbound: 'direct'
  },
  {
    domain_suffix: appleDirectDomains,
    outbound: 'direct'
  }
]

if (privateRuleIndex >= 0) {
  config.route.rules.splice(privateRuleIndex, 0, ...directRules)
} else {
  config.route.rules.push(...directRules)
}

// 保留 UDP/QUIC：只拦 STUN / TURN / DTLS，不拦 UDP 443
config.route.rules.push(
  {
    protocol: [
      'stun',
      'dtls'
    ],
    action: 'reject'
  },
  {
    type: 'logical',
    mode: 'or',
    rules: [
      {
        network: 'udp',
        port: [
          3478,
          5349,
          5350,
          19302,
          10000
        ]
      },
      {
        domain_regex: '^stun\\..+'
      },
      {
        domain_keyword: [
          'stun',
          'turn',
          'httpdns'
        ]
      }
    ],
    action: 'reject'
  },
  {
    action: 'route-options',
    udp_disable_domain_unmapping: true,
    udp_connect: true
  },
  {
    action: 'resolve'
  }
)

// rule-set 修正
if (Array.isArray(config.route.rule_set)) {
  config.route.rule_set = config.route.rule_set.map(rs => {
    if (rs?.type === 'remote' && typeof rs.url === 'string') {
      rs.url = rs.url
        .replace(
          'https://ghfast.top/raw.githubusercontent.com/',
          'https://raw.githubusercontent.com/'
        )
        .replace(
          'https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/',
          'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/'
        )
        .replace(
          'https://testingcf.jsdelivr.net/gh/Toperlock/sing-box-geosite@main/',
          'https://raw.githubusercontent.com/Toperlock/sing-box-geosite/main/'
        )
    }

    delete rs.download_detour
    rs.http_client = 'proxy'
    return rs
  })
}

// 获取代理节点
let proxies = url
  ? await produceArtifact({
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
  : await produceArtifact({
      name,
      type,
      platform: 'sing-box',
      produceType: 'internal',
      produceOpts: {
        'include-unsupported-proxy': includeUnsupportedProxy,
      },
    })

proxies = proxies.map(enhanceProxyOutbound)

const proxyTags = proxies.map(p => p.tag)

if (proxyTags.length === 0) {
  throw new Error('没有获取到代理节点，无法生成 Proxy 组')
}

// 避免重复注入旧节点
config.outbounds = config.outbounds.filter(o => {
  if (!o?.tag) return true
  if (o.tag === 'Proxy') return true
  if (o.tag === 'direct') return true
  return !proxyTags.includes(o.tag)
})

config.outbounds.push(...proxies)

// 修复 Proxy 组
let proxyGroup = config.outbounds.find(o =>
  o?.tag === 'Proxy' &&
  o?.type === 'selector'
)

if (!proxyGroup) {
  proxyGroup = {
    tag: 'Proxy',
    type: 'selector',
    outbounds: [],
    default: proxyTags[0]
  }
  config.outbounds.unshift(proxyGroup)
}

proxyGroup.outbounds = dedupe([
  ...proxyTags,
  'direct'
])

proxyGroup.default = proxyTags[0] || 'direct'

// 确保 direct 存在
if (!config.outbounds.some(o => o?.tag === 'direct')) {
  config.outbounds.push({
    type: 'direct',
    tag: 'direct'
  })
}

// 删除 auto 旧组
config.outbounds = config.outbounds.filter(o => o?.tag !== 'auto')

// 校验
if (proxyGroup.outbounds.includes('home') || proxyGroup.outbounds.includes('wg-home')) {
  throw new Error('no-home 配置中 Proxy 组不应包含 home / wg-home')
}

const proxyDns = config.dns?.servers?.find(s => s?.tag === 'proxy-dns')
if (proxyDns && proxyDns.detour !== 'Proxy') {
  throw new Error('proxy-dns 必须 detour 到 Proxy')
}

const localDns = config.dns?.servers?.find(s => s?.tag === 'local-dns')
if (!localDns) {
  throw new Error('缺少 local-dns，route.default_domain_resolver 会失效')
}

const fakeipDns = config.dns?.servers?.find(s => s?.tag === 'fakeip')
if (fakeipDns) {
  throw new Error('no-home RealIP 配置不应包含 fakeip DNS server')
}

ensureProxyServerDirectRules(proxies)


// 1.14 规则修复版最终校验
if (config.experimental?.clash_api?.external_ui_download_detour !== undefined) {
  throw new Error('Apple 配置不应包含 external_ui_download_detour')
}
if (config.experimental?.clash_api?.external_ui_http_client !== undefined) {
  throw new Error('Apple 客户端不支持 external_ui_http_client')
}
if (config.route?.rule_set?.some(rs => rs?.download_detour !== undefined)) {
  throw new Error('1.14 修复版配置不应包含 rule_set.download_detour')
}
if (config.route?.rule_set?.some(rs => rs?.type === 'remote' && rs?.http_client !== 'proxy')) {
  throw new Error('远程 rule-set 必须使用 http_client=proxy')
}
const directHttpClient = config.http_clients?.find(c => c?.tag === 'direct')
if (directHttpClient?.detour !== undefined) {
  throw new Error('direct HTTP client 不应设置 detour')
}
if (config.dns?.servers?.some(s => s?.strategy !== undefined)) {
  throw new Error('当前模板不向 dns.servers 写 strategy')
}
if (config.dns?.rules?.some(r => JSON.stringify(r).includes('"strategy"'))) {
  throw new Error('DNS rule action 中不应包含弃用 strategy')
}
if (config.route?.rules?.some(r => r?.protocol === 'quic' || (Array.isArray(r?.protocol) && r.protocol.includes('quic')))) {
  throw new Error('本配置保留 UDP/QUIC，不应加入 QUIC Drop')
}

// Final normalization: eliminate exact DNS duplicates and place non-terminal route actions
// before outbound decisions. Preserve all specialized DNS / WG / Apple / WeChat rules.
function finalizeManagedRules() {
  const seenDns = new Set()
  config.dns.rules = config.dns.rules.filter(r => {
    const key = JSON.stringify(r)
    if (seenDns.has(key)) return false
    seenDns.add(key)
    return true
  })

  const retained = []
  let ipv6 = null
  let options = null
  let resolve = null
  const stun = []
  const seenStun = new Set()

  for (const r of config.route.rules) {
    // Both the template and JS contain the same conditional IPv6 guard.
    if (r?.action === 'reject' && r?.type === 'logical' && r?.mode === 'and' &&
        Array.isArray(r.rules) && r.rules.some(x => x?.ip_version === 6) &&
        r.rules.some(x => x?.default_interface_address === '2000::/3' && x?.invert === true)) {
      if (!ipv6) ipv6 = r
      continue
    }
    if (r?.action === 'route-options') {
      if (!options) options = r
      continue
    }
    if (r?.action === 'resolve') {
      if (!resolve) resolve = r
      continue
    }
    if (isStunRejectRule(r)) {
      const key = JSON.stringify(r)
      if (!seenStun.has(key)) { seenStun.add(key); stun.push(r) }
      continue
    }
    // route.final = Proxy is already defined. An unconditional outbound here
    // would swallow later route-options/resolve and make them unreachable.
    if (Object.keys(r).length === 1 && r?.outbound === 'Proxy') continue
    retained.push(r)
  }

  // Keep proxy-server /32 direct pinning first, followed by the IPv6 guard.
  const pinned = []
  while (retained.length && retained[0]?.outbound === 'direct' &&
         typeof retained[0]?.ip_cidr === 'string' && retained[0].ip_cidr.endsWith('/32')) {
    pinned.push(retained.shift())
  }
  if (ipv6) retained.unshift(ipv6)
  // Sniff and DNS hijack must come before protocol-specific STUN detection.
  const dnsPos = retained.findIndex(r => r?.action === 'hijack-dns')
  const insertAt = dnsPos >= 0 ? dnsPos + 1 : (ipv6 ? 1 : 0)
  retained.splice(insertAt, 0, ...(options ? [options] : []), ...stun)
  // Resolve only unmatched connections after domain/IP routing rules.
  if (resolve) retained.push(resolve)
  config.route.rules = [...pinned, ...retained]
}

finalizeManagedRules()

$content = JSON.stringify(config, null, 2)

console.log('✅ 完成 no-home 配置生成（2026-12-16 RealIP Few 规则修复版）')
