/* ============================================================
   Config Forge — Universal Share Link -> sing-box client config
   Supports VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC,
   AnyTLS, NaiveProxy, WireGuard (endpoints), SOCKS5, and HTTP(S).
   Pure client-side. No network calls, no data leaves the tab.

   Aligned with sing-box 1.14 / 1.15+ schema:
   - Typed DNS servers (hosts, local, udp, https, tls, quic, h3, dhcp)
   - preferred_by: "hosts_dns" (1.14+)
   - http_clients for remote rule-set downloads (1.14+)
   - Rule actions: sniff, hijack-dns, reject (1.11+)
   - WireGuard emitted into top-level `endpoints` array (1.11+ / 1.14+)
   - Optional omission of deprecated `tun.stack` (1.15+)
   ============================================================ */

const V2RAYN_PREDEFINED_HOSTS = {
  "dns.google": ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
  "dns.alidns.com": ["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"],
  "one.one.one.one": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
  "1dot1dot1dot1.cloudflare-dns.com": ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
  "cloudflare-dns.com": ["104.16.249.249", "104.16.248.249", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9"],
  "dns.cloudflare.com": ["162.159.61.8", "172.64.41.8", "2a06:98c1:52::8", "2803:f800:53::8"],
  "dot.pub": ["1.12.12.12", "120.53.53.53"],
  "doh.pub": ["1.12.12.12", "120.53.53.53"],
  "dns.quad9.net": ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
  "dns.yandex.net": ["77.88.8.8", "77.88.8.1", "2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff"],
  "dns.sb": ["45.11.45.11", "185.222.222.222", "2a09::", "2a11::"],
  "dns.umbrella.com": ["208.67.220.220", "208.67.222.222", "2620:119:35::35", "2620:119:53::53"],
  "dns.sse.cisco.com": ["208.67.220.220", "208.67.222.222", "2620:119:35::35", "2620:119:53::53"],
  "engage.cloudflareclient.com": ["162.159.192.1", "2606:4700:d0::a29f:c001"]
};

const SRS_HTTP_CLIENT_TAG = "srs-download-http-client";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const FIXED_TUN_NAME = "singbox_tun";
const FIXED_TUN_MTU = 9000;
const FIXED_LOG_LEVEL = "warn";
const FIXED_FORCE_FINGERPRINT = "";
const FIXED_ICMP_ROUTING = "rule";
const FIXED_DNS_STRATEGY = "";
const FIXED_TLS_FRAGMENT = false;

const SUPPORTED_SCHEMES_RE = /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|naive\+https|naive\+quic|wireguard|wg|socks|socks5|http|https):\/\//i;

// ============================================================
// HELPERS: Base64, Host/IDN, Query String, TLS & Transport
// ============================================================
function decodeBase64Flexible(str) {
  let s = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  if (typeof atob === "function") {
    const bin = atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8").decode(bytes);
  }
  return Buffer.from(s, "base64").toString("utf-8");
}

function normalizePunycodeHost(host) {
  if (!host) return host;
  if (/[^\x00-\x7f]/.test(host)) {
    try {
      return new URL("http://" + host).hostname || host;
    } catch {
      return host;
    }
  }
  return host;
}

function splitUriParts(raw, schemePrefix) {
  const withoutScheme = raw.slice(schemePrefix.length);
  const hashIdx = withoutScheme.indexOf("#");
  const remarkRaw = hashIdx !== -1 ? decodeURIComponent(withoutScheme.slice(hashIdx + 1)) : "";
  const beforeHash = hashIdx !== -1 ? withoutScheme.slice(0, hashIdx) : withoutScheme;

  const qIdx = beforeHash.indexOf("?");
  const queryStr = qIdx !== -1 ? beforeHash.slice(qIdx + 1).replace(/\+/g, "%2B") : "";
  const authorityAndPath = qIdx !== -1 ? beforeHash.slice(0, qIdx) : beforeHash;

  return {
    authorityAndPath,
    query: new URLSearchParams(queryStr),
    remarkRaw
  };
}

function parseAuthorityHostPort(authority) {
  const slashIdx = authority.indexOf("/");
  const cleanAuth = slashIdx !== -1 ? authority.slice(0, slashIdx) : authority;
  const atIdx = cleanAuth.lastIndexOf("@");
  const userInfo = atIdx !== -1 ? cleanAuth.slice(0, atIdx) : "";
  const hostPort = atIdx !== -1 ? cleanAuth.slice(atIdx + 1) : cleanAuth;

  const m = hostPort.match(/^(?:\[([^\]]+)\]|([^:/?#\s]+)):(\d+)$/);
  if (!m) return null;

  const rawHost = m[1] || m[2];
  const isIpv6Host = !!m[1];
  const host = normalizePunycodeHost(rawHost);
  const port = parseInt(m[3], 10);
  return { userInfo, host, isIpv6Host, port };
}

function buildTransportFromQuery(query, warnings) {
  const network = (query.get("type") || query.get("net") || "tcp").toLowerCase();
  let transportHost = "";
  let transport = null;

  if (network === "ws") {
    let path = query.get("path") || "/";
    let earlyData = null;
    let earlyDataHeaderName = "Sec-WebSocket-Protocol";
    const cleanupPath = (p) => {
      p = p.replace(/\?&/, "?");
      if (p.endsWith("?")) p = p.slice(0, -1);
      return p || "/";
    };
    const edMatch = path.match(/[?&]ed=(\d+)/);
    if (edMatch) {
      earlyData = parseInt(edMatch[1], 10);
      path = cleanupPath(path.replace(/[?&]ed=\d+/, ""));
    }
    const ehMatch = path.match(/[?&]eh=([^&]+)/);
    if (ehMatch) {
      earlyDataHeaderName = ehMatch[1];
      path = cleanupPath(path.replace(/[?&]eh=[^&]+/, ""));
    }
    transport = { type: "ws", path };
    const hostHeader = query.get("host");
    if (hostHeader) {
      transport.headers = { Host: hostHeader };
      transportHost = hostHeader;
    }
    if (earlyData) transport.max_early_data = earlyData;
    if (earlyData || ehMatch) transport.early_data_header_name = earlyDataHeaderName;
  } else if (network === "grpc") {
    transport = {
      type: "grpc",
      service_name: query.get("serviceName") || query.get("path") || ""
    };
    transportHost = query.get("authority") || "";
  } else if (network === "http" || network === "h2") {
    transportHost = query.get("host") || "";
    transport = {
      type: "http",
      ...(transportHost ? { host: transportHost.split(",").map(s => s.trim()).filter(Boolean) } : {}),
      path: query.get("path") || "/"
    };
  } else if (network === "httpupgrade") {
    transportHost = query.get("host") || "";
    transport = {
      type: "httpupgrade",
      ...(transportHost ? { host: transportHost } : {}),
      path: query.get("path") || "/"
    };
  } else if (network === "tcp" || network === "raw" || network === "") {
    const headerType = query.get("headerType");
    if (headerType === "http") {
      transportHost = query.get("host") || "";
      transport = {
        type: "http",
        ...(transportHost ? { host: [transportHost] } : {}),
        path: query.get("path") || "/"
      };
    } else if (headerType && headerType !== "none") {
      warnings.push(`headerType="${headerType}" (raw TCP obfuscation) has no direct sing-box equivalent and was skipped.`);
    }
  } else {
    warnings.push(`Transport "${network}" isn't natively supported in sing-box — generated as raw TCP.`);
  }

  return { network, transport, transportHost };
}

function buildTlsFromQuery(query, defaultServer, transportHost, defaultSecurity, warnings) {
  const security = (query.get("security") || defaultSecurity || "none").toLowerCase();
  const sni = query.get("sni") || query.get("peer") || "";
  const fp = query.get("fp") || "";
  const alpnParam = query.get("alpn");
  const echParam = query.get("ech");
  const allowInsecure = query.get("allowInsecure") === "1" || query.get("insecure") === "1";

  if (security !== "tls" && security !== "reality") {
    if (security && security !== "none") {
      warnings.push(`Unrecognized security="${security}" — treated as no TLS.`);
    }
    return { security, tls: null };
  }

  const tls = {
    enabled: true,
    server_name: sni || transportHost || defaultServer,
    insecure: allowInsecure
  };
  if (alpnParam) {
    tls.alpn = alpnParam.split(",").map(s => s.trim()).filter(Boolean);
  }
  if (fp) {
    tls.utls = { enabled: true, fingerprint: fp };
  }
  if (echParam) {
    if (echParam.includes("://")) {
      const plus = echParam.indexOf("+");
      const queryName = plus > 0 ? echParam.slice(0, plus) : "";
      tls.ech = { enabled: true };
      if (queryName) tls.ech.query_server_name = queryName;
      warnings.push("ech uses the DNS-lookup reference form — sing-box will fetch the ECH config via its own DNS.");
    } else {
      tls.ech = { enabled: true, config: [`-----BEGIN ECH CONFIGS-----\n${echParam}\n-----END ECH CONFIGS-----`] };
    }
  }

  if (security === "reality") {
    const pbk = query.get("pbk") || "";
    const sid = query.get("sid") || "";
    if (!pbk) {
      warnings.push("Reality is enabled but the link has no pbk (public key) — the outbound will fail to connect.");
    }
    tls.reality = { enabled: true, public_key: pbk, short_id: sid };
    if (tls.insecure) {
      warnings.push("allowInsecure=1 is ignored with security=reality — Reality validates the server via pbk instead.");
    }
    tls.insecure = false;
  }

  return { security, tls };
}

// ============================================================
// DNS ADDRESS PARSING
// ============================================================
function parseDnsAddress(address) {
  if (!address) return null;
  const first = address.split(address.includes(",") ? "," : ";")[0].trim();
  if (!first) return null;

  if (first === "local" || first === "localhost") {
    return { type: "local" };
  }

  let m = first.match(/^([a-z][a-z0-9+.-]*):\/\/(.+)$/i);
  let scheme = "", rest = first;
  if (m) { scheme = m[1].toLowerCase(); rest = m[2]; }

  if (scheme === "dhcp") {
    const server = { type: "dhcp" };
    if (rest && rest !== "auto") server.server = rest;
    return server;
  }

  let hostPort = rest, path = "";
  const slash = rest.indexOf("/");
  if (slash !== -1) { hostPort = rest.slice(0, slash); path = rest.slice(slash); }
  let host = hostPort, port = 0;
  const colon = hostPort.lastIndexOf(":");
  if (colon !== -1 && /^\d+$/.test(hostPort.slice(colon + 1))) {
    host = hostPort.slice(0, colon);
    port = parseInt(hostPort.slice(colon + 1), 10);
  }

  const server = {};
  server.type = scheme ? scheme.replace(/\+local$/i, "").toLowerCase() : "udp";
  server.server = host;
  if (port) server.server_port = port;
  if ((server.type === "https" || server.type === "h3") && path && path !== "/") {
    server.path = path;
  }
  return server;
}

const V2RAYN_DNS_PRESETS = {
  bootstrap: ["119.29.29.29", "223.5.5.5", "localhost"],
  direct: ["119.29.29.29", "223.5.5.5", "https://doh.pub/dns-query", "https://dns.alidns.com/dns-query", "localhost"],
  remote: ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query", "https://dns.cloudflare.com/dns-query", "https://doh.dns.sb/dns-query", "https://doh.opendns.com/dns-query", "8.8.8.8", "1.1.1.1", "185.222.222.222", "208.67.222.222", "77.88.8.8"]
};

const ISOLATED_FIELDS = ["ruleSetPath", "bypassApps"];
const PLATFORM_DEFAULTS = {
  windows: {
    ruleSetPath: "C:\\sing-box\\geosite-private.srs",
    bypassApps: ""
  },
  linux: {
    ruleSetPath: "/etc/sing-box/geosite-private.srs",
    bypassApps: ""
  }
};
function defaultRuleSetPath(platform) {
  return (PLATFORM_DEFAULTS[platform] || PLATFORM_DEFAULTS.windows).ruleSetPath;
}

let parsedOutbounds = [];
let lastConfig = null;

// ============================================================
// PROTOCOL PARSERS
// ============================================================

// 1. VLESS (`vless://`)
function parseVlessLink(raw, index) {
  raw = raw.trim();
  const warnings = [];
  if (!raw) return null;

  const m = raw.match(/^vless:\/\/([^@]+)@(?:\[([^\]]+)\]|([^:/?#\s]+)):(\d+)(\?[^#]*)?(#.*)?$/i);
  if (!m) {
    return { ok: false, raw, error: "Doesn't match vless://uuid@host:port shape." };
  }

  const uuid = decodeURIComponent(m[1]);
  const host = normalizePunycodeHost(m[2] || m[3]);
  const isIpv6Host = !!m[2];
  const port = parseInt(m[4], 10);
  const query = new URLSearchParams(m[5] ? m[5].slice(1).replace(/\+/g, "%2B") : "");
  const remarkRaw = m[6] ? decodeURIComponent(m[6].slice(1)) : "";
  const tag = sanitizeTag(remarkRaw || `vless-${index + 1}`, index);

  if (!UUID_RE.test(uuid)) {
    warnings.push(`UUID "${uuid}" doesn't look like a standard UUID — double check the link.`);
  }
  if (!port || port < 1 || port > 65535) {
    warnings.push(`Port "${m[4]}" is out of range.`);
  }

  const networkRaw = (query.get("type") || "tcp").toLowerCase();
  if (["xhttp", "splithttp", "xdrive", "kcp", "mkcp"].includes(networkRaw)) {
    return { ok: false, raw, error: `Transport "${networkRaw}" isn't supported by sing-box — use an Xray core for this link.` };
  }

  let flow = query.get("flow") || "";
  if (flow === "xtls-rprx-vision-udp443") flow = "xtls-rprx-vision";

  const encryption = (query.get("encryption") || "none").toLowerCase();
  if (encryption !== "none") {
    warnings.push(`encryption="${encryption}" is Xray-only — sing-box ignores it.`);
  }
  if (query.get("pcs") || query.get("vcn")) {
    warnings.push("pcs/vcn are Xray-only and have no effect in sing-box.");
  }

  const outbound = {
    type: "vless",
    tag,
    server: host,
    server_port: port,
    uuid,
    packet_encoding: "xudp"
  };

  const { network, transport, transportHost } = buildTransportFromQuery(query, warnings);
  if (transport) outbound.transport = transport;

  const { security, tls } = buildTlsFromQuery(query, outbound.server, transportHost, "none", warnings);
  if (tls) outbound.tls = tls;

  if (flow) {
    if (security !== "reality" && security !== "tls") {
      warnings.push(`"flow=${flow}" normally requires TLS/Reality; the link has security=${security}.`);
    }
    if (network !== "tcp" && network !== "raw") {
      warnings.push(`"flow" only applies to raw TCP transport; this link uses "${network}" and flow will be dropped.`);
    } else {
      outbound.flow = flow;
    }
  }

  return {
    ok: true,
    kind: "outbound",
    protocol: "vless",
    tag,
    name: remarkRaw || tag,
    host: outbound.server,
    isIpv6Host,
    port,
    security,
    network,
    outbound,
    warnings
  };
}

// 2. VMess (`vmess://` — both V2RayN Base64 JSON and SIP/URI format)
function parseVmessLink(raw, index) {
  const warnings = [];
  const body = raw.slice("vmess://".length).trim();
  if (!body) return { ok: false, raw, error: "Empty vmess:// link." };

  // Check if URI format (`vmess://uuid@host:port?...`) vs Base64 JSON
  if (body.includes("@")) {
    const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, "vmess://");
    const auth = parseAuthorityHostPort(authorityAndPath);
    if (!auth) return { ok: false, raw, error: "Doesn't match vmess://uuid@host:port shape." };

    const uuid = decodeURIComponent(auth.userInfo);
    const tag = sanitizeTag(remarkRaw || `vmess-${index + 1}`, index);
    if (!UUID_RE.test(uuid)) warnings.push(`UUID "${uuid}" doesn't look like a standard UUID.`);

    const outbound = {
      type: "vmess",
      tag,
      server: auth.host,
      server_port: auth.port,
      uuid,
      security: query.get("encryption") || query.get("scy") || "auto",
      alter_id: parseInt(query.get("aid") || "0", 10) || 0,
      packet_encoding: "xudp"
    };

    const { network, transport, transportHost } = buildTransportFromQuery(query, warnings);
    if (transport) outbound.transport = transport;

    const { security, tls } = buildTlsFromQuery(query, auth.host, transportHost, "none", warnings);
    if (tls) outbound.tls = tls;

    return {
      ok: true,
      kind: "outbound",
      protocol: "vmess",
      tag,
      name: remarkRaw || tag,
      host: auth.host,
      isIpv6Host: auth.isIpv6Host,
      port: auth.port,
      security,
      network,
      outbound,
      warnings
    };
  }

  // V2RayN JSON Base64 format
  let obj;
  try {
    obj = JSON.parse(decodeBase64Flexible(body));
  } catch {
    return { ok: false, raw, error: "Invalid Base64 JSON in vmess:// link." };
  }

  const host = normalizePunycodeHost(String(obj.add || "").trim());
  const isIpv6Host = host.includes(":");
  const port = parseInt(obj.port, 10);
  const uuid = String(obj.id || "").trim();
  const remarkRaw = String(obj.ps || "").trim();
  const tag = sanitizeTag(remarkRaw || `vmess-${index + 1}`, index);

  if (!host || !port || !uuid) {
    return { ok: false, raw, error: "VMess JSON is missing add, port, or id." };
  }
  if (!UUID_RE.test(uuid)) {
    warnings.push(`UUID "${uuid}" doesn't look like a standard UUID.`);
  }

  const net = String(obj.net || "tcp").toLowerCase();
  if (["kcp", "mkcp", "xhttp", "splithttp"].includes(net)) {
    return { ok: false, raw, error: `Transport "${net}" isn't supported by sing-box.` };
  }

  const fakeQuery = new URLSearchParams();
  fakeQuery.set("type", net);
  if (obj.host) fakeQuery.set("host", String(obj.host));
  if (obj.path) fakeQuery.set("path", String(obj.path));
  if (obj.type && obj.type !== "none") fakeQuery.set("headerType", String(obj.type));
  if (obj.tls) fakeQuery.set("security", String(obj.tls));
  if (obj.sni) fakeQuery.set("sni", String(obj.sni));
  if (obj.fp) fakeQuery.set("fp", String(obj.fp));
  if (obj.alpn) fakeQuery.set("alpn", String(obj.alpn));
  if (obj.allowInsecure === "1" || obj.allowInsecure === true) fakeQuery.set("allowInsecure", "1");

  const outbound = {
    type: "vmess",
    tag,
    server: host,
    server_port: port,
    uuid,
    security: String(obj.scy || "auto"),
    alter_id: parseInt(obj.aid || "0", 10) || 0,
    packet_encoding: "xudp"
  };

  const { network, transport, transportHost } = buildTransportFromQuery(fakeQuery, warnings);
  if (transport) outbound.transport = transport;

  const { security, tls } = buildTlsFromQuery(fakeQuery, host, transportHost, "none", warnings);
  if (tls) outbound.tls = tls;

  return {
    ok: true,
    kind: "outbound",
    protocol: "vmess",
    tag,
    name: remarkRaw || tag,
    host,
    isIpv6Host,
    port,
    security,
    network,
    outbound,
    warnings
  };
}

// 3. Trojan (`trojan://`)
function parseTrojanLink(raw, index) {
  const warnings = [];
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, "trojan://");
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: "Doesn't match trojan://password@host:port shape." };

  const password = decodeURIComponent(auth.userInfo);
  if (!password) return { ok: false, raw, error: "Missing password in trojan:// link." };

  const tag = sanitizeTag(remarkRaw || `trojan-${index + 1}`, index);
  const outbound = {
    type: "trojan",
    tag,
    server: auth.host,
    server_port: auth.port,
    password
  };

  const { network, transport, transportHost } = buildTransportFromQuery(query, warnings);
  if (transport) outbound.transport = transport;

  // Trojan defaults to TLS unless security=none is explicitly specified
  const { security, tls } = buildTlsFromQuery(query, auth.host, transportHost, "tls", warnings);
  if (tls) outbound.tls = tls;

  return {
    ok: true,
    kind: "outbound",
    protocol: "trojan",
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security,
    network,
    outbound,
    warnings
  };
}

// 4. Shadowsocks (`ss://` — SIP002 & Legacy Base64)
function parseShadowsocksLink(raw, index) {
  const warnings = [];
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, "ss://");
  const tag = sanitizeTag(remarkRaw || `ss-${index + 1}`, index);

  let method = "";
  let password = "";
  let host = "";
  let isIpv6Host = false;
  let port = 0;

  if (authorityAndPath.includes("@")) {
    const auth = parseAuthorityHostPort(authorityAndPath);
    if (!auth) return { ok: false, raw, error: "Invalid ss:// host:port format." };
    host = auth.host;
    isIpv6Host = auth.isIpv6Host;
    port = auth.port;

    let userPart = decodeURIComponent(auth.userInfo);
    if (!userPart.includes(":")) {
      try {
        userPart = decodeBase64Flexible(userPart);
      } catch {
        return { ok: false, raw, error: "Could not decode Base64 userinfo in ss:// link." };
      }
    }
    const colon = userPart.indexOf(":");
    if (colon === -1) return { ok: false, raw, error: "Missing method:password in ss:// link." };
    method = userPart.slice(0, colon);
    password = userPart.slice(colon + 1);
  } else {
    // Legacy full-URI base64: ss://base64(method:password@host:port)
    let decoded = "";
    try {
      decoded = decodeBase64Flexible(authorityAndPath);
    } catch {
      return { ok: false, raw, error: "Invalid Base64 in legacy ss:// link." };
    }
    const atIdx = decoded.lastIndexOf("@");
    if (atIdx === -1) return { ok: false, raw, error: "Invalid legacy ss:// payload." };
    const creds = decoded.slice(0, atIdx);
    const hp = decoded.slice(atIdx + 1);
    const colon = creds.indexOf(":");
    if (colon === -1) return { ok: false, raw, error: "Missing method:password in legacy ss:// link." };
    method = creds.slice(0, colon);
    password = creds.slice(colon + 1);

    const parsedHp = parseAuthorityHostPort(hp);
    if (!parsedHp) return { ok: false, raw, error: "Invalid host:port in legacy ss:// link." };
    host = parsedHp.host;
    isIpv6Host = parsedHp.isIpv6Host;
    port = parsedHp.port;
  }

  const outbound = {
    type: "shadowsocks",
    tag,
    server: host,
    server_port: port,
    method,
    password
  };

  const pluginParam = query.get("plugin");
  if (pluginParam) {
    const parts = pluginParam.split(";");
    const pluginName = parts[0].trim();
    const pluginOpts = parts.slice(1).join(";");
    if (pluginName === "obfs-local" || pluginName === "simple-obfs") {
      outbound.plugin = "obfs-local";
      if (pluginOpts) outbound.plugin_opts = pluginOpts;
    } else if (pluginName === "v2ray-plugin") {
      outbound.plugin = "v2ray-plugin";
      if (pluginOpts) outbound.plugin_opts = pluginOpts;
    } else {
      warnings.push(`Shadowsocks plugin "${pluginName}" may not be built into sing-box (only obfs-local and v2ray-plugin are native).`);
    }
  }

  return {
    ok: true,
    kind: "outbound",
    protocol: "shadowsocks",
    tag,
    name: remarkRaw || tag,
    host,
    isIpv6Host,
    port,
    security: "aead",
    network: "tcp+udp",
    outbound,
    warnings
  };
}

// 5. Hysteria2 (`hysteria2://` & `hy2://`)
function parseHysteria2Link(raw, index) {
  const warnings = [];
  const prefix = /^hy2:\/\//i.test(raw) ? "hy2://" : "hysteria2://";
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, prefix);
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: `Doesn't match ${prefix}password@host:port shape.` };

  const password = decodeURIComponent(auth.userInfo);
  const tag = sanitizeTag(remarkRaw || `hy2-${index + 1}`, index);

  const outbound = {
    type: "hysteria2",
    tag,
    server: auth.host,
    server_port: auth.port,
    password
  };

  // Port hopping (`mport=10000-20000` or comma-separated ports)
  const mport = query.get("mport");
  if (mport) {
    outbound.server_ports = mport.split(",").map(p => p.trim().replace("-", ":")).filter(Boolean);
    outbound.hop_interval = query.get("hop_interval") || "30s";
  }

  const upMbps = parseInt(query.get("upmbps") || query.get("up") || "0", 10);
  const downMbps = parseInt(query.get("downmbps") || query.get("down") || "0", 10);
  if (upMbps > 0) outbound.up_mbps = upMbps;
  if (downMbps > 0) outbound.down_mbps = downMbps;

  const obfsType = query.get("obfs");
  const obfsPassword = query.get("obfs-password");
  if (obfsType && obfsType !== "none") {
    outbound.obfs = {
      type: obfsType,
      ...(obfsPassword ? { password: obfsPassword } : {})
    };
  }

  const tls = {
    enabled: true,
    server_name: query.get("sni") || auth.host,
    insecure: query.get("insecure") === "1" || query.get("allowInsecure") === "1"
  };
  const alpn = query.get("alpn");
  if (alpn) tls.alpn = alpn.split(",").map(s => s.trim()).filter(Boolean);
  const pinSha256 = query.get("pinSHA256");
  if (pinSha256) {
    warnings.push("pinSHA256 certificate pinning is not natively mapped to sing-box TLS — standard CA verification or insecure=1 is used.");
  }
  outbound.tls = tls;

  return {
    ok: true,
    kind: "outbound",
    protocol: "hysteria2",
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security: "tls",
    network: "quic",
    outbound,
    warnings
  };
}

// 6. TUIC v5 (`tuic://`)
function parseTuicLink(raw, index) {
  const warnings = [];
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, "tuic://");
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: "Doesn't match tuic://uuid:password@host:port shape." };

  const userInfo = decodeURIComponent(auth.userInfo);
  const colon = userInfo.indexOf(":");
  if (colon === -1) return { ok: false, raw, error: "TUIC URI must contain uuid:password before @." };

  const uuid = userInfo.slice(0, colon);
  const password = userInfo.slice(colon + 1);
  if (!UUID_RE.test(uuid)) warnings.push(`UUID "${uuid}" doesn't look like a standard UUID.`);

  const tag = sanitizeTag(remarkRaw || `tuic-${index + 1}`, index);
  const outbound = {
    type: "tuic",
    tag,
    server: auth.host,
    server_port: auth.port,
    uuid,
    password,
    congestion_control: query.get("congestion_control") || "bbr",
    udp_relay_mode: query.get("udp_relay_mode") || "native"
  };

  if (query.get("reduce_rtt") === "1" || query.get("zero_rtt_handshake") === "1") {
    outbound.zero_rtt_handshake = true;
  }

  const tls = {
    enabled: true,
    server_name: query.get("sni") || auth.host,
    insecure: query.get("allow_insecure") === "1" || query.get("insecure") === "1" || query.get("allowInsecure") === "1"
  };
  if (query.get("disable_sni") === "1") tls.disable_sni = true;
  const alpn = query.get("alpn");
  if (alpn) tls.alpn = alpn.split(",").map(s => s.trim()).filter(Boolean);
  outbound.tls = tls;

  return {
    ok: true,
    kind: "outbound",
    protocol: "tuic",
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security: "tls",
    network: "quic",
    outbound,
    warnings
  };
}

// 7. AnyTLS (`anytls://` — sing-box 1.12+)
function parseAnytlsLink(raw, index) {
  const warnings = [];
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, "anytls://");
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: "Doesn't match anytls://password@host:port shape." };

  const password = decodeURIComponent(auth.userInfo);
  if (!password) return { ok: false, raw, error: "Missing password in anytls:// link." };

  const tag = sanitizeTag(remarkRaw || `anytls-${index + 1}`, index);
  const outbound = {
    type: "anytls",
    tag,
    server: auth.host,
    server_port: auth.port,
    password
  };

  if (query.get("idle_session_check_interval")) {
    outbound.idle_session_check_interval = query.get("idle_session_check_interval");
  }
  if (query.get("idle_session_timeout")) {
    outbound.idle_session_timeout = query.get("idle_session_timeout");
  }
  if (query.get("min_idle_session")) {
    const minIdle = parseInt(query.get("min_idle_session"), 10);
    if (!Number.isNaN(minIdle)) outbound.min_idle_session = minIdle;
  }

  const { security, tls } = buildTlsFromQuery(query, auth.host, "", "tls", warnings);
  if (tls) outbound.tls = tls;

  return {
    ok: true,
    kind: "outbound",
    protocol: "anytls",
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security,
    network: "tcp",
    outbound,
    warnings
  };
}

// 8. NaiveProxy (`naive+https://` & `naive+quic://`)
function parseNaiveLink(raw, index) {
  const warnings = [];
  const isQuic = /^naive\+quic:\/\//i.test(raw);
  const prefix = isQuic ? "naive+quic://" : "naive+https://";
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, prefix);
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: `Doesn't match ${prefix}user:pass@host:port shape.` };

  const userInfo = decodeURIComponent(auth.userInfo);
  const colon = userInfo.indexOf(":");
  const username = colon !== -1 ? userInfo.slice(0, colon) : userInfo;
  const password = colon !== -1 ? userInfo.slice(colon + 1) : "";

  const tag = sanitizeTag(remarkRaw || `naive-${index + 1}`, index);
  const outbound = {
    type: "naive",
    tag,
    server: auth.host,
    server_port: auth.port,
    username,
    password,
    tls: {
      enabled: true,
      server_name: query.get("sni") || auth.host,
      insecure: query.get("insecure") === "1" || query.get("allowInsecure") === "1"
    }
  };
  if (isQuic) {
    outbound.network = "quic";
  }
  const insecureConcurrency = parseInt(query.get("insecure-concurrency") || "0", 10);
  if (insecureConcurrency > 0) outbound.insecure_concurrency = insecureConcurrency;

  return {
    ok: true,
    kind: "outbound",
    protocol: "naive",
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security: "tls",
    network: isQuic ? "quic" : "http2",
    outbound,
    warnings
  };
}

// 9. WireGuard (`wireguard://` & `wg://` — sing-box 1.11+ / 1.14+ `endpoints` format)
function parseWireguardLink(raw, index) {
  const warnings = [];
  const prefix = /^wg:\/\//i.test(raw) ? "wg://" : "wireguard://";
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, prefix);
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: `Doesn't match ${prefix}privatekey@host:port?... shape.` };

  const privateKey = decodeURIComponent(auth.userInfo);
  const publicKey = query.get("publickey") || query.get("pbk") || "";
  if (!privateKey || !publicKey) {
    return { ok: false, raw, error: "WireGuard link requires both private key (before @) and publickey query parameter." };
  }

  const addressParam = query.get("address") || query.get("ip") || "172.16.0.2/32";
  const addresses = addressParam.split(",").map(s => s.trim()).filter(Boolean);

  const tag = sanitizeTag(remarkRaw || `wg-${index + 1}`, index);
  const peer = {
    address: auth.host,
    port: auth.port,
    public_key: publicKey,
    allowed_ips: ["0.0.0.0/0", "::/0"]
  };

  const psk = query.get("presharedkey") || query.get("psk");
  if (psk) peer.pre_shared_key = psk;

  const reserved = query.get("reserved");
  if (reserved) {
    const nums = reserved.split(",").map(n => parseInt(n.trim(), 10)).filter(n => !Number.isNaN(n));
    if (nums.length === 3) peer.reserved = nums;
  }

  const endpoint = {
    type: "wireguard",
    tag,
    system: false,
    address: addresses,
    private_key: privateKey,
    peers: [peer]
  };

  const mtu = parseInt(query.get("mtu") || "0", 10);
  if (mtu > 0) endpoint.mtu = mtu;

  return {
    ok: true,
    kind: "endpoint",
    protocol: "wireguard",
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security: "noise",
    network: "udp",
    endpoint,
    warnings
  };
}

// 10. SOCKS5 (`socks://` / `socks5://`) & HTTP/HTTPS (`http://` / `https://`)
function parseGenericProxyLink(raw, index) {
  const warnings = [];
  const m = raw.match(/^(socks5?|https?):\/\//i);
  const scheme = m[1].toLowerCase();
  const prefix = `${scheme}://`;
  const { authorityAndPath, query, remarkRaw } = splitUriParts(raw, prefix);
  const auth = parseAuthorityHostPort(authorityAndPath);
  if (!auth) return { ok: false, raw, error: `Doesn't match ${prefix}[user:pass@]host:port shape.` };

  let username = "";
  let password = "";
  if (auth.userInfo) {
    let decodedUser = decodeURIComponent(auth.userInfo);
    if (!decodedUser.includes(":") && scheme.startsWith("socks")) {
      try {
        const b64 = decodeBase64Flexible(decodedUser);
        if (b64.includes(":")) decodedUser = b64;
      } catch {
        // treat as plain username
      }
    }
    const colon = decodedUser.indexOf(":");
    if (colon !== -1) {
      username = decodedUser.slice(0, colon);
      password = decodedUser.slice(colon + 1);
    } else {
      username = decodedUser;
    }
  }

  const isSocks = scheme.startsWith("socks");
  const isHttps = scheme === "https";
  const tag = sanitizeTag(remarkRaw || `${scheme}-${index + 1}`, index);

  const outbound = {
    type: isSocks ? "socks" : "http",
    tag,
    server: auth.host,
    server_port: auth.port,
    ...(username ? { username } : {}),
    ...(password ? { password } : {})
  };

  if (isHttps) {
    outbound.tls = {
      enabled: true,
      server_name: query.get("sni") || auth.host,
      insecure: query.get("insecure") === "1" || query.get("allowInsecure") === "1"
    };
  }

  return {
    ok: true,
    kind: "outbound",
    protocol: isSocks ? "socks5" : scheme,
    tag,
    name: remarkRaw || tag,
    host: auth.host,
    isIpv6Host: auth.isIpv6Host,
    port: auth.port,
    security: isHttps ? "tls" : "none",
    network: "tcp",
    outbound,
    warnings
  };
}

// Unified entry point for any supported share link
function parseShareLink(raw, index) {
  raw = (raw || "").trim();
  if (!raw) return null;

  if (/^vless:\/\//i.test(raw)) return parseVlessLink(raw, index);
  if (/^vmess:\/\//i.test(raw)) return parseVmessLink(raw, index);
  if (/^trojan:\/\//i.test(raw)) return parseTrojanLink(raw, index);
  if (/^ss:\/\//i.test(raw)) return parseShadowsocksLink(raw, index);
  if (/^(hysteria2|hy2):\/\//i.test(raw)) return parseHysteria2Link(raw, index);
  if (/^tuic:\/\//i.test(raw)) return parseTuicLink(raw, index);
  if (/^anytls:\/\//i.test(raw)) return parseAnytlsLink(raw, index);
  if (/^naive\+(https|quic):\/\//i.test(raw)) return parseNaiveLink(raw, index);
  if (/^(wireguard|wg):\/\//i.test(raw)) return parseWireguardLink(raw, index);
  if (/^(socks5?|https?):\/\//i.test(raw)) return parseGenericProxyLink(raw, index);

  return {
    ok: false,
    raw,
    error: "Unsupported protocol. Supported: vless://, vmess://, trojan://, ss://, hysteria2://, tuic://, anytls://, naive+https://, wireguard://, socks5://, http(s)://"
  };
}

// Expand raw textarea input, auto-decoding Base64 subscription payloads into individual URIs
function expandShareInput(rawText) {
  const lines = String(rawText || "").split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const expanded = [];
  for (const line of lines) {
    if (SUPPORTED_SCHEMES_RE.test(line)) {
      expanded.push(line);
      continue;
    }
    if (/^[A-Za-z0-9+/=_-]{16,}$/.test(line)) {
      try {
        const decoded = decodeBase64Flexible(line);
        const subLines = decoded.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
        if (subLines.some(sl => SUPPORTED_SCHEMES_RE.test(sl))) {
          expanded.push(...subLines);
          continue;
        }
      } catch {
        // Fall through to standard line handling
      }
    }
    expanded.push(line);
  }
  return expanded;
}

// ============================================================
// CIDR & BYPASS PARSING
// ============================================================
function toSingleAddressPrefix(cidr) {
  const addr = cidr.split("/")[0];
  return addr.includes(":") ? `${addr}/128` : `${addr}/32`;
}

function isValidCidr(value) {
  const v = (value || "").trim();
  const slash = v.lastIndexOf("/");
  if (slash === -1) return false;
  const addr = v.slice(0, slash);
  const prefix = v.slice(slash + 1);
  if (!/^\d+$/.test(prefix)) return false;
  const prefixNum = parseInt(prefix, 10);
  if (addr.includes(":")) {
    return prefixNum >= 0 && prefixNum <= 128 && /^[0-9a-f:]+$/i.test(addr);
  }
  const parts = addr.split(".");
  if (parts.length !== 4) return false;
  if (!parts.every(p => /^\d{1,3}$/.test(p) && parseInt(p, 10) <= 255)) return false;
  return prefixNum >= 0 && prefixNum <= 32;
}

function sanitizeTag(name, index) {
  let t = name.trim().toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!t) t = `proxy-${index + 1}`;
  return t.slice(0, 40);
}

function parseBypassDomains(text) {
  const domain_suffix = [];
  const domain_keyword = [];
  const domain_regex = [];
  const warnings = [];

  function normalizeHost(input) {
    let d = input.trim();
    d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
    d = d.split(/[/?#]/)[0];
    d = d.replace(/:\d+$/, "");
    d = d.replace(/\.$/, "");
    return d.toLowerCase();
  }

  text.split("\n").forEach(raw => {
    let line = raw.trim();
    if (!line || line.startsWith("#")) return;

    if (line.toLowerCase().startsWith("regex:")) {
      const pattern = line.slice(6).trim();
      if (!pattern) { warnings.push("Empty regex rule — skipped."); return; }
      try { new RegExp(pattern); domain_regex.push(pattern); }
      catch { warnings.push(`Bypass rule "${line}" isn't a valid regular expression — skipped.`); }
      return;
    }

    if (line.toLowerCase().startsWith("keyword:")) {
      const kw = line.slice(8).trim().toLowerCase();
      if (kw) domain_keyword.push(kw); else warnings.push("Empty keyword rule — skipped.");
      return;
    }

    let subdomainsOnly = false;
    if (line.startsWith("*.")) { subdomainsOnly = true; line = line.slice(2); }
    else if (line.startsWith(".")) { subdomainsOnly = true; line = line.slice(1); }

    const host = normalizeHost(line);
    if (!host) { warnings.push(`Bypass rule "${raw.trim()}" didn't leave a usable domain after cleanup — skipped.`); return; }
    if (!/^[a-z0-9.-]+$/.test(host) || !host.includes(".")) {
      warnings.push(`"${raw.trim()}" doesn't look like a plain domain — kept as-is, double check it.`);
    }
    domain_suffix.push(subdomainsOnly ? `.${host}` : host);
  });

  return { domain_suffix, domain_keyword, domain_regex, warnings };
}

function parseBypassApps(text, platform) {
  const processNames = [];
  const warnings = [];

  text.split("\n").forEach(raw => {
    let line = raw.trim();
    if (!line || line.startsWith("#")) return;

    line = line.replace(/^["']|["']$/g, "");
    const base = line.split(/[\\/]/).pop().trim();
    if (!base) { warnings.push(`Bypass app rule "${raw.trim()}" didn't leave a usable name — skipped.`); return; }
    if (platform === "linux") {
      if (/\.exe$/i.test(base)) {
        warnings.push(`"${base}" has a .exe extension — Linux process names usually don't.`);
      }
      if (base.length > 15) {
        warnings.push(`"${base}" is longer than 15 characters — Linux truncates process names to 15 chars in /proc.`);
      }
    } else if (!/\.exe$/i.test(base)) {
      warnings.push(`"${base}" doesn't end in .exe — process_name matching needs the exact executable file name on Windows.`);
    }
    processNames.push(base);
  });

  return { processNames: [...new Set(processNames)], warnings };
}

// ============================================================
// CONFIG BUILDER (sing-box 1.14 / 1.15+ compliant)
// ============================================================
function buildConfig(entries, opts) {
  const okEntries = entries.filter(e => e.ok);

  const muxSupported = ["vless", "vmess", "trojan", "shadowsocks"];

  function applyOutboundEnhancements(ob) {
    // TLS ClientHello Fragment & Record Fragment (on outbounds with TLS enabled)
    if (ob.tls && ob.tls.enabled) {
      if (opts.tlsFragment) {
        ob.tls.fragment = true;
        if (opts.tlsFragmentFallback && opts.tlsFragmentFallback.trim()) {
          ob.tls.fragment_fallback_delay = opts.tlsFragmentFallback.trim();
        }
      }
      if (opts.tlsRecordFragment) {
        ob.tls.record_fragment = true;
      }
    }

    // Multiplex + TCP Brutal (VLESS without XTLS vision flow, VMess, Trojan, Shadowsocks)
    const hasXtlsFlow = ob.type === "vless" && ob.flow && ob.flow.includes("vision");
    if (opts.muxEnable && muxSupported.includes(ob.type) && !hasXtlsFlow) {
      const mux = {
        enabled: true,
        protocol: opts.muxProtocol || "h2mux",
        padding: !!opts.muxPadding
      };
      if (opts.brutalEnable) {
        mux.brutal = {
          enabled: true,
          up_mbps: Math.max(1, parseInt(opts.brutalUpMbps, 10) || 100),
          down_mbps: Math.max(1, parseInt(opts.brutalDownMbps, 10) || 100)
        };
      } else {
        mux.max_connections = Math.max(1, parseInt(opts.muxMaxConnections, 10) || 4);
      }
      ob.multiplex = mux;
    }
    return ob;
  }

  // Separate standard outbounds from endpoints (e.g. WireGuard in sing-box 1.11+)
  const outbounds = [];
  const endpoints = [];
  const allNodes = []; // preserves order for selector / urltest tags

  okEntries.forEach(e => {
    if (e.kind === "endpoint" && e.endpoint) {
      const ep = JSON.parse(JSON.stringify(e.endpoint));
      endpoints.push(ep);
      allNodes.push({ kind: "endpoint", ref: ep });
    } else if (e.outbound) {
      const ob = JSON.parse(JSON.stringify(e.outbound));
      if (opts.forceFingerprint && ob.tls && ob.tls.enabled && !ob.tls.utls) {
        ob.tls.utls = { enabled: true, fingerprint: opts.forceFingerprint };
      }
      applyOutboundEnhancements(ob);
      outbounds.push(ob);
      allNodes.push({ kind: "outbound", ref: ob });
    }
  });

  const bypass = opts.bypass || { domain_suffix: [], domain_keyword: [], domain_regex: [] };
  const hasBypass = bypass.domain_suffix.length || bypass.domain_keyword.length || bypass.domain_regex.length;
  const bypassFields = {};
  if (bypass.domain_suffix.length) bypassFields.domain_suffix = bypass.domain_suffix;
  if (bypass.domain_keyword.length) bypassFields.domain_keyword = bypass.domain_keyword;
  if (bypass.domain_regex.length) bypassFields.domain_regex = bypass.domain_regex;

  const bypassApps = opts.bypassApps || { processNames: [] };
  const hasBypassApps = bypassApps.processNames.length > 0;

  // Dedupe tags across both outbounds and endpoints
  const seen = new Map([["proxy", 1], ["proxy-auto", 1], ["auto", 1], ["direct", 1]]);
  allNodes.forEach(node => {
    const base = node.ref.tag;
    let n = seen.get(base) || 0;
    if (n > 0) node.ref.tag = `${base}-${n + 1}`;
    seen.set(base, n + 1);
  });

  const proxyTag = "proxy";
  const totalNodes = allNodes.length;
  const useGroup = totalNodes > 1;

  // ---------- DNS ----------
  const bootstrapAddr = opts.bootstrapDns === "custom" ? opts.bootstrapDnsCustom
    : opts.bootstrapDns === "system" ? "local"
    : opts.bootstrapDns;
  const directAddr = opts.directDns === "custom" ? opts.directDnsCustom
    : opts.directDns === "system" ? "local"
    : opts.directDns;
  const remoteAddr = opts.remoteDns === "custom" ? opts.remoteDnsCustom : opts.remoteDns;

  const bootstrapDns = parseDnsAddress(bootstrapAddr) || { type: "local" };
  bootstrapDns.tag = "bootstrap_dns";

  const directDns = parseDnsAddress(directAddr) || { type: "local" };
  directDns.tag = "direct_dns";
  if (directDns.type !== "local" && directDns.type !== "dhcp") {
    directDns.domain_resolver = "bootstrap_dns";
  }

  const remoteDns = parseDnsAddress(remoteAddr) || { type: "https", server: "cloudflare-dns.com", path: "/dns-query" };
  remoteDns.tag = "remote_dns";
  remoteDns.detour = proxyTag;
  if (remoteDns.type !== "local" && remoteDns.type !== "dhcp") {
    remoteDns.domain_resolver = "bootstrap_dns";
  }

  const hostsEntries = { ...V2RAYN_PREDEFINED_HOSTS };
  if (opts.remoteDns === "custom" && opts.remoteDnsCustom && remoteDns.server) {
    hostsEntries[remoteDns.server] = hostsEntries[remoteDns.server] || [];
  }
  if (opts.directDns === "custom" && opts.directDnsCustom && directDns.server) {
    hostsEntries[directDns.server] = hostsEntries[directDns.server] || [];
  }

  [bootstrapDns, remoteDns, directDns].forEach(s => {
    if (s.server && hostsEntries[s.server]) s.domain_resolver = "hosts_dns";
  });

  const dnsServers = [bootstrapDns, remoteDns, directDns, {
    predefined: hostsEntries,
    type: "hosts",
    tag: "hosts_dns"
  }];

  if (opts.fakeIpEnable) {
    const fakeIpServer = {
      type: "fakeip",
      tag: "fakeip_dns",
      inet4_range: (opts.fakeIpInet4 || "198.18.0.0/15").trim()
    };
    if (!opts.blockIpv6 && opts.fakeIpInet6 && opts.fakeIpInet6.trim()) {
      fakeIpServer.inet6_range = opts.fakeIpInet6.trim();
    }
    dnsServers.push(fakeIpServer);
  }

  const strategy = opts.dnsStrategy || undefined;
  const remoteQueryServer = opts.fakeIpEnable ? "fakeip_dns" : "remote_dns";

  const isLiteralIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(":");
  const protectDomains = [...new Set(okEntries.map(e => e.host).filter(h => h && !isLiteralIp(h)))];

  const dnsRules = [
    { server: "hosts_dns", preferred_by: "hosts_dns" }
  ];
  if (protectDomains.length) {
    dnsRules.push({ server: "direct_dns", strategy, domain: protectDomains });
  }
  dnsRules.push(
    { server: remoteQueryServer, strategy, clash_mode: "Global" },
    { server: "direct_dns", strategy, clash_mode: "Direct" }
  );

  const echViaDns = outbounds.some(o => o.tls && o.tls.ech && !o.tls.ech.config);
  if (!echViaDns) {
    dnsRules.push({ action: "predefined", rcode: "NOERROR", query_type: [64, 65] });
  }
  if (opts.blockAaaaQuery) {
    dnsRules.push({ query_type: [28], action: "predefined", rcode: "NOERROR" });
  }
  if (hasBypass) {
    dnsRules.push({ server: "direct_dns", strategy, ...bypassFields });
  }
  if (hasBypassApps) {
    dnsRules.push({ server: "direct_dns", strategy, process_name: bypassApps.processNames });
  }
  if (opts.useGeositePrivate) {
    dnsRules.push({ server: "direct_dns", strategy, rule_set: ["geosite-private"] });
  }
  if (opts.fakeIpEnable) {
    dnsRules.push({ query_type: ["A", "AAAA"], server: "fakeip_dns" });
  }

  const dns = {
    servers: dnsServers,
    rules: dnsRules,
    final: "remote_dns"
  };

  // ---------- inbounds ----------
  const inbounds = [];
  if (opts.socksEnable) {
    inbounds.push({
      type: "mixed",
      tag: "socks",
      listen: "127.0.0.1",
      listen_port: opts.socksPort
    });
  }
  const tunInbound = {
    type: "tun",
    tag: "tun",
    interface_name: opts.tunName,
    address: [opts.tunAddr],
    mtu: opts.tunMtu,
    auto_route: true,
    strict_route: opts.strictRoute
  };
  if (opts.platform === "linux" && opts.autoRedirect) {
    tunInbound.auto_redirect = true;
  }
  if (opts.endpointIndependentNat) {
    tunInbound.endpoint_independent_nat = true;
  }
  if (opts.tunStack && opts.tunStack !== "default") {
    tunInbound.stack = opts.tunStack;
  }
  inbounds.push(tunInbound);

  // ---------- outbounds & endpoints ----------
  const finalOutbounds = [...outbounds];
  if (useGroup) {
    const nodeTags = allNodes.map(n => n.ref.tag);
    const groupMode = opts.groupMode || "urltest-selector";
    const urltestUrl = (opts.urltestUrl || "https://www.gstatic.com/generate_204").trim();
    const urltestInterval = (opts.urltestInterval || "3m").trim();
    const urltestTolerance = Math.max(0, parseInt(opts.urltestTolerance, 10) || 50);

    if (groupMode === "urltest") {
      finalOutbounds.unshift({
        type: "urltest",
        tag: proxyTag,
        outbounds: nodeTags,
        url: urltestUrl,
        interval: urltestInterval,
        tolerance: urltestTolerance,
        interrupt_exist_connections: false
      });
    } else if (groupMode === "selector") {
      finalOutbounds.unshift({
        type: "selector",
        tag: proxyTag,
        outbounds: nodeTags,
        default: nodeTags[0],
        interrupt_exist_connections: false
      });
    } else {
      const autoTag = `${proxyTag}-auto`;
      finalOutbounds.unshift(
        {
          type: "selector",
          tag: proxyTag,
          outbounds: [autoTag, ...nodeTags],
          default: autoTag,
          interrupt_exist_connections: false
        },
        {
          type: "urltest",
          tag: autoTag,
          outbounds: nodeTags,
          url: urltestUrl,
          interval: urltestInterval,
          tolerance: urltestTolerance,
          interrupt_exist_connections: false
        }
      );
    }
  } else if (totalNodes === 1) {
    // Rename the single node (whether outbound or WireGuard endpoint) to "proxy"
    allNodes[0].ref.tag = proxyTag;
  }
  finalOutbounds.push({ type: "direct", tag: "direct" });

  // ---------- route ----------
  const ruleSetHttpClientDetour = opts.ruleSetHttpClient === "proxy" ? proxyTag : "direct";
  const ruleSet = opts.ruleSetMode === "remote"
    ? {
        tag: "geosite-private",
        type: "remote",
        format: "binary",
        url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs",
        http_client: SRS_HTTP_CLIENT_TAG
      }
    : {
        tag: "geosite-private",
        type: "local",
        format: "binary",
        path: opts.ruleSetPath
      };

  const routeRules = [];
  routeRules.push(
    { network: ["udp"], port: [135, 137, 138, 139, 5353], action: "reject" },
    { ip_cidr: ["224.0.0.0/3", "ff00::/8"], action: "reject" }
  );
  const tunAddrs = [opts.tunAddr].filter(Boolean).map(toSingleAddressPrefix);
  if (tunAddrs.length) {
    routeRules.push({ ip_cidr: tunAddrs, action: "reject", method: "drop" });
  }

  const selfExe = opts.platform === "linux" ? "sing-box" : "sing-box.exe";
  routeRules.push({ port: [53], action: "hijack-dns", process_name: [selfExe] });
  routeRules.push({ outbound: "direct", process_name: [selfExe] });

  const icmp = opts.icmpRouting || "rule";
  if (icmp === "direct") {
    routeRules.push({ network: ["icmp"], outbound: "direct" });
  } else if (icmp !== "rule") {
    const method = icmp === "unreachable" ? "default" : icmp === "drop" ? "drop" : "reply";
    routeRules.push({ network: ["icmp"], action: "reject", method });
  }

  if (opts.sniffEnable !== false) {
    const sniffRule = { action: "sniff" };
    if (opts.sniffOverride) sniffRule.override_destination = true;
    routeRules.push(sniffRule);
  }
  routeRules.push({
    type: "logical", mode: "or",
    rules: [{ port: [53] }, { protocol: ["dns"] }],
    action: "hijack-dns"
  });
  if (FIXED_TLS_FRAGMENT) {
    routeRules.push({ protocol: ["tls"], action: "route-options", tls_record_fragment: true });
  }
  routeRules.push(
    { outbound: "direct", clash_mode: "Direct" },
    { outbound: proxyTag, clash_mode: "Global" }
  );
  if (opts.blockQuic) {
    routeRules.push({ network: ["udp"], port: [443], action: "reject" });
  }
  if (opts.blockIpv6) {
    routeRules.push({ ip_version: 6, action: "reject" });
  }
  routeRules.push({ outbound: "direct", ip_is_private: true });
  if (hasBypass) {
    routeRules.push({ outbound: "direct", ...bypassFields });
  }
  if (hasBypassApps) {
    routeRules.push({ outbound: "direct", process_name: bypassApps.processNames });
  }
  if (opts.useGeositePrivate) {
    routeRules.push({ outbound: "direct", rule_set: ["geosite-private"] });
  }
  routeRules.push({ outbound: proxyTag, port_range: ["0:65535"] });

  const route = {
    default_domain_resolver: { server: "direct_dns", strategy: opts.dnsStrategy || undefined },
    auto_detect_interface: true,
    rules: routeRules,
    final: proxyTag
  };
  if (opts.useGeositePrivate) {
    route.rule_set = [ruleSet];
    if (opts.ruleSetMode === "remote") {
      route.default_http_client = SRS_HTTP_CLIENT_TAG;
    }
  }

  // ---------- experimental ----------
  const experimental = {};
  if (opts.cacheFile) {
    experimental.cache_file = {
      enabled: true,
      path: "cache.db",
      store_dns: opts.storeDns !== false,
      store_fakeip: opts.fakeIpEnable ? (opts.storeFakeip !== false) : false
    };
  }
  if (opts.clashApi) {
    experimental.clash_api = { external_controller: `127.0.0.1:${opts.clashPort}` };
    if (opts.clashSecret) experimental.clash_api.secret = opts.clashSecret;
  }

  const config = {
    log: { level: opts.logLevel, timestamp: true }
  };
  if (opts.ntpEnable) {
    config.ntp = {
      enabled: true,
      server: (opts.ntpServer || "time.apple.com").trim(),
      interval: (opts.ntpInterval || "30m").trim()
    };
  }
  config.dns = dns;
  config.inbounds = inbounds;
  config.outbounds = finalOutbounds;
  config.endpoints = endpoints;
  config.route = route;
  if (opts.useGeositePrivate && opts.ruleSetMode === "remote") {
    config.http_clients = [{ tag: SRS_HTTP_CLIENT_TAG, detour: ruleSetHttpClientDetour }];
  }
  config.experimental = experimental;

  return config;
}

// ============================================================
// JSON SYNTAX HIGHLIGHT
// ============================================================
function highlightJson(json) {
  const esc = json.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return esc.replace(
    /("(\\.|[^"\\])*"(\s*:)?|\b(true|false|null)\b|-?\d+\.?\d*(e[+-]?\d+)?)/gi,
    (match) => {
      if (/^"/.test(match)) {
        return /:$/.test(match)
          ? `<span class="tok-key">${match.slice(0, -1)}</span><span class="tok-punc">:</span>`
          : `<span class="tok-str">${match}</span>`;
      }
      if (/true|false/.test(match)) return `<span class="tok-bool">${match}</span>`;
      if (/null/.test(match)) return `<span class="tok-punc">${match}</span>`;
      return `<span class="tok-num">${match}</span>`;
    }
  );
}

function renderHighlightedWithLines(json) {
  return highlightJson(json)
    .split("\n")
    .map((line, i) => `<span class="code-line"><span class="line-no">${i + 1}</span><span class="line-body">${line}</span></span>`)
    .join("\n");
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    parseShareLink, parseVlessLink, parseVmessLink, parseTrojanLink,
    parseShadowsocksLink, parseHysteria2Link, parseTuicLink,
    parseAnytlsLink, parseNaiveLink, parseWireguardLink, parseGenericProxyLink,
    buildConfig, parseDnsAddress, parseBypassDomains,
    parseBypassApps, toSingleAddressPrefix, sanitizeTag, isValidCidr,
    highlightJson, expandShareInput, V2RAYN_PREDEFINED_HOSTS, V2RAYN_DNS_PRESETS
  };
}

// ============================================================
// UI WIRING
// ============================================================
if (typeof document !== "undefined") {
const els = {
  input: document.getElementById("vlessInput"),
  parseBtn: document.getElementById("parseBtn"),
  sampleBtn: document.getElementById("sampleBtn"),
  parseStatus: document.getElementById("parseStatus"),
  linkResults: document.getElementById("linkResults"),
  output: document.getElementById("output"),
  outputCode: document.getElementById("outputCode"),
  copyBtn: document.getElementById("copyBtn"),
  downloadBtn: document.getElementById("downloadBtn"),
  warnings: document.getElementById("warnings"),
};

const optionEls = {
  platform: document.getElementById("optPlatform"),
  groupMode: document.getElementById("optGroupMode"),
  urltestUrl: document.getElementById("optUrltestUrl"),
  urltestInterval: document.getElementById("optUrltestInterval"),
  urltestTolerance: document.getElementById("optUrltestTolerance"),
  bootstrapDns: document.getElementById("optBootstrapDns"),
  bootstrapDnsCustom: document.getElementById("optBootstrapDnsCustom"),
  directDns: document.getElementById("optDirectDns"),
  directDnsCustom: document.getElementById("optDirectDnsCustom"),
  remoteDns: document.getElementById("optRemoteDns"),
  remoteDnsCustom: document.getElementById("optRemoteDnsCustom"),
  fakeIpEnable: document.getElementById("optFakeIpEnable"),
  fakeIpInet4: document.getElementById("optFakeIpInet4"),
  fakeIpInet6: document.getElementById("optFakeIpInet6"),
  ntpEnable: document.getElementById("optNtpEnable"),
  ntpServer: document.getElementById("optNtpServer"),
  ntpInterval: document.getElementById("optNtpInterval"),
  blockQuic: document.getElementById("optBlockQuic"),
  blockIpv6: document.getElementById("optBlockIpv6"),
  blockAaaaQuery: document.getElementById("optBlockAaaaQuery"),
  sniffEnable: document.getElementById("optSniffEnable"),
  sniffOverride: document.getElementById("optSniffOverride"),
  tunAddr: document.getElementById("optTunAddr"),
  tunStack: document.getElementById("optTunStack"),
  strictRoute: document.getElementById("optStrictRoute"),
  autoRedirect: document.getElementById("optAutoRedirect"),
  endpointIndependentNat: document.getElementById("optEndpointIndependentNat"),
  tlsFragment: document.getElementById("optTlsFragment"),
  tlsFragmentFallback: document.getElementById("optTlsFragmentFallback"),
  tlsRecordFragment: document.getElementById("optTlsRecordFragment"),
  muxEnable: document.getElementById("optMuxEnable"),
  muxProtocol: document.getElementById("optMuxProtocol"),
  muxMaxConnections: document.getElementById("optMuxMaxConnections"),
  muxPadding: document.getElementById("optMuxPadding"),
  brutalEnable: document.getElementById("optBrutalEnable"),
  brutalUpMbps: document.getElementById("optBrutalUpMbps"),
  brutalDownMbps: document.getElementById("optBrutalDownMbps"),
  socksEnable: document.getElementById("optSocksEnable"),
  socksPort: document.getElementById("optSocksPort"),
  clashApi: document.getElementById("optClashApi"),
  clashPort: document.getElementById("optClashPort"),
  clashSecret: document.getElementById("optClashSecret"),
  ruleSetMode: document.getElementById("optRuleSetMode"),
  ruleSetHttpClient: document.getElementById("optRuleSetHttpClient"),
  useGeositePrivate: document.getElementById("optUseGeositePrivate"),
  ruleSetPath: document.getElementById("optRuleSetPath"),
  cacheFile: document.getElementById("optCacheFile"),
  storeDns: document.getElementById("optStoreDns"),
  storeFakeip: document.getElementById("optStoreFakeip"),
  bypassDomains: document.getElementById("optBypassDomains"),
  bypassApps: document.getElementById("optBypassApps"),
};

const urlParams = new URLSearchParams(window.location.search);
const initialOsParam = (urlParams.get("os") || window.location.hash.replace("#", "")).toLowerCase();
const INITIAL_PLATFORM = (initialOsParam === "linux" || initialOsParam === "windows")
  ? initialOsParam
  : (optionEls.platform.value || "windows");
optionEls.platform.value = INITIAL_PLATFORM;

const platformProfiles = {
  windows: { ...PLATFORM_DEFAULTS.windows },
  linux: { ...PLATFORM_DEFAULTS.linux }
};
let currentPlatformTracker = INITIAL_PLATFORM;

function syncCurrentPlatformProfile() {
  const p = platformProfiles[currentPlatformTracker] || (platformProfiles[currentPlatformTracker] = {});
  ISOLATED_FIELDS.forEach(key => {
    const el = optionEls[key];
    if (el) p[key] = getOptionValue(el);
  });
}

function loadPlatformProfile(platform) {
  const defaults = PLATFORM_DEFAULTS[platform] || PLATFORM_DEFAULTS.windows;
  const p = platformProfiles[platform] || defaults;
  ISOLATED_FIELDS.forEach(key => {
    const el = optionEls[key];
    if (el) setOptionValue(el, key in p ? p[key] : defaults[key]);
  });
}

function switchPlatformProfile(newPlatform) {
  if (newPlatform === currentPlatformTracker) return;
  syncCurrentPlatformProfile();
  loadPlatformProfile(newPlatform);
  currentPlatformTracker = newPlatform;
}

const SETTINGS_STORAGE_KEY = "configforge:options:v2";

const defaultOptionValues = {};
Object.entries(optionEls).forEach(([key, el]) => {
  if (!el) return;
  defaultOptionValues[key] = el.type === "checkbox" ? el.checked : el.value;
});

function getOptionValue(el) {
  return el.type === "checkbox" ? el.checked : el.value;
}
function setOptionValue(el, value) {
  if (el.type === "checkbox") el.checked = !!value;
  else el.value = value;
}

function saveSettings() {
  try {
    syncCurrentPlatformProfile();
    const snapshot = {};
    Object.entries(optionEls).forEach(([key, el]) => {
      if (el) snapshot[key] = getOptionValue(el);
    });
    snapshot.__platformProfiles = platformProfiles;
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(snapshot));
    flashSettingsStatus("Saved");
  } catch {
    // ignore storage errors
  }
}

function restoreSettings() {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return false;
    const snapshot = JSON.parse(raw);
    Object.entries(optionEls).forEach(([key, el]) => {
      if (el && key in snapshot) setOptionValue(el, snapshot[key]);
    });
    if (snapshot.__platformProfiles) {
      Object.assign(platformProfiles.windows, snapshot.__platformProfiles.windows || {});
      Object.assign(platformProfiles.linux, snapshot.__platformProfiles.linux || {});
    }
    const activeOs = (initialOsParam === "linux" || initialOsParam === "windows")
      ? initialOsParam
      : (snapshot.platform === "linux" ? "linux" : "windows");
    setOptionValue(optionEls.platform, activeOs);
    currentPlatformTracker = activeOs;
    loadPlatformProfile(currentPlatformTracker);
    return true;
  } catch {
    return false;
  }
}

function resetSettingsToDefaults() {
  const activeOs = optionEls.platform.value || "windows";
  Object.entries(optionEls).forEach(([key, el]) => {
    if (el) setOptionValue(el, defaultOptionValues[key]);
  });
  setOptionValue(optionEls.platform, activeOs);
  platformProfiles[activeOs] = { ...PLATFORM_DEFAULTS[activeOs] };
  currentPlatformTracker = activeOs;
  applyConditionalVisibility();
  applyPlatformDefaults();
  regenerate();
  saveSettings();
  flashSettingsStatus("Reset to defaults");
}

let settingsStatusTimer = null;
function flashSettingsStatus(text) {
  const el = document.getElementById("settingsStatus");
  if (!el) return;
  el.textContent = text;
  el.className = "parse-status ok";
  clearTimeout(settingsStatusTimer);
  settingsStatusTimer = setTimeout(() => { el.textContent = ""; }, 1800);
}

function setHidden(id, isHidden) {
  const el = document.getElementById(id);
  if (el) el.hidden = !!isHidden;
}

function applyConditionalVisibility() {
  optionEls.remoteDnsCustom.hidden = optionEls.remoteDns.value !== "custom";
  optionEls.bootstrapDnsCustom.hidden = optionEls.bootstrapDns.value !== "custom";
  optionEls.directDnsCustom.hidden = optionEls.directDns.value !== "custom";

  // Multi-node urltest fields
  if (optionEls.groupMode) {
    setHidden("urltestFieldsBox", optionEls.groupMode.value === "selector");
  }

  // FakeIP fields
  if (optionEls.fakeIpEnable) {
    setHidden("fakeIpFieldsRow", !optionEls.fakeIpEnable.checked);
  }

  // NTP fields
  if (optionEls.ntpEnable) {
    setHidden("ntpFieldsRow", !optionEls.ntpEnable.checked);
  }

  // Sniff override opacity
  const sniffOverrideRow = document.getElementById("sniffOverrideRow");
  if (sniffOverrideRow && optionEls.sniffEnable) {
    sniffOverrideRow.style.opacity = optionEls.sniffEnable.checked ? "1" : "0.4";
  }

  // TLS fragment fallback
  if (optionEls.tlsFragment) {
    setHidden("tlsFragmentFallbackRow", !optionEls.tlsFragment.checked);
  }

  // Multiplex & Brutal
  if (optionEls.muxEnable) {
    setHidden("muxFieldsRow", !optionEls.muxEnable.checked);
  }
  if (optionEls.brutalEnable) {
    setHidden("brutalFieldsRow", !optionEls.brutalEnable.checked);
    if (optionEls.muxMaxConnections) {
      optionEls.muxMaxConnections.disabled = !!optionEls.brutalEnable.checked;
    }
  }

  // Rule sets & Cache file
  const geositeOn = optionEls.useGeositePrivate.checked;
  const isRemoteRuleSet = optionEls.ruleSetMode.value === "remote";
  setHidden("ruleSetModeRow", !geositeOn);
  setHidden("ruleSetHttpClientRow", !geositeOn || !isRemoteRuleSet);
  optionEls.ruleSetPath.hidden = !geositeOn || isRemoteRuleSet;

  if (optionEls.cacheFile) {
    setHidden("cacheSubOptionsRow", !optionEls.cacheFile.checked);
  }

  document.getElementById("socksPortRow").style.opacity = optionEls.socksEnable.checked ? "1" : "0.4";
  const clashOn = optionEls.clashApi.checked;
  document.getElementById("clashPortRow").style.opacity = clashOn ? "1" : "0.4";
  document.getElementById("clashSecretRow").style.opacity = clashOn ? "1" : "0.4";
}

function applyPlatformDefaults() {
  const platform = optionEls.platform.value;
  const isLinux = platform === "linux";

  document.querySelectorAll("#osSwitchNav .os-btn").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.os === platform);
  });
  setHidden("autoRedirectRow", !isLinux);
  document.title = `Config Forge — sing-box 1.14–1.17+ Workbench (${isLinux ? "Linux" : "Windows"})`;

  const pill = document.getElementById("platformPill");
  if (pill) pill.textContent = `sing-box · ${isLinux ? "linux" : "windows"}`;

  const hint = document.getElementById("platformHint");
  if (hint) {
    hint.textContent = isLinux
      ? "TUN mode needs root, or CAP_NET_ADMIN/CAP_NET_RAW (+CAP_SYS_PTRACE for bypass apps) via setcap."
      : "TUN mode needs Administrator — run sing-box as admin.";
  }

  const bLabel = document.getElementById("bypassAppsLabel");
  if (bLabel) bLabel.textContent = isLinux ? "Bypass applications — one Linux process name per line" : "Bypass applications — one Windows executable per line";

  const bHint = document.getElementById("bypassAppsHint");
  if (bHint) {
    bHint.innerHTML = isLinux
      ? 'Matches by process name (e.g. <code>steam</code>). Names truncate to 15 chars.'
      : 'Matches by process name (e.g. <code>steam.exe</code>).';
  }

  optionEls.bypassApps.placeholder = isLinux
    ? "steam\ndiscord\n/usr/bin/some-launcher"
    : "steam.exe\nEpicGamesLauncher.exe\nC:\\Program Files\\App\\app.exe";

  const lede = document.getElementById("ledeText");
  if (lede) {
    lede.innerHTML = `Paste share links (<code>vless://</code>, <code>vmess://</code>, <code>trojan://</code>, <code>ss://</code>, <code>hysteria2://</code>, <code>tuic://</code>, <code>anytls://</code>, <code>wireguard://</code>, etc.) to generate a sing-box config for ${isLinux ? "Linux" : "Windows"}. Runs entirely in this tab.`;
  }
}

function readOptions() {
  return {
    platform: optionEls.platform.value,
    groupMode: optionEls.groupMode ? optionEls.groupMode.value : "urltest-selector",
    urltestUrl: optionEls.urltestUrl ? optionEls.urltestUrl.value.trim() : "https://www.gstatic.com/generate_204",
    urltestInterval: optionEls.urltestInterval ? optionEls.urltestInterval.value.trim() : "3m",
    urltestTolerance: optionEls.urltestTolerance ? parseInt(optionEls.urltestTolerance.value, 10) : 50,
    remoteDns: optionEls.remoteDns.value,
    remoteDnsCustom: optionEls.remoteDnsCustom.value.trim(),
    bootstrapDns: optionEls.bootstrapDns.value,
    bootstrapDnsCustom: optionEls.bootstrapDnsCustom.value.trim(),
    directDns: optionEls.directDns.value,
    directDnsCustom: optionEls.directDnsCustom.value.trim(),
    fakeIpEnable: optionEls.fakeIpEnable ? optionEls.fakeIpEnable.checked : false,
    fakeIpInet4: optionEls.fakeIpInet4 ? optionEls.fakeIpInet4.value.trim() : "198.18.0.0/15",
    fakeIpInet6: optionEls.fakeIpInet6 ? optionEls.fakeIpInet6.value.trim() : "fc00::/18",
    ntpEnable: optionEls.ntpEnable ? optionEls.ntpEnable.checked : false,
    ntpServer: optionEls.ntpServer ? optionEls.ntpServer.value.trim() : "time.apple.com",
    ntpInterval: optionEls.ntpInterval ? optionEls.ntpInterval.value.trim() : "30m",
    dnsStrategy: FIXED_DNS_STRATEGY,
    forceFingerprint: FIXED_FORCE_FINGERPRINT,
    blockQuic: optionEls.blockQuic.checked,
    blockIpv6: optionEls.blockIpv6.checked,
    blockAaaaQuery: optionEls.blockAaaaQuery.checked,
    sniffEnable: optionEls.sniffEnable ? optionEls.sniffEnable.checked : true,
    sniffOverride: optionEls.sniffOverride ? optionEls.sniffOverride.checked : false,
    tunName: FIXED_TUN_NAME,
    tunAddr: optionEls.tunAddr.value.trim() || "172.18.0.1/30",
    tunMtu: FIXED_TUN_MTU,
    tunStack: optionEls.tunStack.value,
    strictRoute: optionEls.strictRoute.checked,
    autoRedirect: optionEls.autoRedirect ? optionEls.autoRedirect.checked : false,
    endpointIndependentNat: optionEls.endpointIndependentNat ? optionEls.endpointIndependentNat.checked : false,
    tlsFragment: optionEls.tlsFragment ? optionEls.tlsFragment.checked : false,
    tlsFragmentFallback: optionEls.tlsFragmentFallback ? optionEls.tlsFragmentFallback.value.trim() : "500ms",
    tlsRecordFragment: optionEls.tlsRecordFragment ? optionEls.tlsRecordFragment.checked : false,
    muxEnable: optionEls.muxEnable ? optionEls.muxEnable.checked : false,
    muxProtocol: optionEls.muxProtocol ? optionEls.muxProtocol.value : "h2mux",
    muxMaxConnections: optionEls.muxMaxConnections ? parseInt(optionEls.muxMaxConnections.value, 10) : 4,
    muxPadding: optionEls.muxPadding ? optionEls.muxPadding.checked : false,
    brutalEnable: optionEls.brutalEnable ? optionEls.brutalEnable.checked : false,
    brutalUpMbps: optionEls.brutalUpMbps ? parseInt(optionEls.brutalUpMbps.value, 10) : 100,
    brutalDownMbps: optionEls.brutalDownMbps ? parseInt(optionEls.brutalDownMbps.value, 10) : 100,
    icmpRouting: FIXED_ICMP_ROUTING,
    socksEnable: optionEls.socksEnable.checked,
    socksPort: parseInt(optionEls.socksPort.value, 10) || 10808,
    clashApi: optionEls.clashApi.checked,
    clashPort: parseInt(optionEls.clashPort.value, 10) || 10814,
    clashSecret: optionEls.clashSecret.value.trim(),
    ruleSetMode: optionEls.ruleSetMode.value,
    ruleSetHttpClient: optionEls.ruleSetHttpClient ? optionEls.ruleSetHttpClient.value : "direct",
    useGeositePrivate: optionEls.useGeositePrivate.checked,
    ruleSetPath: optionEls.ruleSetPath.value.trim() || defaultRuleSetPath(optionEls.platform.value),
    logLevel: FIXED_LOG_LEVEL,
    cacheFile: optionEls.cacheFile.checked,
    storeDns: optionEls.storeDns ? optionEls.storeDns.checked : true,
    storeFakeip: optionEls.storeFakeip ? optionEls.storeFakeip.checked : true,
  };
}

optionEls.platform.addEventListener("change", () => {
  switchPlatformProfile(optionEls.platform.value);
  applyPlatformDefaults();
});

Object.values(optionEls).forEach(el => {
  if (!el) return;
  const evt = (el.tagName === "SELECT" || el.type === "checkbox") ? "change" : "input";
  el.addEventListener(evt, () => {
    applyConditionalVisibility();
    regenerate();
    saveSettings();
  });
});

document.getElementById("resetOptionsBtn").addEventListener("click", resetSettingsToDefaults);

function setNodeState(node, state) {
  const el = document.querySelector(`.path-node[data-node="${node}"]`);
  if (el) el.dataset.state = state;
}
function setWireActive(n, active) {
  const el = document.querySelector(`.path-wire[data-wire="${n}"]`);
  if (el) el.dataset.active = active ? "1" : "0";
}

function updateSignalPath(entries) {
  const okEntries = entries.filter(e => e.ok);
  const hasLink = okEntries.length > 0;
  const hasEncrypted = okEntries.some(e => e.security && e.security !== "none");

  setNodeState("link", hasLink ? "active" : "idle");
  setNodeState("tls", hasLink ? (hasEncrypted ? "active" : "warn") : "idle");
  setNodeState("dns", hasLink ? "active" : "idle");
  setNodeState("route", hasLink ? "active" : "idle");
  setNodeState("out", hasLink ? "active" : "idle");

  setWireActive(1, hasLink);
  setWireActive(2, hasLink);
  setWireActive(3, hasLink);
  setWireActive(4, hasLink);
}

function mutateInputLine(index, action) {
  const lines = expandShareInput(els.input.value);
  if (index < 0 || index >= lines.length) return;
  if (action === "remove") {
    lines.splice(index, 1);
  } else if (action === "up" && index > 0) {
    [lines[index - 1], lines[index]] = [lines[index], lines[index - 1]];
  } else if (action === "down" && index < lines.length - 1) {
    [lines[index], lines[index + 1]] = [lines[index + 1], lines[index]];
  } else if (action === "duplicate") {
    lines.splice(index + 1, 0, lines[index]);
  } else if (action === "rename") {
    const hashIdx = lines[index].indexOf("#");
    const currentRemark = hashIdx !== -1 ? decodeURIComponent(lines[index].slice(hashIdx + 1)) : "";
    const nextRemark = prompt("New node label:", currentRemark);
    if (nextRemark === null) return;
    const base = hashIdx !== -1 ? lines[index].slice(0, hashIdx) : lines[index];
    lines[index] = nextRemark.trim() ? `${base}#${encodeURIComponent(nextRemark.trim())}` : base;
  }
  els.input.value = lines.join("\n");
  runParse();
}

function renderLinkResults(entries) {
  els.linkResults.innerHTML = "";
  const total = entries.length;
  entries.forEach((e, idx) => {
    const card = document.createElement("div");
    const actionsHtml = `
      <div class="link-card-actions">
        ${e.ok ? `<button type="button" class="node-act-btn" data-idx="${idx}" data-act="rename" title="Rename tag">Rename</button>` : ""}
        <button type="button" class="node-act-btn" data-idx="${idx}" data-act="up" ${idx === 0 ? "disabled" : ""} title="Move up">↑</button>
        <button type="button" class="node-act-btn" data-idx="${idx}" data-act="down" ${idx === total - 1 ? "disabled" : ""} title="Move down">↓</button>
        <button type="button" class="node-act-btn" data-idx="${idx}" data-act="duplicate" title="Duplicate">Copy</button>
        <button type="button" class="node-act-btn del" data-idx="${idx}" data-act="remove" title="Remove">×</button>
      </div>`;
    if (!e.ok) {
      card.className = "link-card err";
      card.innerHTML = `
        <div class="link-card-main">
          <div class="link-card-name">Unparsed link</div>
          <div class="link-card-detail">${escapeHtml(e.error)}</div>
          ${actionsHtml}
        </div>
        <span class="link-card-badge badge-err">Error</span>`;
    } else {
      card.className = "link-card";
      const hostDisplay = e.isIpv6Host ? `[${e.host}]` : e.host;
      const protoLabel = e.protocol ? e.protocol.toUpperCase() : "PROXY";
      const kindSuffix = e.kind === "endpoint" ? " · endpoint" : "";
      const detail = `${protoLabel} · ${hostDisplay}:${e.port} · ${e.security} · ${e.network}${kindSuffix}${e.warnings.length ? " · " + e.warnings.length + " warning(s)" : ""}`;
      card.innerHTML = `
        <div class="link-card-main">
          <div class="link-card-name">${escapeHtml(e.name)}</div>
          <div class="link-card-detail">${escapeHtml(detail)}</div>
          ${actionsHtml}
        </div>
        <span class="link-card-badge ${e.warnings.length ? "badge-err" : "badge-ok"}">${e.warnings.length ? "Check" : "Ready"}</span>`;
    }
    els.linkResults.appendChild(card);
  });
}

els.linkResults.addEventListener("click", (ev) => {
  const btn = ev.target.closest(".node-act-btn");
  if (!btn) return;
  mutateInputLine(parseInt(btn.dataset.idx, 10), btn.dataset.act);
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function regenerate() {
  const raw = els.input.value;
  const lines = expandShareInput(raw);

  if (lines.length === 0) {
    parsedOutbounds = [];
    updateSignalPath([]);
    els.linkResults.innerHTML = "";
    els.outputCode.textContent = "// Paste share links on the left to inspect live config.json";
    els.copyBtn.disabled = true;
    els.downloadBtn.disabled = true;
    renderWarnings([]);
    lastConfig = null;
    return;
  }

  const entries = lines.map((line, i) => {
    try {
      return parseShareLink(line, i);
    } catch (err) {
      return { ok: false, raw: line, error: err.message || "Failed to parse." };
    }
  });

  parsedOutbounds = entries;
  renderLinkResults(entries);
  updateSignalPath(entries);

  const okEntries = entries.filter(e => e.ok);
  const allWarnings = [];
  entries.forEach(e => {
    if (!e.ok) allWarnings.push(`Skipped a link: ${e.error}`);
    else e.warnings.forEach(w => allWarnings.push(`${e.name}: ${w}`));
  });

  if (okEntries.length === 0) {
    els.outputCode.textContent = "// No valid proxy links yet";
    els.copyBtn.disabled = true;
    els.downloadBtn.disabled = true;
    renderWarnings(allWarnings);
    lastConfig = null;
    return;
  }

  const opts = readOptions();
  if (opts.bootstrapDns === "custom" && !opts.bootstrapDnsCustom) {
    allWarnings.push("Bootstrap resolver is set to \"Custom…\" but the field is empty — falling back to System default.");
  }
  if (opts.directDns === "custom" && !opts.directDnsCustom) {
    allWarnings.push("Direct resolver is set to \"Custom…\" but the field is empty — falling back to System default.");
  }
  if (!isValidCidr(opts.tunAddr)) {
    allWarnings.push(`TUN address "${opts.tunAddr}" doesn't look like a valid CIDR (e.g. 172.18.0.1/30).`);
  }
  if (opts.fakeIpEnable && !isValidCidr(opts.fakeIpInet4)) {
    allWarnings.push(`FakeIP IPv4 range "${opts.fakeIpInet4}" doesn't look like a valid CIDR (e.g. 198.18.0.0/15).`);
  }
  if (opts.fakeIpEnable && !opts.cacheFile) {
    allWarnings.push("FakeIP is enabled without cache.db — enable Cache File in Step 4 so FakeIP mappings survive restarts.");
  }
  if (opts.socksEnable && (opts.socksPort < 1 || opts.socksPort > 65535)) {
    allWarnings.push(`SOCKS port ${opts.socksPort} is out of range (1–65535).`);
  }
  if (opts.clashApi && (opts.clashPort < 1 || opts.clashPort > 65535)) {
    allWarnings.push(`Clash API port ${opts.clashPort} is out of range (1–65535).`);
  }
  if (opts.socksEnable && opts.clashApi && opts.socksPort === opts.clashPort) {
    allWarnings.push(`SOCKS and Clash API are both set to port ${opts.socksPort} — sing-box will fail to bind one of them.`);
  }
  const bypass = parseBypassDomains(optionEls.bypassDomains.value);
  bypass.warnings.forEach(w => allWarnings.push(w));
  opts.bypass = bypass;
  const bypassApps = parseBypassApps(optionEls.bypassApps.value, optionEls.platform.value);
  bypassApps.warnings.forEach(w => allWarnings.push(w));
  opts.bypassApps = bypassApps;
  const config = buildConfig(entries, opts);
  lastConfig = config;

  const json = JSON.stringify(config, null, 2);
  els.outputCode.innerHTML = renderHighlightedWithLines(json);
  els.copyBtn.disabled = false;
  els.downloadBtn.disabled = false;
  const schemaBadge = document.getElementById("schemaBadge");
  if (schemaBadge) {
    schemaBadge.textContent = allWarnings.length ? `1.14–1.17+ · ${allWarnings.length} note(s)` : "1.14–1.17+ valid";
    schemaBadge.className = "schema-badge" + (allWarnings.length ? " warn" : "");
  }
  renderWarnings(allWarnings);
}

function renderWarnings(list) {
  if (list.length === 0) {
    els.warnings.hidden = true;
    els.warnings.innerHTML = "";
    return;
  }
  els.warnings.hidden = false;
  els.warnings.innerHTML = `<strong>Heads up</strong><ul>${list.map(w => `<li>${escapeHtml(w)}</li>`).join("")}</ul>`;
}

function runParse() {
  regenerate();
  const okCount = parsedOutbounds.filter(e => e.ok).length;
  const errCount = parsedOutbounds.filter(e => !e.ok).length;
  els.parseStatus.textContent = parsedOutbounds.length
    ? `${okCount} parsed${errCount ? `, ${errCount} failed` : ""}`
    : "";
  els.parseStatus.className = "parse-status " + (errCount ? "err" : (okCount ? "ok" : ""));
}

els.parseBtn.addEventListener("click", runParse);

let inputDebounceTimer = null;
els.input.addEventListener("input", () => {
  clearTimeout(inputDebounceTimer);
  inputDebounceTimer = setTimeout(runParse, 200);
});

const SAMPLE_LINKS = [
  "vless://d4b37f8e-d151-4baf-a38f-08553ad4430b@104.248.151.72:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=2K_uxUIqAyf-Nrw4pFVIwCbXXjx25dLj6FqYohHJ3yk&sid=4268081ad76bb1f0&sni=i.ytimg.com&fp=chrome#Sample-VLESS-Reality",
  "hysteria2://example-password@198.51.100.10:443?sni=example.com&obfs=salamander&obfs-password=secret#Sample-Hysteria2",
  "anytls://example-password@203.0.113.20:443?sni=example.com&fp=chrome#Sample-AnyTLS"
].join("\n");

els.sampleBtn.addEventListener("click", () => {
  const current = els.input.value.trim();
  if (current && current !== SAMPLE_LINKS) {
    if (!confirm("This replaces the link(s) already in the box with multi-protocol sample links. Continue?")) return;
  }
  els.input.value = SAMPLE_LINKS;
  runParse();
});

els.copyBtn.addEventListener("click", async () => {
  if (!lastConfig) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(lastConfig, null, 2));
    const old = els.copyBtn.textContent;
    els.copyBtn.textContent = "Copied";
    setTimeout(() => { els.copyBtn.textContent = old; }, 1400);
  } catch {
    els.copyBtn.textContent = "Copy failed";
  }
});

els.downloadBtn.addEventListener("click", () => {
  if (!lastConfig) return;
  const blob = new Blob([JSON.stringify(lastConfig, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "config.json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

// OS switcher buttons (Windows / Linux in-place switch)
document.querySelectorAll("#osSwitchNav .os-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    const nextOs = btn.dataset.os;
    if (!nextOs || optionEls.platform.value === nextOs) return;
    optionEls.platform.value = nextOs;
    switchPlatformProfile(nextOs);
    applyConditionalVisibility();
    applyPlatformDefaults();
    regenerate();
    saveSettings();
    try {
      const url = new URL(window.location.href);
      url.searchParams.set("os", nextOs);
      window.history.replaceState({}, "", url);
    } catch {
      // ignore history errors
    }
  });
});

// Clear input button
const clearInputBtn = document.getElementById("clearInputBtn");
if (clearInputBtn) {
  clearInputBtn.addEventListener("click", () => {
    els.input.value = "";
    runParse();
  });
}

// Import Subscription URL (fetches plain text or Base64 subscription payload)
const importSubUrlBtn = document.getElementById("importSubUrlBtn");
if (importSubUrlBtn) {
  importSubUrlBtn.addEventListener("click", async () => {
    const subUrl = prompt("Enter subscription URL (https://...) returning share links or Base64:");
    if (!subUrl || !subUrl.trim()) return;
    const oldText = importSubUrlBtn.textContent;
    importSubUrlBtn.textContent = "Fetching…";
    importSubUrlBtn.disabled = true;
    try {
      const res = await fetch(subUrl.trim());
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = (await res.text()).trim();
      const decodedLinks = expandShareInput(body);
      if (!decodedLinks.length) throw new Error("No share links found in response.");
      const existing = els.input.value.trim();
      els.input.value = existing ? `${existing}\n${decodedLinks.join("\n")}` : decodedLinks.join("\n");
      runParse();
      flashSettingsStatus(`Imported ${decodedLinks.length} item(s)`);
    } catch (err) {
      alert(`Could not fetch subscription URL directly (${err.message}). If the server blocks browser CORS, copy the subscription text/Base64 and paste it directly into the Share Links box.`);
    } finally {
      importSubUrlBtn.textContent = oldText;
      importSubUrlBtn.disabled = false;
    }
  });
}

// Export & Import workbench settings JSON
const exportSettingsBtn = document.getElementById("exportSettingsBtn");
if (exportSettingsBtn) {
  exportSettingsBtn.addEventListener("click", () => {
    saveSettings();
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY) || "{}";
    const blob = new Blob([raw], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "configforge-settings.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });
}

const importSettingsBtn = document.getElementById("importSettingsBtn");
const importSettingsFile = document.getElementById("importSettingsFile");
if (importSettingsBtn && importSettingsFile) {
  importSettingsBtn.addEventListener("click", () => importSettingsFile.click());
  importSettingsFile.addEventListener("change", async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== "object") throw new Error("Invalid JSON object");
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(parsed));
      restoreSettings();
      applyConditionalVisibility();
      applyPlatformDefaults();
      regenerate();
      flashSettingsStatus("Settings imported");
    } catch (err) {
      alert(`Failed to import settings: ${err.message}`);
    } finally {
      importSettingsFile.value = "";
    }
  });
}

restoreSettings();
applyConditionalVisibility();
applyPlatformDefaults();

// ============================================================
// WORKBENCH CATEGORY DECK TABS
// ============================================================
(function () {
  const deckTabs = document.querySelectorAll(".deck-tab");
  const deckPanes = document.querySelectorAll(".deck-pane");
  if (!deckTabs.length || !deckPanes.length) return;

  function activateDeck(name) {
    deckTabs.forEach(tab => {
      tab.dataset.active = tab.dataset.deckBtn === name ? "1" : "0";
    });
    deckPanes.forEach(pane => {
      pane.dataset.active = pane.dataset.deck === name ? "1" : "0";
    });
  }

  deckTabs.forEach(tab => {
    tab.addEventListener("click", () => activateDeck(tab.dataset.deckBtn));
  });
})();

// ============================================================
// THEME TOGGLE (Dark default / Light)
// ============================================================
(function () {
  const THEME_STORAGE_KEY = "configforge:theme:v1";
  const root = document.documentElement;
  const toggleBtn = document.getElementById("themeToggleBtn");
  const toggleLabel = document.getElementById("themeToggleLabel");
  const metaTheme = document.querySelector('meta[name="theme-color"]');

  function applyTheme(theme) {
    const resolved = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", resolved);
    if (metaTheme) {
      metaTheme.setAttribute("content", resolved === "light" ? "#F4F6FA" : "#080A0F");
    }
    if (toggleLabel) {
      toggleLabel.textContent = resolved === "dark" ? "Light" : "Dark";
    }
    if (toggleBtn) {
      toggleBtn.setAttribute(
        "aria-label",
        resolved === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
    }
  }

  let savedTheme = "dark";
  try {
    const stored = localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === "light" || stored === "dark") savedTheme = stored;
  } catch {
    // ignore storage errors
  }
  applyTheme(savedTheme);

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
      try {
        localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch {
        // ignore storage errors
      }
    });
  }
})();

} // end: if (typeof document !== "undefined")
