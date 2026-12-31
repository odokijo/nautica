import { connect } from "cloudflare:sockets";

// ============================================================
// KONFIGURASI UTAMA (FOOLVPN PROXY BANK - KV & RAW)
// ============================================================
const DEFAULT_ROOT_DOMAIN = "workers.dev";
const DEFAULT_SERVICE_NAME = "v2";
const CONFIG_VMESS_UUID = "07f73505-a0c1-59a8-a2cf-849ebbeb5c96"; // UUID wajib sama untuk VMess

const PROXY_BANK_URL = "https://raw.githubusercontent." + "com/FoolVPN-ID/Nautica/main/proxyList.txt";
const KV_PROXY_URL = "https://raw.githubusercontent." + "com/FoolVPN-ID/Nautica/main/kvProxyList.json";
const CONVERTER_URL = "https://api.foolvpn." + "me/convert";
const DNS_PORT = 53;
const PROXY_PER_PAGE = 20;

const PORTS = new Array(443, 80);
const PROTOCOLS = new Array("vmess", "vless", "trojan");

const CORS_HEADER_OPTIONS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,HEAD,POST,OPTIONS",
  "Access-Control-Allow-Headers": "*",
  "Access-Control-Max-Age": "86400",
};

let rootDomain = DEFAULT_ROOT_DOMAIN;
let serviceName = DEFAULT_SERVICE_NAME;
let APP_DOMAIN = `${serviceName}.${rootDomain}`;
let cachedProxyList = [];
let prxIP = "";

// ============================================================
// HOST & DOMAIN RESOLVER
// ============================================================
function resolveHost(hostHeader, env) {
  const host = (hostHeader || "").split(":")[0].toLowerCase();

  if (env?.SERVICE_NAME && env?.ROOT_DOMAIN) {
    return { serviceName: env.SERVICE_NAME, rootDomain: env.ROOT_DOMAIN };
  }

  if (host.endsWith(".workers.dev")) {
    const before = host.slice(0, -".workers.dev".length);
    const parts = before.split(".");
    if (parts.length >= 2) {
      return { serviceName: parts[0], rootDomain: parts.slice(1).join(".") + ".workers.dev" };
    }
    return { serviceName: parts[0] || DEFAULT_SERVICE_NAME, rootDomain: "workers.dev" };
  }

  const parts = host.split(".");
  if (parts.length >= 3) {
    return { serviceName: parts[0], rootDomain: parts.slice(1).join(".") };
  }
  if (parts.length === 2) {
    return { serviceName: parts[0], rootDomain: parts[1] };
  }

  return { serviceName: DEFAULT_SERVICE_NAME, rootDomain: DEFAULT_ROOT_DOMAIN };
}

function applyHost(hostHeader, env) {
  const r = resolveHost(hostHeader, env);
  serviceName = r.serviceName;
  rootDomain = r.rootDomain;
  APP_DOMAIN = `${serviceName}.${rootDomain}`;
}

function getActualHost(request) {
  const host = request.headers.get("Host");
  return host ? host.split(":")[0].toLowerCase() : APP_DOMAIN;
}

// ============================================================
// PENGAMBIL DAFTAR PROXY AKTIF (PRIORITAS KV JSON -> TXT)
// ============================================================
async function getProxyList(proxyBankUrl = PROXY_BANK_URL, kvProxyUrl = KV_PROXY_URL) {
  const combinedMap = new Map();

  try {
    const kvRes = await fetch(kvProxyUrl, { cf: { cacheTtl: 60, cacheEverything: true } });
    if (kvRes.status === 200) {
      const kvData = await kvRes.json();
      for (const [countryCode, ipPortList] of Object.entries(kvData)) {
        if (!Array.isArray(ipPortList)) continue;
        for (const item of ipPortList) {
          const [ip, port] = String(item).split(":");
          if (ip && port && /^\d+$/.test(port.trim())) {
            const key = `${ip.trim()}:${port.trim()}`;
            combinedMap.set(key, {
              proxyIP: ip.trim(),
              proxyPort: port.trim(),
              country: (countryCode || "XX").trim().toUpperCase(),
              org: `Nautica ${countryCode.toUpperCase()}`,
            });
          }
        }
      }
    }
  } catch (e) {
    console.error("Gagal memuat kvProxyList.json:", e.message);
  }

  try {
    const res = await fetch(proxyBankUrl, { cf: { cacheTtl: 60, cacheEverything: true } });
    if (res.status === 200) {
      const text = (await res.text()) || "";
      const lines = text.split("\n").filter(Boolean);
      for (const entry of lines) {
        const [proxyIPx, proxyPort, country, org] = entry.split(",");
        const ip = (proxyIPx || "").trim();
        const port = (proxyPort || "").trim();
        if (ip && port && /^\d+$/.test(port)) {
          const key = `${ip}:${port}`;
          const cc = (country || "XX").trim().toUpperCase();
          const orgName = (org || "Unknown Org").trim();
          if (combinedMap.has(key)) {
            const existing = combinedMap.get(key);
            existing.org = orgName;
            existing.country = cc || existing.country;
          } else if (combinedMap.size === 0) {
            combinedMap.set(key, {
              proxyIP: ip,
              proxyPort: port,
              country: cc,
              org: orgName,
            });
          }
        }
      }
    }
  } catch (e) {
    console.error("Gagal memuat proxyList.txt:", e.message);
  }

  if (combinedMap.size > 0) {
    cachedProxyList = Array.from(combinedMap.values());
  }
  return cachedProxyList;
}

// ============================================================
// GENERATOR AKUN (VMESS, VLESS, TROJAN - TLS & NTLS)
// ============================================================
function generateAccountLinks(uuid, actualHost, proxy, indexLabel = 1, vmessFixedUuid = CONFIG_VMESS_UUID) {
  const { proxyIP: pIP, proxyPort, country, org } = proxy;
  const path = `/${pIP}-${proxyPort}`;
  const links = [];

  for (const port of PORTS) {
    const isTLS = port === 443;
    const modeLabel = isTLS ? "TLS" : "NTLS";
    const remarks = `${indexLabel} ${getFlagEmoji(country)} ${org} WS ${modeLabel} [${serviceName}]`;

    for (const protocol of PROTOCOLS) {
      if (protocol === "vmess") {
        const vmessConfig = {
          v: "2",
          ps: remarks,
          add: actualHost,
          port: port.toString(),
          id: vmessFixedUuid,
          aid: "0",
          scy: "zero",
          net: "ws",
          type: "none",
          host: actualHost,
          path: path,
          tls: isTLS ? "tls" : "",
          sni: isTLS ? actualHost : "",
        };
        links.push("vmess://" + encodeBase64UTF8(JSON.stringify(vmessConfig)));
      } else {
        const uri = new URL(`${protocol}://${uuid}@${actualHost}:${port}`);
        uri.searchParams.set("encryption", "none");
        uri.searchParams.set("type", "ws");
        uri.searchParams.set("host", actualHost);
        uri.searchParams.set("path", path);
        uri.searchParams.set("security", isTLS ? "tls" : "none");
        if (isTLS || protocol === "trojan") {
          uri.searchParams.set("sni", actualHost);
        }
        uri.hash = encodeURIComponent(remarks);
        links.push(uri.toString());
      }
    }
  }
  return links;
}

// ============================================================
// MAIN FETCH HANDLER
// ============================================================
export default {
  async fetch(request, env) {
    try {
      env = env || {};
      const proxyBankUrl = env.PROXY_BANK_URL || PROXY_BANK_URL;
      const kvProxyUrl = env.KV_PROXY_URL || KV_PROXY_URL;
      const vmessUuid = env.UUID || CONFIG_VMESS_UUID;
      const url = new URL(request.url);

      applyHost(request.headers.get("Host"), env);

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADER_OPTIONS });
      }

               // ---- CEK STATUS PROXY LANGSUNG VIA CLOUDFLARE SOCKETS ----
      if (url.pathname === "/check") {
        const target = url.searchParams.get("target") || "";
        const [ip, port] = target.split(":");
        if (!ip) {
          return new Response(JSON.stringify({ proxyip: false }), {
            status: 400,
            headers: { ...CORS_HEADER_OPTIONS, "Content-Type": "application/json" },
          });
        }

        const targetPort = parseInt(port || "443", 10);
        const startTime = Date.now();

        try {
          // Gunakan secureTransport: "on" jika port 443/8443 agar TLS handshake berhasil
          const useTLS = [443, 8443, 2053, 2083, 2087, 2096].includes(targetPort);
          const socket = connect(
            { hostname: ip.trim(), port: targetPort },
            useTLS ? { secureTransport: "on", allowHalfOpen: false } : undefined
          );

          const writer = socket.writable.getWriter();
          const reader = socket.readable.getReader();

          const httpReq =
            "GET /cdn-cgi/trace HTTP/1.1\r\n" +
            "Host: 1.1.1.1\r\n" +
            "User-Agent: Mozilla/5.0\r\n" +
            "Connection: close\r\n\r\n";

          await writer.write(new TextEncoder().encode(httpReq));
          writer.releaseLock();

          const timeoutPromise = new Promise((_, reject) =>
            setTimeout(() => reject(new Error("Timeout")), 4000)
          );

          const { value } = await Promise.race([reader.read(), timeoutPromise]);
          reader.releaseLock();
          await socket.close();

          const latency = Date.now() - startTime;
          const isAlive = value && value.byteLength > 0;

          return new Response(
            JSON.stringify({ proxyip: Boolean(isAlive), latency: isAlive ? latency : 0 }),
            { headers: { ...CORS_HEADER_OPTIONS, "Content-Type": "application/json" } }
          );
        } catch (e) {
          return new Response(JSON.stringify({ proxyip: false }), {
            headers: { ...CORS_HEADER_OPTIONS, "Content-Type": "application/json" },
          });
        }
      }

      // ---- 1. CEK IP KLIEN (/api/v1/myip) ----
      if (url.pathname === "/api/v1/myip" || url.pathname === "/api/v1/myip/") {
        const clientIP = request.headers.get("cf-connecting-ip") || "unknown";
        const cf = request.cf || {};
        return new Response(
          JSON.stringify({
            ip: clientIP,
            country: cf.country || null,
            city: cf.city || null,
            asOrganization: cf.asOrganization || null,
            colo: cf.colo || null,
          }),
          { headers: { ...CORS_HEADER_OPTIONS, "Content-Type": "application/json" } }
        );
      }

           // ---- 2. ROUTING KONEKSI WEBSOCKET (DIRECT PROXYIP ENGINE) ----
      if (request.headers.get("Upgrade") === "websocket") {
        const decodedPath = decodeURIComponent(url.pathname);
        let selectedProxyIP = "";

        // 1. Routing langsung /IP-PORT, /IP=PORT, atau /IP:PORT
        const ipPortMatch = decodedPath.match(/^\/(\d+\.\d+\.\d+\.\d+)[:=-](\d+)$/);
        if (ipPortMatch) {
          selectedProxyIP = `${ipPortMatch[1]}:${ipPortMatch[2]}`;
          return await websocketHandler(request, vmessUuid, selectedProxyIP);
        }

        // 2. Routing per negara (contoh: /ID, /SG, /SG2)
        const countryMatch = decodedPath.match(/^\/([A-Z]{2})(\d+)?$/i);
        if (countryMatch) {
          const countryCode = countryMatch[1].toUpperCase();
          const proxies = await getProxyList(proxyBankUrl, kvProxyUrl);
          const filtered = proxies.filter((p) => p.country === countryCode);
          if (!filtered.length) return new Response(`Proxy ${countryCode} kosong`, { status: 404 });
          const selected = countryMatch[2]
            ? filtered[parseInt(countryMatch[2], 10) - 1] || filtered[0]
            : filtered[Math.floor(Math.random() * filtered.length)];
          selectedProxyIP = `${selected.proxyIP}:${selected.proxyPort}`;
          return await websocketHandler(request, vmessUuid, selectedProxyIP);
        }

        // 3. Routing acak semua negara (/ALL atau /PUTAR)
        if (/^\/(ALL|PUTAR)(\d+)?$/i.test(decodedPath)) {
          const proxies = await getProxyList(proxyBankUrl, kvProxyUrl);
          if (!proxies.length) return new Response("Daftar proxy kosong", { status: 404 });
          const selected = proxies[Math.floor(Math.random() * proxies.length)];
          selectedProxyIP = `${selected.proxyIP}:${selected.proxyPort}`;
          return await websocketHandler(request, vmessUuid, selectedProxyIP);
        }

        return new Response("Path WebSocket tidak valid", { status: 400 });
      }

      // ---- 3. HALAMAN WEB GENERATOR (/sub atau /sub/0) ----
      if (url.pathname.startsWith("/sub")) {
        const pageMatch = url.pathname.match(/^\/sub\/(\d+)$/);
        const page = parseInt(pageMatch ? pageMatch[1] : "0", 10);
        const actualHost = getActualHost(request);
        const countryFilter = url.searchParams.get("cc")?.toUpperCase().split(",");
        const searchQuery = (url.searchParams.get("q") || "").trim().toLowerCase();
        const isShuffle = url.searchParams.get("shuffle") === "1";

        let proxyList = [...(await getProxyList(proxyBankUrl, kvProxyUrl))];
        if (countryFilter) {
          proxyList = proxyList.filter((p) => countryFilter.includes(p.country));
        }
        if (searchQuery) {
          proxyList = proxyList.filter(
            (p) =>
              p.country.toLowerCase().includes(searchQuery) ||
              p.org.toLowerCase().includes(searchQuery) ||
              p.proxyIP.includes(searchQuery)
          );
        }
        if (isShuffle) {
          shuffleArray(proxyList);
        }

        return new Response(buildWebUI(actualHost, proxyList, page, searchQuery, isShuffle, vmessUuid), {
          status: 200,
          headers: { "Content-Type": "text/html;charset=utf-8" },
        });
      }

      // ---- 4. API SUBSCRIPTION (/api/v1/sub) ----
      if (url.pathname.startsWith("/api/v1/sub")) {
        const filterCC = url.searchParams.get("cc")?.toUpperCase().split(",") || [];
        const filterPort = url.searchParams.get("port")?.split(",").map(Number) || PORTS;
        const filterVPN = url.searchParams.get("vpn")?.toLowerCase().split(",") || PROTOCOLS;
        const filterLimit = parseInt(url.searchParams.get("limit"), 10) || 10;
        const filterFormat = url.searchParams.get("format") || "raw";
        const actualHost = getActualHost(request);
        const bugDomain = url.searchParams.get("domain") || actualHost;

        let proxyList = [...(await getProxyList(proxyBankUrl, kvProxyUrl))];
        if (filterCC.length) {
          proxyList = proxyList.filter((p) => filterCC.includes(p.country));
        }
        shuffleArray(proxyList);

        const uuid = crypto.randomUUID();
        const result = [];

        for (const proxy of proxyList) {
          if (result.length >= filterLimit) break;
          const allLinks = generateAccountLinks(uuid, actualHost, proxy, result.length + 1, vmessUuid);
          for (const link of allLinks) {
            if (result.length >= filterLimit) break;
            const isProtocolAllowed = filterVPN.some((vpn) => link.startsWith(`${vpn}://`));
            const isPortAllowed =
              (filterPort.includes(443) && link.includes("TLS")) ||
              (filterPort.includes(80) && link.includes("NTLS"));

            if (isProtocolAllowed && isPortAllowed) {
              const finalLink =
                bugDomain !== actualHost && !link.startsWith("vmess://")
                  ? link.replace(`@${actualHost}:`, `@${bugDomain}:`)
                  : link;
              result.push(finalLink);
            }
          }
        }

        if (filterFormat === "v2ray") {
          return new Response(encodeBase64UTF8(result.join("\n")), { headers: CORS_HEADER_OPTIONS });
        }

        if (["clash", "sfa", "bfr"].includes(filterFormat)) {
          const res = await fetch(CONVERTER_URL, {
            method: "POST",
            body: JSON.stringify({ url: result.join(","), format: filterFormat, template: "cf" }),
          });
          return new Response(await res.text(), { status: res.status, headers: CORS_HEADER_OPTIONS });
        }

        return new Response(result.join("\n"), { headers: CORS_HEADER_OPTIONS });
      }

      // ---- 5. HALAMAN UTAMA (REDIRECT KE /sub) ----
      if (url.pathname === "/") {
        return Response.redirect(`${url.origin}/sub`, 302);
      }

      // Fallback Reverse Proxy
      const targetReverse = env.REVERSE_PROXY_TARGET || "example.com";
      const targetUrl = new URL(request.url);
      targetUrl.hostname = targetReverse;
      return await fetch(new Request(targetUrl, request));
    } catch (err) {
      return new Response(`Error: ${err.message}`, { status: 500, headers: CORS_HEADER_OPTIONS });
    }
  },
};

// ============================================================
// CRYPTO & PROTOKOL ENGINE (VMESS AEAD, VLESS, TROJAN, SS)
// ============================================================
const str2arr = (str) => new TextEncoder().encode(str);
const arr2str = (arr) => new TextDecoder().decode(arr);
const concat = (...arrays) => {
  const result = new Uint8Array(arrays.reduce((sum, arr) => sum + arr.length, 0));
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
};
const alloc = (size, fill = 0) => {
  const arr = new Uint8Array(size);
  if (fill) arr.fill(fill);
  return arr;
};

const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY = str2arr("VMess Header AEAD Key_Length");
const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV = str2arr("VMess Header AEAD Nonce_Length");
const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY = str2arr("VMess Header AEAD Key");
const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV = str2arr("VMess Header AEAD Nonce");
const KDFSALT_CONST_AEAD_RESP_HEADER_LEN_KEY = str2arr("AEAD Resp Header Len Key");
const KDFSALT_CONST_AEAD_RESP_HEADER_LEN_IV = str2arr("AEAD Resp Header Len IV");
const KDFSALT_CONST_AEAD_RESP_HEADER_KEY = str2arr("AEAD Resp Header Key");
const KDFSALT_CONST_AEAD_RESP_HEADER_IV = str2arr("AEAD Resp Header IV");

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;

const PROTOCOLS_MAP = {
  P1: "Trojan",
  P2: "VLESS",
  P3: "Shadowsocks",
  P4: "VMess"
};

const DETECTION_PATTERNS = {
  DELIMITER_P1: [0x0d, 0x0a],
  DELIMITER_P1_CHECK: [0x01, 0x03, 0x7f],
  UUID_V4_REGEX: /^\w{8}\w{4}4\w{3}[89ab]\w{3}\w{12}$/,
  BUFFER_MIN_SIZE: 62,
  DELIMITER_OFFSET: 56
};

const ADDRESS_TYPES = { IPV4: 1, DOMAIN: 2, IPV6: 3, DOMAIN_ALT: 3 };
const COMMAND_TYPES = { TCP: 1, UDP: 2, UDP_ALT: 3 };

function sha256(message) {
  const msg = message instanceof Uint8Array ? message : str2arr(message);
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  let H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  const len = msg.length;
  const paddingLen = ((56 - (len + 1) % 64) + 64) % 64;
  const padded = new Uint8Array(len + 1 + paddingLen + 8);
  padded.set(msg);
  padded[len] = 0x80;
  new DataView(padded.buffer).setUint32(padded.length - 4, len * 8, false);
  const W = new Uint32Array(64);
  for (let i = 0; i < padded.length; i += 64) {
    const block = new DataView(padded.buffer, i, 64);
    for (let t = 0; t < 16; t++) W[t] = block.getUint32(t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const T1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const T2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + T1) >>> 0;
      d = c; c = b; b = a; a = (T1 + T2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const result = new Uint8Array(32);
  const rv = new DataView(result.buffer);
  for (let i = 0; i < 8; i++) rv.setUint32(i * 4, H[i], false);
  return result;
}

function md5(data, salt) {
  let msg = data instanceof Uint8Array ? data : str2arr(data);
  if (salt) msg = concat(msg, salt instanceof Uint8Array ? salt : str2arr(salt));
  const K = new Uint32Array([
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
  ]);
  const S = new Array(
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  );
  let [a0, b0, c0, d0] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  const len = msg.length;
  const paddingLen = ((56 - (len + 1) % 64) + 64) % 64;
  const padded = new Uint8Array(len + 1 + paddingLen + 8);
  padded.set(msg);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (len * 8) >>> 0, true);
  view.setUint32(padded.length - 4, (len * 8 / 0x100000000) >>> 0, true);
  const rotl = (x, n) => (x << n) | (x >>> (32 - n));
  for (let i = 0; i < padded.length; i += 64) {
    const M = new Uint32Array(16);
    for (let j = 0; j < 16; j++) M[j] = view.getUint32(i + j * 4, true);
    let [A, B, C, D] = [a0, b0, c0, d0];
    for (let j = 0; j < 64; j++) {
      let F, g;
      if (j < 16) { F = (B & C) | (~B & D); g = j; }
      else if (j < 32) { F = (D & B) | (~D & C); g = (5 * j + 1) % 16; }
      else if (j < 48) { F = B ^ C ^ D; g = (3 * j + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * j) % 16; }
      F = (F + A + K[j] + M[g]) >>> 0;
      A = D; D = C; C = B; B = (B + rotl(F, S[j])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const result = new Uint8Array(16);
  const rv = new DataView(result.buffer);
  rv.setUint32(0, a0, true); rv.setUint32(4, b0, true); rv.setUint32(8, c0, true); rv.setUint32(12, d0, true);
  return result;
}

function createRecursiveHash(key, underlyingHashFn) {
  const ipad = alloc(64, 0x36);
  const opad = alloc(64, 0x5c);
  const keyBuf = key instanceof Uint8Array ? key : str2arr(key);
  for (let i = 0; i < keyBuf.length; i++) {
    ipad[i] ^= keyBuf[i];
    opad[i] ^= keyBuf[i];
  }
  return (data) => underlyingHashFn(concat(opad, underlyingHashFn(concat(ipad, data))));
}

function kdf(key, path) {
  let fn = sha256;
  fn = createRecursiveHash(str2arr("VMess AEAD KDF"), fn);
  for (const p of path) fn = createRecursiveHash(p, fn);
  return fn(key);
}

function toBuffer(uuidStr) {
  const hex = uuidStr.replace(/-/g, "");
  const arr = new Uint8Array(16);
  for (let i = 0; i < 16; i++) arr[i] = parseInt(hex.substr(i * 2, 2), 16);
  return arr;
}

async function aesGcmDecrypt(key, iv, data, aad) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"]);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad || new Uint8Array(0), tagLength: 128 },
    cryptoKey,
    data
  );
  return new Uint8Array(decrypted);
}

async function aesGcmEncrypt(key, iv, data, aad) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["encrypt"]);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad || new Uint8Array(0), tagLength: 128 },
    cryptoKey,
    data
  );
  return new Uint8Array(encrypted);
}

function arrayBufferToHex(buffer) {
  return [...new Uint8Array(buffer)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function detectProtocol(buffer, vmessUuid) {
  if (await isVMess(buffer, vmessUuid)) return PROTOCOLS_MAP.P4;
  if (buffer.byteLength >= DETECTION_PATTERNS.BUFFER_MIN_SIZE) {
    const delimiter = buffer.slice(DETECTION_PATTERNS.DELIMITER_OFFSET, DETECTION_PATTERNS.DELIMITER_OFFSET + 4);
    if (delimiter[0] === DETECTION_PATTERNS.DELIMITER_P1[0] && delimiter[1] === DETECTION_PATTERNS.DELIMITER_P1[1]) {
      if (
        DETECTION_PATTERNS.DELIMITER_P1_CHECK.includes(delimiter[2]) &&
        DETECTION_PATTERNS.DELIMITER_P1_CHECK.concat([0x04]).includes(delimiter[3])
      ) {
        return PROTOCOLS_MAP.P1;
      }
    }
  }
  const uuidCheck = buffer.slice(1, 17);
  const hexString = arrayBufferToHex(uuidCheck.buffer);
  if (DETECTION_PATTERNS.UUID_V4_REGEX.test(hexString)) return PROTOCOLS_MAP.P2;
  return PROTOCOLS_MAP.P3;
}

async function isVMess(buffer, vmessUuid) {
  if (buffer.length < 42) return false;
  try {
    const uuidBytes = toBuffer(vmessUuid);
    const auth_id = buffer.subarray(0, 16);
    const len_encrypted = buffer.subarray(16, 34);
    const nonce = buffer.subarray(34, 42);
    const key = md5(uuidBytes, str2arr("89b64978-6244-4bf3-bf64-67ade4ce5c8f"));
    const header_length_key = kdf(key, [KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, auth_id, nonce]).subarray(0, 16);
    const header_length_nonce = kdf(key, [KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV, auth_id, nonce]).subarray(0, 12);
    const decryptedLen = await aesGcmDecrypt(header_length_key, header_length_nonce, len_encrypted, auth_id);
    const header_length = (decryptedLen[0] << 8) | decryptedLen[1];
    return header_length > 0 && header_length < 4096;
  } catch (e) {
    return false;
  }
}

async function parseP4Header(buffer, vmessUuid) {
  const uuidBytes = toBuffer(vmessUuid);
  if (buffer.length < 16) throw new Error("Data too short for VMess AuthID");
  const auth_id = buffer.subarray(0, 16);
  let remaining = buffer.subarray(16);
  if (remaining.length < 18) throw new Error("Data too short for VMess LenEnc");
  const len_encrypted = remaining.subarray(0, 18);
  remaining = remaining.subarray(18);
  if (remaining.length < 8) throw new Error("Data too short for VMess Nonce");
  const nonce = remaining.subarray(0, 8);
  remaining = remaining.subarray(8);
  const key = md5(uuidBytes, str2arr("d342d11e-d424-4583-b36e-524ab1f0afa4"));
  const mainKey = key;
  const header_length_key = kdf(key, [KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, auth_id, nonce]).subarray(0, 16);
  const header_length_nonce = kdf(key, [KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV, auth_id, nonce]).subarray(0, 12);
  const decryptedLen = await aesGcmDecrypt(header_length_key, header_length_nonce, len_encrypted, auth_id);
  const header_length = (decryptedLen[0] << 8) | decryptedLen[1];
  if (remaining.length < header_length + 16) throw new Error("Data too short for VMess Cmd");
  const cmd_encrypted = remaining.subarray(0, header_length + 16);
  const rawClientData = remaining.subarray(header_length + 16);
  const payload_key = kdf(mainKey, [KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY, auth_id, nonce]).subarray(0, 16);
  const payload_nonce = kdf(mainKey, [KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV, auth_id, nonce]).subarray(0, 12);
  const cmdBuf = await aesGcmDecrypt(payload_key, payload_nonce, cmd_encrypted, auth_id);
  if (cmdBuf[0] !== 1) throw new Error("Invalid VMess version");
  const iv = cmdBuf.subarray(1, 17);
  const keyResp = cmdBuf.subarray(17, 33);
  const responseAuth = cmdBuf[33];
  const portRemote = (cmdBuf[38] << 8) | cmdBuf[39];
  const addrType = cmdBuf[40];
  let addressRemote = "";
  if (addrType === 1) {
    addressRemote = cmdBuf[41] + "." + cmdBuf[42] + "." + cmdBuf[43] + "." + cmdBuf[44];
  } else if (addrType === 2) {
    const len = cmdBuf[41];
    addressRemote = arr2str(cmdBuf.subarray(42, 42 + len));
  } else if (addrType === 3) {
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(((cmdBuf[41 + i * 2] << 8) | cmdBuf[41 + i * 2 + 1]).toString(16));
    addressRemote = parts.join(":");
  }
  const respKeyBase = sha256(keyResp).subarray(0, 16);
  const respIvBase = sha256(iv).subarray(0, 16);
  const length_key = kdf(respKeyBase, [KDFSALT_CONST_AEAD_RESP_HEADER_LEN_KEY]).subarray(0, 16);
  const length_iv = kdf(respIvBase, [KDFSALT_CONST_AEAD_RESP_HEADER_LEN_IV]).subarray(0, 12);
  const encryptedLength = await aesGcmEncrypt(length_key, length_iv, new Uint8Array([0, 4]));
  const payload_key_resp = kdf(respKeyBase, [KDFSALT_CONST_AEAD_RESP_HEADER_KEY]).subarray(0, 16);
  const payload_iv_resp = kdf(respIvBase, [KDFSALT_CONST_AEAD_RESP_HEADER_IV]).subarray(0, 12);
  const encryptedHeaderPayload = await aesGcmEncrypt(
    payload_key_resp,
    payload_iv_resp,
    new Uint8Array([responseAuth, 0, 0, 0])
  );
  return {
    hasError: false,
    addressRemote,
    portRemote,
    rawClientData,
    version: concat(encryptedLength, encryptedHeaderPayload),
    isUDP: portRemote === DNS_PORT,
  };
}

function parseP3Header(buffer) {
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const addressType = view.getUint8(0);
  let addressLength = 0, addressValueIndex = 1, addressValue = "";
  switch (addressType) {
    case ADDRESS_TYPES.IPV4:
      addressLength = 4;
      addressValue = new Uint8Array(buffer.slice(addressValueIndex, addressValueIndex + addressLength)).join(".");
      break;
    case ADDRESS_TYPES.DOMAIN_ALT:
      addressLength = buffer[addressValueIndex];
      addressValueIndex += 1;
      addressValue = arr2str(buffer.slice(addressValueIndex, addressValueIndex + addressLength));
      break;
    case ADDRESS_TYPES.IPV6:
      addressLength = 16;
      const dv = new DataView(buffer.slice(addressValueIndex, addressValueIndex + addressLength).buffer);
      const ipv6 = new Array();
      for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
      addressValue = ipv6.join(":");
      break;
    default:
      return { hasError: true, message: "Invalid addressType for P3: " + addressType };
  }
  if (!addressValue) return { hasError: true, message: "Destination address empty" };
  const portIndex = addressValueIndex + addressLength;
  const portBuffer = buffer.slice(portIndex, portIndex + 2);
  const portRemote = new DataView(portBuffer.buffer, portBuffer.byteOffset, 2).getUint16(0);
  return {
    hasError: false,
    addressRemote: addressValue,
    addressType,
    portRemote,
    rawDataIndex: portIndex + 2,
    rawClientData: buffer.slice(portIndex + 2),
    version: null,
    isUDP: portRemote == DNS_PORT,
  };
}

function parseP2Header(buffer) {
  const version = buffer[0];
  let isUDP = false;
  const optLength = buffer[17];
  const cmd = buffer[18 + optLength];
  if (cmd === COMMAND_TYPES.TCP) {}
  else if (cmd === COMMAND_TYPES.UDP) isUDP = true;
  else return { hasError: true, message: "Command " + cmd + " not supported for P2" };
  const portIndex = 18 + optLength + 1;
  const portBuffer = buffer.slice(portIndex, portIndex + 2);
  const portRemote = new DataView(portBuffer.buffer, portBuffer.byteOffset, 2).getUint16(0);
  let addressIndex = portIndex + 2;
  const addressType = buffer[addressIndex];
  let addressLength = 0, addressValueIndex = addressIndex + 1, addressValue = "";
  switch (addressType) {
    case ADDRESS_TYPES.IPV4:
      addressLength = 4;
      addressValue = new Uint8Array(buffer.slice(addressValueIndex, addressValueIndex + addressLength)).join(".");
      break;
    case ADDRESS_TYPES.DOMAIN:
      addressLength = buffer[addressValueIndex];
      addressValueIndex += 1;
      addressValue = arr2str(buffer.slice(addressValueIndex, addressValueIndex + addressLength));
      break;
    case ADDRESS_TYPES.IPV6:
      addressLength = 16;
      const dv = new DataView(buffer.slice(addressValueIndex, addressValueIndex + addressLength).buffer);
      const ipv6 = new Array();
      for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
      addressValue = ipv6.join(":");
      break;
    default:
      return { hasError: true, message: "Invalid addressType: " + addressType };
  }
  if (!addressValue) return { hasError: true, message: "addressValue is empty" };
  return {
    hasError: false,
    addressRemote: addressValue,
    addressType,
    portRemote,
    rawDataIndex: addressValueIndex + addressLength,
    rawClientData: buffer.slice(addressValueIndex + addressLength),
    version: new Uint8Array([version, 0]),
    isUDP,
  };
}

function parseP1Header(buffer) {
  const dataBuffer = buffer.slice(58);
  if (dataBuffer.byteLength < 6) return { hasError: true, message: "Invalid request data for P1" };
  let isUDP = false;
  const view = new DataView(dataBuffer.buffer, dataBuffer.byteOffset, dataBuffer.byteLength);
  const cmd = view.getUint8(0);
  if (cmd == COMMAND_TYPES.UDP_ALT) isUDP = true;
  else if (cmd != COMMAND_TYPES.TCP) throw new Error("Unsupported command type for P1!");
  let addressType = view.getUint8(1);
  let addressLength = 0, addressValueIndex = 2, addressValue = "";
  switch (addressType) {
    case ADDRESS_TYPES.IPV4:
      addressLength = 4;
      addressValue = new Uint8Array(dataBuffer.slice(addressValueIndex, addressValueIndex + addressLength)).join(".");
      break;
    case ADDRESS_TYPES.DOMAIN_ALT:
      addressLength = dataBuffer[addressValueIndex];
      addressValueIndex += 1;
      addressValue = arr2str(dataBuffer.slice(addressValueIndex, addressValueIndex + addressLength));
      break;
    case ADDRESS_TYPES.IPV6:
      addressLength = 16;
      const dv = new DataView(dataBuffer.slice(addressValueIndex, addressValueIndex + addressLength).buffer);
      const ipv6 = new Array();
      for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
      addressValue = ipv6.join(":");
      break;
    default:
      return { hasError: true, message: "Invalid addressType: " + addressType };
  }
  if (!addressValue) return { hasError: true, message: "Address is empty" };
  const portIndex = addressValueIndex + addressLength;
  const portBuffer = dataBuffer.slice(portIndex, portIndex + 2);
  const portRemote = new DataView(portBuffer.buffer, portBuffer.byteOffset, 2).getUint16(0);
  return {
    hasError: false,
    addressRemote: addressValue,
    addressType,
    portRemote,
    rawDataIndex: portIndex + 4,
    rawClientData: dataBuffer.slice(portIndex + 4),
    version: null,
    isUDP,
  };
}

// ============================================================
// WEBSOCKET & TCP/UDP OUTBOUND HANDLER
// ============================================================
async function remoteSocketToWS(remoteSocket, webSocket, responseHeader, retry, log) {
  let header = responseHeader;
  let hasIncomingData = false;

  try {
    await remoteSocket.readable.pipeTo(
      new WritableStream({
        async write(chunk, controller) {
          hasIncomingData = true;
          if (webSocket.readyState !== WS_READY_STATE_OPEN) {
            controller.error("webSocket closed");
            return;
          }
          if (header) {
            webSocket.send(await new Blob([header, chunk]).arrayBuffer());
            header = null;
          } else {
            webSocket.send(chunk);
          }
        },
        close() {
          log("remoteConnection readable closed, hasData: " + hasIncomingData);
        },
        abort(reason) {
          log("remoteConnection abort: " + reason);
        },
      })
    );
  } catch (error) {
    log("remoteSocketToWS error: " + (error.message || error));
  }

  // Jika belum ada data masuk dari koneksi direct dan fungsi retry tersedia, coba lewat ProxyIP
  if (!hasIncomingData && retry) {
    log("retrying via proxyIP...");
    await retry();
    return;
  }

  safeCloseWebSocket(webSocket);
}

async function handleTCPOutbound(remoteSocket, addressRemote, portRemote, rawClientData, webSocket, responseHeader, log, targetProxyIP) {
  async function connectAndWrite(address, port) {
    const tcpSocket = connect({ hostname: address, port: Number(port) });
    remoteSocket.value = tcpSocket;
    log("connected to " + address + ":" + port);
    const writer = tcpSocket.writable.getWriter();
    await writer.write(rawClientData);
    writer.releaseLock();
    return tcpSocket;
  }

  async function retryWithProxy() {
    if (!targetProxyIP) {
      log("No targetProxyIP provided, closing WS");
      safeCloseWebSocket(webSocket);
      return;
    }
    const [pHost, pPort] = targetProxyIP.split(/[:=-]/);
    try {
      const tcpSocket = await connectAndWrite(pHost.trim(), parseInt(pPort, 10) || portRemote);
      await remoteSocketToWS(tcpSocket, webSocket, responseHeader, null, log);
    } catch (e) {
      log("retryWithProxy failed: " + e.message);
      safeCloseWebSocket(webSocket);
    }
  }

  try {
    const tcpSocket = await connectAndWrite(addressRemote, portRemote);
    await remoteSocketToWS(tcpSocket, webSocket, responseHeader, retryWithProxy, log);
  } catch (err) {
    log("Direct connect failed, trying proxy: " + err.message);
    await retryWithProxy();
  }
}


function base64ToArrayBuffer(base64Str) {
  if (!base64Str) return { error: null };
  try {
    const decode = atob(base64Str.replace(/-/g, "+").replace(/_/g, "/"));
    return { earlyData: Uint8Array.from(decode, (c) => c.charCodeAt(0)).buffer, error: null };
  } catch (error) {
    return { error };
  }
}

function createReadableWebSocketStream(webSocketServer, earlyDataHeader, log) {
  let readableStreamCancel = false;
  return new ReadableStream({
    start(controller) {
      webSocketServer.addEventListener("message", (e) => {
        if (!readableStreamCancel) controller.enqueue(e.data);
      });
      webSocketServer.addEventListener("close", () => {
        safeCloseWebSocket(webSocketServer);
        if (!readableStreamCancel) controller.close();
      });
      webSocketServer.addEventListener("error", (err) => {
        log("ws error");
        controller.error(err);
      });
      const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
      if (error) controller.error(error);
      else if (earlyData) controller.enqueue(earlyData);
    },
    cancel(reason) {
      if (!readableStreamCancel) {
        log("Stream canceled: " + reason);
        readableStreamCancel = true;
        safeCloseWebSocket(webSocketServer);
      }
    },
  });
}

async function handleUDPOutbound(webSocket, responseHeader, log) {
  let isHeaderSent = false;
  const transformStream = new TransformStream({
    transform(chunk, controller) {
      for (let index = 0; index < chunk.byteLength; ) {
        const lengthBuffer = chunk.slice(index, index + 2);
        const udpPacketLength = new DataView(lengthBuffer.buffer, lengthBuffer.byteOffset, 2).getUint16(0);
        controller.enqueue(new Uint8Array(chunk.slice(index + 2, index + 2 + udpPacketLength)));
        index += 2 + udpPacketLength;
      }
    },
  });
  transformStream.readable
    .pipeTo(
      new WritableStream({
        async write(chunk) {
          const resp = await fetch("https://1.1.1." + "1/dns-query", {
            method: "POST",
            headers: { "content-type": "application/dns-message" },
            body: chunk,
          });
          const dnsQueryResult = await resp.arrayBuffer();
          const udpSize = dnsQueryResult.byteLength;
          const udpSizeBuffer = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);
          if (webSocket.readyState === WS_READY_STATE_OPEN) {
            log("DoH success, DNS length: " + udpSize);
            if (isHeaderSent) {
              webSocket.send(await new Blob([udpSizeBuffer, dnsQueryResult]).arrayBuffer());
            } else {
              webSocket.send(await new Blob([responseHeader, udpSizeBuffer, dnsQueryResult]).arrayBuffer());
              isHeaderSent = true;
            }
          }
        },
      })
    )
    .catch((e) => log("DNS UDP error: " + e));
  const writer = transformStream.writable.getWriter();
  return {
    write(chunk) {
      writer.write(chunk);
    },
  };
}

function safeCloseWebSocket(socket) {
  try {
    if (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING) socket.close();
  } catch (e) {
    console.error("safeCloseWebSocket error", e);
  }
}

async function websocketHandler(request, vmessUuid, targetProxyIP) {
  // ... (biarkan kode atasnya sama persis seperti di file Anda) ...

          handleTCPOutbound(
            remoteSocketWrapper,
            protocolHeader.addressRemote,
            protocolHeader.portRemote,
            protocolHeader.rawClientData,
            webSocket,
            protocolHeader.version,
            log,
            targetProxyIP
          );
        },
        // ... (biarkan kode bawahnya sama persis) ...

  let addressLog = "", portLog = "";
  const log = (info, event) => console.log("[" + addressLog + ":" + portLog + "] " + info, event || "");

  const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
  const readableWebSocketStream = createReadableWebSocketStream(webSocket, earlyDataHeader, log);

  let remoteSocketWrapper = { value: null };
  let udpStreamWrite = null, isDNS = false;

  readableWebSocketStream
    .pipeTo(
      new WritableStream({
        async write(chunk) {
          if (isDNS && udpStreamWrite) return udpStreamWrite(chunk);
          if (remoteSocketWrapper.value) {
            const writer = remoteSocketWrapper.value.writable.getWriter();
            await writer.write(chunk);
            writer.releaseLock();
            return;
          }

          const bufferChunk = new Uint8Array(chunk);
          const protocol = await detectProtocol(bufferChunk, vmessUuid);
          let protocolHeader;

          if (protocol === PROTOCOLS_MAP.P1) protocolHeader = parseP1Header(bufferChunk);
          else if (protocol === PROTOCOLS_MAP.P2) protocolHeader = parseP2Header(bufferChunk);
          else if (protocol === PROTOCOLS_MAP.P4) protocolHeader = await parseP4Header(bufferChunk, vmessUuid);
          else if (protocol === PROTOCOLS_MAP.P3) protocolHeader = parseP3Header(bufferChunk);
          else throw new Error("Unknown Protocol!");

          addressLog = protocolHeader.addressRemote;
          portLog = protocolHeader.portRemote + " -> " + (protocolHeader.isUDP ? "UDP" : "TCP");
          if (protocolHeader.hasError) throw new Error(protocolHeader.message);

          if (protocolHeader.isUDP) {
            if (protocolHeader.portRemote === DNS_PORT) isDNS = true;
            else throw new Error("UDP only support for DNS port 53");
          }

          if (isDNS) {
            const { write } = await handleUDPOutbound(webSocket, protocolHeader.version, log);
            udpStreamWrite = write;
            udpStreamWrite(protocolHeader.rawClientData);
            return;
          }

          handleTCPOutbound(
            remoteSocketWrapper,
            protocolHeader.addressRemote,
            protocolHeader.portRemote,
            protocolHeader.rawClientData,
            webSocket,
            protocolHeader.version,
            log,
            targetProxyIP // <-- Tambahkan ini
          );
        },
        close() {
          log("readableWebSocketStream closed");
        },
        abort(reason) {
          log("readableWebSocketStream aborted", JSON.stringify(reason));
        },
      })
    )
    .catch((err) => log("pipeTo error", err));

  return new Response(null, { status: 101, webSocket: client });
}

// ============================================================
// FUNGSI PEMBANTU & TAMPILAN WEB (/sub)
// ============================================================
function getFlagEmoji(isoCode) {
  if (!isoCode || isoCode.length !== 2) return "🌐";
  const codePoints = isoCode
    .toUpperCase()
    .split("")
    .map((char) => 127397 + char.charCodeAt());
  return String.fromCodePoint(...codePoints);
}

function shuffleArray(array) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [array[i], array[j]] = [array[j], array[i]];
  }
}

function buildWebUI(actualHost, proxyList, page, searchQuery = "", isShuffle = false, vmessFixedUuid = CONFIG_VMESS_UUID) {
  const startIndex = PROXY_PER_PAGE * page;
  const totalPages = Math.max(1, Math.ceil(proxyList.length / PROXY_PER_PAGE));
  const uuid = crypto.randomUUID();
  const params = new URLSearchParams();
  if (searchQuery) params.set("q", searchQuery);
  if (isShuffle) params.set("shuffle", "1");
  const querySuffix = params.toString() ? `?${params.toString()}` : "";

  const shuffleParams = new URLSearchParams();
  if (searchQuery) shuffleParams.set("q", searchQuery);
  shuffleParams.set("shuffle", "1");
  const shuffleUrl = `/sub/0?${shuffleParams.toString()}`;

  const autoRotateVlessSG = `vless://${uuid}@${actualHost}:443?encryption=none&type=ws&host=${actualHost}&path=%2FSG&security=tls&sni=${actualHost}#Auto-Rotate-SG-TLS`;

  let cardsHtml = "";
  for (let i = startIndex; i < startIndex + PROXY_PER_PAGE; i++) {
    const proxy = proxyList[i];
    if (!proxy) break;

    const targetIpPort = `${proxy.proxyIP}:${proxy.proxyPort}`;
    const links = generateAccountLinks(uuid, actualHost, proxy, i + 1, vmessFixedUuid);
    const labels = new Array("VMess TLS", "VLESS TLS", "Trojan TLS", "VMess NTLS", "VLESS NTLS", "Trojan NTLS");

    const buttonsHtml = links
      .map((link, idx) => {
        const safeLink = link.replace(/"/g, "&quot;");
        return `<button type="button" data-link="${safeLink}" onclick="copyFromBtn(this)" class="px-3 py-1.5 text-xs font-medium rounded bg-blue-600 hover:bg-blue-500 text-white transition cursor-pointer">${labels[idx]}</button>`;
      })
      .join("");

    cardsHtml += `
      <div class="proxy-card bg-slate-800 border border-slate-700 rounded-xl p-4 shadow flex flex-col justify-between" data-status="checking">
        <div>
          <div class="flex justify-between items-center mb-2 gap-2">
            <span class="font-semibold text-base">${getFlagEmoji(proxy.country)} ${proxy.org}</span>
            <span class="text-xs px-2 py-0.5 rounded bg-slate-700 text-slate-300 shrink-0">${targetIpPort}</span>
          </div>
          <div class="flex flex-wrap gap-2 mt-3">${buttonsHtml}</div>
        </div>
        <div class="mt-4 pt-3 border-t border-slate-700/70 flex items-center justify-between">
          <button type="button" data-target="${targetIpPort}" onclick="checkProxyStatus(this, '${targetIpPort}')" class="status-btn w-full py-2 px-3 text-xs font-semibold rounded-lg bg-slate-700 hover:bg-slate-600 text-slate-200 transition cursor-pointer">
            Menunggu Cek...
          </button>
        </div>
      </div>`;
  }

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proxy Panel - ${actualHost}</title>
  <script src="https://cdn.tailwindcss.${"com"}"></script>
</head>
<body class="bg-slate-900 text-slate-100 min-h-screen p-4 md:p-8">
  <div class="max-w-4xl mx-auto">
    <header class="mb-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-800 pb-4">
      <div>
        <h1 class="text-2xl font-bold text-blue-400">Cloudflare Worker Proxy</h1>
        <p class="text-sm text-slate-400">Sumber: Nautica KV • Total: ${proxyList.length} • Hal ${page + 1}/${totalPages} • <span id="activeCount" class="text-emerald-400 font-semibold">Aktif: 0</span></p>
      </div>
      <div class="flex flex-wrap gap-2">
        <a href="${shuffleUrl}" class="px-3 py-2 text-xs bg-amber-600 hover:bg-amber-500 rounded-lg font-bold text-white">Acak Proxy Hidup</a>
        <button type="button" data-link="${autoRotateVlessSG}" onclick="copyFromBtn(this)" class="px-3 py-2 text-xs bg-sky-600 hover:bg-sky-500 rounded-lg font-bold text-white cursor-pointer">Salin Auto-SG</button>
        <button type="button" id="toggleDeadBtn" onclick="toggleDeadProxies()" class="px-3 py-2 text-xs bg-slate-700 hover:bg-slate-600 rounded-lg font-medium cursor-pointer">Tampilkan yang Mati</button>
      </div>
    </header>

    <form action="/sub/0" method="GET" class="mb-4 flex flex-col sm:flex-row gap-3">
      <input
        type="text"
        name="q"
        value="${searchQuery.replace(/"/g, "&quot;")}"
        placeholder="Cari negara (ID, SG, JP), ISP (DigitalOcean, Alibaba), atau IP..."
        class="flex-1 px-4 py-3.5 text-base rounded-xl bg-slate-800 border border-slate-700 text-white placeholder-slate-400 focus:outline-none focus:border-blue-500"
      />
      <button type="submit" class="px-8 py-3.5 text-base font-bold rounded-xl bg-blue-600 hover:bg-blue-500 text-white transition cursor-pointer shrink-0">
        Cari Proxy
      </button>
      ${searchQuery || isShuffle ? `<a href="/sub" class="px-5 py-3.5 text-base font-semibold rounded-xl bg-slate-700 hover:bg-slate-600 text-center text-slate-200 shrink-0">Reset</a>` : ""}
    </form>

    <div id="scanNotice" class="mb-4 text-xs text-amber-300 bg-amber-950/50 border border-amber-800/50 rounded-lg px-4 py-2.5">
      Sedang memindai status proxy secara otomatis... Proxy yang mati (OFF) otomatis disembunyikan.
    </div>

    <main id="proxyGrid" class="grid grid-cols-1 md:grid-cols-2 gap-4">
      ${cardsHtml || "<p class='text-slate-400 col-span-2 text-center py-8'>Tidak ada proxy yang cocok dengan pencarian Anda.</p>"}
    </main>

    <div id="noActiveMsg" class="hidden text-center py-10 bg-slate-800/60 border border-slate-700 rounded-xl mt-4">
      <p class="mb-3 text-slate-300">Semua proxy di halaman ini sedang mati (OFF).</p>
      <div class="flex justify-center gap-3">
        <a href="${shuffleUrl}" class="inline-block px-4 py-2 bg-amber-600 hover:bg-amber-500 text-white text-sm font-bold rounded-lg">Acak Ulang Proxy</a>
        <a href="/sub/${page + 1}${querySuffix}" class="inline-block px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium rounded-lg">Halaman Berikutnya →</a>
      </div>
    </div>

    <footer class="mt-8 flex justify-between items-center text-sm">
      <a href="/sub/${Math.max(0, page - 1)}${querySuffix}" class="px-4 py-2 bg-slate-800 border border-slate-700 rounded-lg hover:bg-slate-700 ${page === 0 ? "pointer-events-none opacity-40" : ""}">← Sebelumnya</a>
      <span class="text-slate-400">Halaman ${page + 1} dari ${totalPages}</span>
      <a href="/sub/${page + 1}${querySuffix}" class="px-4 py-2 bg-slate-800 border border-slate-700 rounded-lg hover:bg-slate-700 ${page + 1 >= totalPages ? "pointer-events-none opacity-40" : ""}">Berikutnya →</a>
    </footer>
  </div>

  <script>
    let showDead = false;
    let activeCount = 0;
    let checkedCount = 0;

    function copyFromBtn(btn) {
      const text = btn.getAttribute("data-link");
      const origText = btn.innerText;

      function onSuccess() {
        btn.innerText = "Tersalin!";
        btn.classList.remove("bg-blue-600", "bg-sky-600");
        btn.classList.add("bg-emerald-600");
        setTimeout(() => {
          btn.innerText = origText;
          btn.classList.remove("bg-emerald-600");
          btn.classList.add(origText.includes("Auto") ? "bg-sky-600" : "bg-blue-600");
        }, 1200);
      }

      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(onSuccess).catch(() => fallbackCopy(text, onSuccess));
      } else {
        fallbackCopy(text, onSuccess);
      }
    }

    function fallbackCopy(text, callback) {
      const textarea = document.createElement("textarea");
      textarea.value = text;
      textarea.style.position = "fixed";
      textarea.style.opacity = "0";
      document.body.appendChild(textarea);
      textarea.focus();
      textarea.select();
      try {
        document.execCommand("copy");
        callback();
      } catch (err) {
        prompt("Salin manual konfigurasi di bawah ini:", text);
      }
      document.body.removeChild(textarea);
    }

    function toggleDeadProxies() {
      showDead = !showDead;
      const btn = document.getElementById("toggleDeadBtn");
      btn.innerText = showDead ? "Sembunyikan yang Mati" : "Tampilkan yang Mati";
      document.querySelectorAll(".proxy-card[data-status='dead']").forEach(card => {
        card.style.display = showDead ? "flex" : "none";
      });
    }

    async function checkProxyStatus(btn, target, isAuto = false) {
      const card = btn.closest(".proxy-card");
      btn.disabled = true;
      btn.innerText = "Mengecek...";
      btn.className = "status-btn w-full py-2 px-3 text-xs font-semibold rounded-lg bg-amber-600 text-white cursor-wait";

      try {
        const res = await fetch("/check?target=" + encodeURIComponent(target));
        const data = await res.json();
        if (data.proxyip) {
          btn.innerText = "ON (" + data.latency + " ms)";
          btn.className = "status-btn w-full py-2 px-3 text-xs font-bold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer";
          if (card) {
            if (isAuto && card.dataset.status !== "alive") {
              activeCount++;
              document.getElementById("activeCount").innerText = "Aktif: " + activeCount;
            }
            card.dataset.status = "alive";
            card.style.display = "flex";
          }
        } else {
          btn.innerText = "OFF (Dead)";
          btn.className = "status-btn w-full py-2 px-3 text-xs font-bold rounded-lg bg-rose-600 hover:bg-rose-500 text-white cursor-pointer";
          if (card) {
            card.dataset.status = "dead";
            if (!showDead) card.style.display = "none";
          }
        }
      } catch (e) {
        btn.innerText = "OFF (Dead)";
        btn.className = "status-btn w-full py-2 px-3 text-xs font-bold rounded-lg bg-rose-600 hover:bg-rose-500 text-white cursor-pointer";
        if (card) {
          card.dataset.status = "dead";
          if (!showDead) card.style.display = "none";
        }
      } finally {
        btn.disabled = false;
        if (isAuto) {
          checkedCount++;
          const totalBtns = document.querySelectorAll(".status-btn").length;
          if (checkedCount >= totalBtns) {
            const notice = document.getElementById("scanNotice");
            if (notice) {
              notice.innerText = "Pemindaian selesai! Ditemukan " + activeCount + " proxy aktif di halaman ini.";
              notice.className = "mb-4 text-xs text-emerald-400 bg-emerald-950/50 border border-emerald-800/50 rounded-lg px-4 py-2.5";
            }
            if (activeCount === 0 && !showDead) {
              document.getElementById("noActiveMsg").classList.remove("hidden");
            }
          }
        }
      }
    }

    window.addEventListener("DOMContentLoaded", () => {
      const buttons = document.querySelectorAll(".status-btn");
      if (buttons.length === 0) {
        const notice = document.getElementById("scanNotice");
        if (notice) notice.style.display = "none";
        return;
      }
      buttons.forEach((btn, index) => {
        setTimeout(() => {
          const target = btn.getAttribute("data-target");
          checkProxyStatus(btn, target, true);
        }, index * 120);
      });
    });
  </script>
</body>
</html>`;
}

function encodeBase64UTF8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}
