import { connect } from "cloudflare:sockets";

// ============================================================
// KONFIGURASI UTAMA (FOOLVPN PROXY BANK - KV & RAW)
// ============================================================
const DEFAULT_ROOT_DOMAIN = "workers.dev";
const DEFAULT_SERVICE_NAME = "v2";

const PROXY_BANK_URL = "https://raw.githubusercontent." + "com/FoolVPN-ID/Nautica/main/proxyList.txt";
const KV_PROXY_URL = "https://raw.githubusercontent." + "com/FoolVPN-ID/Nautica/main/kvProxyList.json";
const CONVERTER_URL = "https://api.foolvpn." + "me/convert";
const DNS_SERVER_ADDRESS = "8.8.8.8";
const DNS_SERVER_PORT = 53;
const PROXY_PER_PAGE = 20;

const PORTS = new Array(443, 80);
const PROTOCOLS = ["vmess", "vless", "trojan"];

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

  // 1. Ambil daftar terkurasi dari kvProxyList.json (Auto-Update Nautica)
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

  // 2. Lengkapi nama ISP/Org & daftar cadangan dari proxyList.txt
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
function generateAccountLinks(uuid, actualHost, proxy, indexLabel = 1) {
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
          id: uuid,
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
      const url = new URL(request.url);

      applyHost(request.headers.get("Host"), env);

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADER_OPTIONS });
      }

      // ---- CEK STATUS PROXY (/check?target=IP:PORT) ----
      if (url.pathname === "/check") {
        const target = url.searchParams.get("target") || "";
        const [ip, port] = target.split(":");
        if (!ip) {
          return new Response(JSON.stringify({ proxyip: false }), {
            status: 400,
            headers: { ...CORS_HEADER_OPTIONS, "Content-Type": "application/json" },
          });
        }
        const startTime = Date.now();
        try {
          const checkRes = await fetch(`https://cprx-ku6.vercel.${"app"}/api/check?ip=${ip}&port=${port || 443}`);
          const data = await checkRes.json();
          const latency = data.delay || (Date.now() - startTime);
          return new Response(
            JSON.stringify({ proxyip: Boolean(data.proxyip || data.status === "ACTIVE"), latency }),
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

      // ---- 2. ROUTING KONEKSI WEBSOCKET (TUNNEL) ----
      if (request.headers.get("Upgrade") === "websocket") {
        const path = url.pathname;
        let selectedProxy = "";

        // 1. Routing langsung /IP-PORT (contoh: /103.193.179.158-443)
        const ipPortMatch = path.match(/^\/(\d+\.\d+\.\d+\.\d+)[:=-](\d+)$/);
        if (ipPortMatch) {
          selectedProxy = `${ipPortMatch[1]}:${ipPortMatch[2]}`;
          return await websocketHandler(request, selectedProxy);
        }

        // 2. Routing per negara (contoh: /ID, /SG, /SG2)
        const countryMatch = path.match(/^\/([A-Z]{2})(\d+)?$/i);
        if (countryMatch) {
          const countryCode = countryMatch[1].toUpperCase();
          const proxies = await getProxyList(proxyBankUrl, kvProxyUrl);
          const filtered = proxies.filter((p) => p.country === countryCode);
          if (!filtered.length) return new Response(`Proxy ${countryCode} kosong`, { status: 404 });
          const selected = countryMatch[2]
            ? filtered[parseInt(countryMatch[2], 10) - 1] || filtered[0]
            : filtered[Math.floor(Math.random() * filtered.length)];
          selectedProxy = `${selected.proxyIP}:${selected.proxyPort}`;
          return await websocketHandler(request, selectedProxy);
        }

        // 3. Routing acak semua negara (/ALL atau /PUTAR)
        if (/^\/(ALL|PUTAR)(\d+)?$/i.test(path)) {
          const proxies = await getProxyList(proxyBankUrl, kvProxyUrl);
          if (!proxies.length) return new Response("Daftar proxy kosong", { status: 404 });
          const selected = proxies[Math.floor(Math.random() * proxies.length)];
          selectedProxy = `${selected.proxyIP}:${selected.proxyPort}`;
          return await websocketHandler(request, selectedProxy);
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

        return new Response(buildWebUI(actualHost, proxyList, page, searchQuery, isShuffle), {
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
          const allLinks = generateAccountLinks(uuid, actualHost, proxy, result.length + 1);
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
// WEBSOCKET & PROTOKOL PARSER (VMESS, VLESS, TROJAN)
// ============================================================
async function websocketHandler(request, targetProxyIP) {
  const webSocketPair = new WebSocketPair();
  const [client, server] = Object.values(webSocketPair);
  server.accept();

  let remoteSocketWrapper = { value: null };
  let isDns = false;

  const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
  const readableStream = makeReadableWebSocketStream(server, earlyDataHeader);

  readableStream
    .pipeTo(
      new WritableStream({
        async write(chunk) {
          if (isDns) return;
          if (remoteSocketWrapper.value) {
            const writer = remoteSocketWrapper.value.writable.getWriter();
            await writer.write(chunk);
            writer.releaseLock();
            return;
          }

          const parsed = await parseProtocolHeader(chunk);
          if (parsed.hasError) {
            throw new Error(parsed.message);
          }

          if (parsed.isUDP) {
            if (parsed.portRemote === 53) {
              isDns = true;
              await handleUDPOutBound(server, parsed.rawClientData, parsed.version);
            } else {
              throw new Error("UDP hanya didukung untuk port DNS 53");
            }
            return;
          }

          await handleTCPOutBound(
            remoteSocketWrapper,
            parsed.addressRemote,
            parsed.portRemote,
            parsed.rawClientData,
            server,
            parsed.version,
            targetProxyIP
          );
        },
        close() {},
        abort() {},
      })
    )
    .catch(() => {
      safeCloseWebSocket(server);
    });

  return new Response(null, { status: 101, webSocket: client });
}

function makeReadableWebSocketStream(wsServer, earlyDataHeader) {
  let streamCancelled = false;
  return new ReadableStream({
    start(controller) {
      wsServer.addEventListener("message", (event) => {
        if (!streamCancelled) controller.enqueue(event.data);
      });
      wsServer.addEventListener("close", () => {
        safeCloseWebSocket(wsServer);
        if (!streamCancelled) controller.close();
      });
      wsServer.addEventListener("error", (err) => controller.error(err));

      if (earlyDataHeader) {
        try {
          const base64 = earlyDataHeader.replace(/-/g, "+").replace(/_/g, "/");
          const binaryStr = atob(base64);
          const bytes = Uint8Array.from(binaryStr, (c) => c.charCodeAt(0));
          controller.enqueue(bytes.buffer);
        } catch (e) {}
      }
    },
    cancel() {
      streamCancelled = true;
      safeCloseWebSocket(wsServer);
    },
  });
}

async function parseProtocolHeader(buffer) {
  if (buffer.byteLength < 24) {
    return { hasError: true, message: "Data header terlalu pendek" };
  }

  const bytes = new Uint8Array(buffer);

  // 1. CEK PROTOKOL TROJAN (Byte ke-56 & 57 adalah CRLF: 0x0D 0x0A)
  if (buffer.byteLength >= 62 && bytes[56] === 0x0d && bytes[57] === 0x0a) {
    return parseTrojanHeader(buffer);
  }

  // 2. CEK PROTOKOL VLESS (Byte pertama = 0x00, diikuti 16 byte UUID)
  if (bytes[0] === 0x00) {
    const vlessResult = parseVlessHeader(buffer);
    if (!vlessResult.hasError) return vlessResult;
  }

  // 3. CEK PROTOKOL VMESS
  return await parseVmessHeader(buffer);
}

// --- PARSER VLESS ---
function parseVlessHeader(buffer) {
  const version = new Uint8Array(buffer.slice(0, 1))[0];
  const optLength = new Uint8Array(buffer.slice(17, 18))[0];
  const command = new Uint8Array(buffer.slice(18 + optLength, 19 + optLength))[0];

  if (command !== 1 && command !== 2) {
    return { hasError: true, message: "Command VLESS tidak didukung" };
  }

  const portIndex = 19 + optLength;
  const portRemote = new DataView(buffer.slice(portIndex, portIndex + 2)).getUint16(0);
  const addressType = new Uint8Array(buffer.slice(portIndex + 2, portIndex + 3))[0];

  let addressIndex = portIndex + 3;
  let addressValue = "";
  let addressLength = 0;

  if (addressType === 1) {
    addressLength = 4;
    addressValue = new Uint8Array(buffer.slice(addressIndex, addressIndex + 4)).join(".");
  } else if (addressType === 2) {
    addressLength = new Uint8Array(buffer.slice(addressIndex, addressIndex + 1))[0];
    addressIndex += 1;
    addressValue = new TextDecoder().decode(buffer.slice(addressIndex, addressIndex + addressLength));
  } else if (addressType === 3) {
    addressLength = 16;
    const dv = new DataView(buffer.slice(addressIndex, addressIndex + 16));
    const ipv6 = [];
    for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
    addressValue = ipv6.join(":");
  } else {
    return { hasError: true, message: `Tipe alamat VLESS tidak valid: ${addressType}` };
  }

  return {
    hasError: false,
    addressRemote: addressValue,
    portRemote,
    rawClientData: buffer.slice(addressIndex + addressLength),
    version: new Uint8Array([version, 0]),
    isUDP: command === 2,
  };
}

// --- PARSER TROJAN ---
function parseTrojanHeader(buffer) {
  const socks5Data = buffer.slice(58);
  if (socks5Data.byteLength < 6) {
    return { hasError: true, message: "Data Trojan terlalu pendek" };
  }

  const view = new DataView(socks5Data);
  const cmd = view.getUint8(0);
  if (cmd !== 1 && cmd !== 3) {
    return { hasError: true, message: "Command Trojan tidak didukung" };
  }

  const atype = view.getUint8(1);
  let addressLength = 0;
  let addressIndex = 2;
  let addressValue = "";

  if (atype === 1) {
    addressLength = 4;
    addressValue = new Uint8Array(socks5Data.slice(addressIndex, addressIndex + 4)).join(".");
  } else if (atype === 3) {
    addressLength = new Uint8Array(socks5Data.slice(addressIndex, addressIndex + 1))[0];
    addressIndex += 1;
    addressValue = new TextDecoder().decode(socks5Data.slice(addressIndex, addressIndex + addressLength));
  } else if (atype === 4) {
    addressLength = 16;
    const ipv6 = [];
    for (let i = 0; i < 8; i++) ipv6.push(view.getUint16(addressIndex + i * 2).toString(16));
    addressValue = ipv6.join(":");
  } else {
    return { hasError: true, message: `Tipe alamat Trojan tidak valid: ${atype}` };
  }

  const portIndex = addressIndex + addressLength;
  const portRemote = view.getUint16(portIndex);

  let payloadOffset = portIndex + 2;
  if (
    socks5Data.byteLength >= payloadOffset + 2 &&
    view.getUint8(payloadOffset) === 0x0d &&
    view.getUint8(payloadOffset + 1) === 0x0a
  ) {
    payloadOffset += 2;
  }

  return {
    hasError: false,
    addressRemote: addressValue,
    portRemote,
    rawClientData: socks5Data.slice(payloadOffset),
    version: null,
    isUDP: cmd === 3,
  };
}

// --- PARSER VMESS ---
async function parseVmessHeader(buffer) {
  try {
    const bytes = new Uint8Array(buffer);
    if (bytes.length < 42) return { hasError: true, message: "Paket VMess tidak valid" };

    const view = new DataView(buffer);
    if (bytes[16] === 1) {
      const cmd = bytes[37];
      const portRemote = view.getUint16(38);
      const atype = bytes[40];
      let addr = "";
      let offset = 41;

      if (atype === 1) {
        addr = bytes.slice(offset, offset + 4).join(".");
        offset += 4;
      } else if (atype === 2) {
        const len = bytes[offset];
        offset += 1;
        addr = new TextDecoder().decode(bytes.slice(offset, offset + len));
        offset += len;
      } else if (atype === 3) {
        const ipv6 = [];
        for (let i = 0; i < 8; i++) ipv6.push(view.getUint16(offset + i * 2).toString(16));
        addr = ipv6.join(":");
        offset += 16;
      }
      const respHeader = new Uint8Array([bytes[33], 0, 0, 0]);
      return {
        hasError: false,
        addressRemote: addr,
        portRemote,
        rawClientData: buffer.slice(offset),
        version: respHeader,
        isUDP: cmd === 2,
      };
    }
    return { hasError: true, message: "Gunakan VLESS/Trojan atau VMess security=zero" };
  } catch (e) {
    return { hasError: true, message: `VMess error: ${e.message}` };
  }
}

// ============================================================
// KONEKSI TCP & UDP OUTBOUND (FALLBACK KE PROXYIP)
// ============================================================
async function handleTCPOutBound(remoteSocket, addressRemote, portRemote, rawClientData, wsServer, responseHeader, targetProxyIP) {
  async function connectAndWrite(address, port) {
    const tcpSocket = connect({ hostname: address, port: Number(port) });
    remoteSocket.value = tcpSocket;
    const writer = tcpSocket.writable.getWriter();
    await writer.write(rawClientData);
    writer.releaseLock();
    return tcpSocket;
  }

  async function retryWithProxyIP() {
    const [pHost, pPort] = (targetProxyIP || "").split(":");
    if (!pHost) {
      safeCloseWebSocket(wsServer);
      return;
    }
    try {
      const tcpSocket = await connectAndWrite(pHost, pPort || portRemote);
      tcpSocket.closed.catch(() => {}).finally(() => safeCloseWebSocket(wsServer));
      await pipeRemoteToWebSocket(tcpSocket, wsServer, responseHeader, null);
    } catch (e) {
      safeCloseWebSocket(wsServer);
    }
  }

  try {
    const tcpSocket = await connectAndWrite(addressRemote, portRemote);
    await pipeRemoteToWebSocket(tcpSocket, wsServer, responseHeader, retryWithProxyIP);
  } catch (err) {
    await retryWithProxyIP();
  }
}

async function pipeRemoteToWebSocket(remoteSocket, wsServer, responseHeader, retryFn) {
  let headerSent = false;
  let hasIncomingData = false;

  try {
    await remoteSocket.readable.pipeTo(
      new WritableStream({
        async write(chunk) {
          hasIncomingData = true;
          if (wsServer.readyState !== 1) return;
          if (responseHeader && !headerSent) {
            const combined = new Uint8Array(responseHeader.length + chunk.byteLength);
            combined.set(responseHeader, 0);
            combined.set(new Uint8Array(chunk), responseHeader.length);
            wsServer.send(combined.buffer);
            headerSent = true;
          } else {
            wsServer.send(chunk);
          }
        },
        close() {
          if (!hasIncomingData && retryFn) {
            retryFn();
            return;
          }
          safeCloseWebSocket(wsServer);
        },
        abort() {
          if (!hasIncomingData && retryFn) {
            retryFn();
            return;
          }
          safeCloseWebSocket(wsServer);
        },
      })
    );
  } catch (e) {
    if (!hasIncomingData && retryFn) {
      await retryFn();
      return;
    }
    safeCloseWebSocket(wsServer);
  }
}

async function handleUDPOutBound(wsServer, rawClientData, responseHeader) {
  let headerSent = false;
  const transformStream = new TransformStream({
    transform(chunk, controller) {
      for (let index = 0; index < chunk.byteLength; ) {
        const length = new DataView(chunk.slice(index, index + 2)).getUint16(0);
        const udpData = new Uint8Array(chunk.slice(index + 2, index + 2 + length));
        index = index + 2 + length;
        controller.enqueue(udpData);
      }
    },
  });

  transformStream.readable
    .pipeTo(
      new WritableStream({
        async write(dQuery) {
          const resp = await fetch(`https://${DNS_SERVER_ADDRESS}/dns-query`, {
            method: "POST",
            headers: { "content-type": "application/dns-message" },
            body: dQuery,
          });
          const dnsQueryResult = await resp.arrayBuffer();
          const udpSize = dnsQueryResult.byteLength;
          const udpSizeBuffer = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);
          if (wsServer.readyState === 1) {
            if (responseHeader && !headerSent) {
              const combined = new Uint8Array(responseHeader.length + 2 + udpSize);
              combined.set(responseHeader, 0);
              combined.set(udpSizeBuffer, responseHeader.length);
              combined.set(new Uint8Array(dnsQueryResult), responseHeader.length + 2);
              wsServer.send(combined.buffer);
              headerSent = true;
            } else {
              const combined = new Uint8Array(2 + udpSize);
              combined.set(udpSizeBuffer, 0);
              combined.set(new Uint8Array(dnsQueryResult), 2);
              wsServer.send(combined.buffer);
            }
          }
        },
      })
    )
    .catch(() => {});

  const writer = transformStream.writable.getWriter();
  await writer.write(rawClientData);
  writer.releaseLock();
}

function safeCloseWebSocket(ws) {
  try {
    if (ws.readyState === 1 || ws.readyState === 2) ws.close();
  } catch (e) {}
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

function buildWebUI(actualHost, proxyList, page, searchQuery = "", isShuffle = false) {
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
    const links = generateAccountLinks(uuid, actualHost, proxy, i + 1);
    const labels = ["VMess TLS", "VLESS TLS", "Trojan TLS", "VMess NTLS", "VLESS NTLS", "Trojan NTLS"];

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
