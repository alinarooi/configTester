import tls from "node:tls";
import net from "node:net";
import crypto from "node:crypto";

function requireEnv(name) {
  const value = process.env[name];
  if (!value) {
    console.error(`متغیر محیطی ${name} تنظیم نشده است.`);
    process.exit(1);
  }
  return value;
}

const CF_ALL_URL = requireEnv("CF_ALL_URL");
const CF_UPDATE_URL = requireEnv("CF_UPDATE_URL");

const CONCURRENCY = Number(process.env.CONCURRENCY || 20);
const SSTP_CONCURRENCY = Number(process.env.SSTP_CONCURRENCY || 5);
const TEST_TIMEOUT_MS = Number(process.env.TEST_TIMEOUT_MS || 5000);
const MIN_KEEP_RATIO = Number(process.env.MIN_KEEP_RATIO || 0.5);
// طبق مشخصات MS-SSTP سرور تا ۶۰ ثانیه فرصت پاسخ دادن داره؛ این مقدار رو هم‌راستا با اسپک بالا بردیم.
const SSTP_TIMEOUT_MS = Number(process.env.SSTP_TIMEOUT_MS || 60000);

function isIpv4OrIpv6(str) {
  return net.isIP(str) !== 0;
}

function cleanHostValue(val) {
  return String(val || "")
    .replace(/^https?:\/\//i, "")
    .split("/")[0]
    .split(":")[0]
    .trim();
}

function resolveSstpHostname(rawServer) {
  const candidates = [
    rawServer.full_host,
    rawServer.host_name,
    rawServer.hostname,
    rawServer.address,
  ]
    .map(cleanHostValue)
    .filter(Boolean);

  for (const cand of candidates) {
    if (!isIpv4OrIpv6(cand)) {
      if (cand.startsWith("public-vpn") && !cand.includes(".")) {
        return `${cand}.opengw.net`;
      }
      if (cand.startsWith("vpn") && !cand.includes(".")) {
        return `${cand}.opengw.net`;
      }
      return cand;
    }
  }

  return candidates[0] || "";
}

// =====================================================================
// Cloudflare - GET (دریافت لیست سرورها از ورکر کلودفلر)
// =====================================================================
async function fetchCloudflareServers(url) {
  console.log(`در حال دریافت لیست سرورها از ورکر کلودفلر: ${url}`);
  const res = await fetch(url, {
    signal: AbortSignal.timeout(15000),
  });

  if (!res.ok) {
    throw new Error(`Cloudflare HTTP ${res.status}`);
  }

  const arr = await res.json();

  if (!Array.isArray(arr)) {
    throw new Error("پاسخ ورکر کلودفلر آرایه نیست.");
  }

  return arr
    .map((o, i) => {
      const address = cleanHostValue(o.address || o.uri || o.link || "");
      const hostname = resolveSstpHostname(o);
      const fullHost = cleanHostValue(o.full_host || hostname || address);
      const rawHostName = String(
        o.host_name ||
          (!isIpv4OrIpv6(fullHost) && fullHost.includes(".")
            ? fullHost.split(".")[0]
            : "") ||
          ""
      ).trim();
      const rawPort = String(o.port ?? "443").trim();
      const numericPort = Number(rawPort) || 443;
      const protocol = String(o.protocol || "softether_tcp").trim();
      const operator = String(o.operator || "").trim();
      const country = String(o.country || o.name || "Unknown").trim();

      return {
        id: String(o.id ?? i),
        address,
        full_host: fullHost,
        host_name: rawHostName,
        hostname,
        port: numericPort,
        protocol,
        operator,
        country,
        icon: String(o.icon || country || "").trim(),
        port_source: String(o.port_source || "config").trim(),
        ping: Number.isFinite(Number(o.ms))
          ? Number(o.ms)
          : Number.isFinite(Number(o.ping))
          ? Number(o.ping)
          : -1,
        tested_at: Number.isFinite(Number(o.tested_at))
          ? Number(o.tested_at)
          : 0,
        raw: o,
      };
    })
    .filter((s) => s.address.length > 0 || s.hostname.length > 0);
}

// =====================================================================
// Cloudflare - UPDATE (جایگزینی لیست سرورها با ساختار یکسان با ورودی)
// =====================================================================
function formatServerForCloudflare(s, index, nowSec) {
  const base = s.raw && typeof s.raw === "object" ? s.raw : {};
  const address = cleanHostValue(s.address || base.address || s.hostname || "");
  const fullHost = cleanHostValue(
    s.full_host || base.full_host || s.hostname || address
  );
  const hostName = String(
    s.host_name ||
      base.host_name ||
      (!isIpv4OrIpv6(fullHost) && fullHost.includes(".")
        ? fullHost.split(".")[0]
        : "") ||
      ""
  ).trim();
  const port = Number(s.port ?? base.port ?? 443) || 443;
  const protocol = String(
    s.protocol || base.protocol || "softether_tcp"
  ).trim();
  const country = String(s.country || base.country || "Unknown").trim();
  const icon = String(s.icon || base.icon || country).trim();
  const portSource = String(s.port_source || base.port_source || "").trim();

  const item = {
    ...base,
    id: String(base.id ?? index),
    address,
    full_host: fullHost,
    port,
    protocol,
    operator: String(s.operator ?? base.operator ?? "").trim(),
    country,
    icon,
    ok: true,
    reason: "ok",
    ms: Number.isFinite(Number(s.ping)) && s.ping >= 0 ? Number(s.ping) : 0,
    tested_at: nowSec,
  };

  if (hostName) {
    item.host_name = hostName;
  }
  if (portSource) {
    item.port_source = portSource;
  }

  return item;
}

async function uploadToCloudflare(url, healthyServers, existingServersCount) {
  if (!Array.isArray(healthyServers)) {
    throw new Error("لیست نهایی آرایه نیست.");
  }

  if (
    existingServersCount > 10 &&
    healthyServers.length < existingServersCount * MIN_KEEP_RATIO
  ) {
    console.warn(
      `⚠️ هشدار امنیتی: تعداد سرورهای سالم (${healthyServers.length}) کمتر از حد مجاز نسبت به قبلی‌ها (${existingServersCount}) است. آپدیت لغو شد تا سرورها پاک نشوند.`
    );
    return;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const serversPayload = healthyServers.map((s, index) =>
    formatServerForCloudflare(s, index, nowSec)
  );

  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
    },
    body: JSON.stringify({
      mode: "replace",
      servers: serversPayload,
    }),
    signal: AbortSignal.timeout(30000),
  });

  const responseText = await res.text();

  if (!res.ok) {
    throw new Error(
      `Cloudflare update HTTP ${res.status}: ${responseText.slice(0, 500)}`
    );
  }

  console.log(
    `☁️ Cloudflare با موفقیت آپدیت شد: ${serversPayload.length} سرور سالم باقی ماند.`
  );
}

// =====================================================================
// SoftEther TCP Probe Tester
// =====================================================================
function testSoftEtherTcp(ip, port, timeoutMs = TEST_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (ok, reason = "ok") => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(
        ok ? { ok: true, ms: Date.now() - start, reason } : { ok: false, reason }
      );
    };

    socket.setTimeout(timeoutMs);
    socket.on("connect", () => finish(true, "ok"));
    socket.on("timeout", () => finish(false, "timeout"));
    socket.on("error", (err) => finish(false, err?.code || "tcp_error"));

    try {
      socket.connect(port, ip);
    } catch (err) {
      finish(false, err?.code || "connect_error");
    }
  });
}

async function testAllSoftEther(servers, concurrency) {
  const healthy = [];
  let nextIndex = 0;

  async function worker() {
    while (true) {
      const i = nextIndex++;
      if (i >= servers.length) return;

      const server = servers[i];
      const address = server.address || server.hostname;
      const port = Number(server.port) || 443;

      const res = await testSoftEtherTcp(address, port, TEST_TIMEOUT_MS);

      if (res.ok) {
        healthy.push({ ...server, ping: res.ms, protocol: "softether_tcp" });
        console.log(
          `✅ [SoftEther] سالم (${res.ms}ms): ${address}:${port} [operator=${server.operator}]`
        );
      } else {
        console.log(
          `❌ [SoftEther] ناسالم (${res.reason}): ${address}:${port} [operator=${server.operator}]`
        );
      }
    }
  }

  await Promise.all(
    Array.from(
      { length: Math.min(Math.max(concurrency, 1), Math.max(servers.length, 1)) },
      worker
    )
  );

  healthy.sort((a, b) => a.ping - b.ping);
  return healthy;
}

// =====================================================================
// SSTP Handshake Tester (با فریم باینری SSTP و SNI)
//
// اصلاحات نسبت به نسخه‌ی قبلی، طبق مشخصات رسمی MS-SSTP
// (https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp):
//   ۱) Content-Length باید مقدار ویژه‌ی ULONGLONG_MAX باشه، نه 0.
//      مقدار 0 باعث می‌شه خیلی از سرورها اصلاً این رو SSTP تشخیص ندن و
//      هیچ پاسخی نفرستن -> دقیقاً همون timeout یکنواختی که روی تقریباً
//      همه‌ی سرورها می‌دیدید.
//   ۲) مسیر درخواست باید با "/" تموم بشه: /sra_{GUID}/
//   ۳) چون فقط داریم سلامت هندشیک رو می‌سنجیم، دیگه نیازی به ارسال
//      بسته‌ی باینری CALL_CONNECT نیست؛ طبق اسپک هم باید اول منتظر
//      پاسخ 200 از سرور بمونیم، نه اینکه بلافاصله پشت سرش بفرستیمش.
// =====================================================================
function isValidSstpResponse(buf) {
  if (!buf || buf.length === 0) return false;
  const text = buf.toString("latin1");
  const hasHttp200 =
    text.includes("HTTP/1.1 200") || text.includes("HTTP/1.0 200");
  const hasSstpBinary =
    buf.length >= 6 && buf[0] === 0x10 && (buf[1] & 0x01) === 0x01;
  return hasHttp200 || hasSstpBinary;
}

function testSstpHandshake(hostname, port = 443, timeoutMs = SSTP_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const cleanHost = cleanHostValue(hostname);
    if (!cleanHost) {
      resolve({ ok: false, reason: "empty_host" });
      return;
    }

    let settled = false;
    let sawSecureConnect = false;
    const chunks = [];
    const start = Date.now();

    const finish = (ok, reason = "ok") => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {}
      resolve(
        ok ? { ok: true, ms: Date.now() - start, reason } : { ok: false, reason }
      );
    };

    const socket = tls.connect({
      host: cleanHost,
      port: Number(port) || 443,
      servername: isIpv4OrIpv6(cleanHost) ? undefined : cleanHost,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    socket.on("secureConnect", () => {
      sawSecureConnect = true;
      const guid = "BA195980-CD49-458b-9E23-C84EE0ADCD75";
      const correlationId = `{${crypto.randomUUID()}}`;

      // توجه: اسلش انتهایی مسیر و مقدار صحیح Content-Length هر دو طبق اسپک الزامی‌اند.
      const httpReq =
        `SSTP_DUPLEX_POST /sra_{${guid}}/ HTTP/1.1\r\n` +
        `Host: ${cleanHost}\r\n` +
        `SSTPCORRELATIONID: ${correlationId}\r\n` +
        `Content-Length: 18446744073709551615\r\n\r\n`;

      socket.write(httpReq);
    });

    socket.on("data", (chunk) => {
      chunks.push(chunk);
      const fullBuf = Buffer.concat(chunks);
      if (isValidSstpResponse(fullBuf)) {
        finish(true, "sstp_ok");
      }
    });

    socket.on("error", (err) => {
      const code = err?.code || err?.message || "tls_error";
      // اگه حتی TLS handshake هم کامل نشده، یعنی مشکل شبکه/پورته نه پروتکل SSTP.
      finish(false, sawSecureConnect ? code : `tls_handshake_failed:${code}`);
    });

    socket.on("timeout", () => {
      finish(false, sawSecureConnect ? "timeout_after_tls" : "timeout_before_tls");
    });

    socket.on("end", () => {
      const fullBuf = Buffer.concat(chunks);
      const ok = isValidSstpResponse(fullBuf);
      finish(ok, ok ? "ok_on_end" : "ended_without_sstp_response");
    });
  });
}

async function testAllSstp(servers, concurrency) {
  const healthy = [];
  let nextIndex = 0;

  async function worker() {
    while (true) {
      const i = nextIndex++;
      if (i >= servers.length) return;

      const server = servers[i];
      const targetHost = server.hostname || server.full_host || server.address;
      const port = Number(server.port) || 443;
      const res = await testSstpHandshake(targetHost, port, SSTP_TIMEOUT_MS);

      if (res.ok) {
        healthy.push({ ...server, ping: res.ms, protocol: "sstp" });
        console.log(
          `✅ [SSTP] سالم (${res.ms}ms): ${targetHost}:${port} [ip=${server.address}]`
        );
      } else {
        console.log(
          `❌ [SSTP] ناسالم (${res.reason}): ${targetHost}:${port} [ip=${server.address}]`
        );
      }
    }
  }

  await Promise.all(
    Array.from(
      { length: Math.min(Math.max(concurrency, 1), Math.max(servers.length, 1)) },
      worker
    )
  );

  healthy.sort((a, b) => a.ping - b.ping);
  return healthy;
}

// =====================================================================
// Main Workflow
// =====================================================================
async function main() {
  console.log("🚀 شروع فرایند تست و بروزرسانی سرورها از ورکر کلودفلر...");

  let servers = [];
  try {
    servers = await fetchCloudflareServers(CF_ALL_URL);
    console.log(`☁️ تعداد کل سرورهای دریافتی از ورکر: ${servers.length}`);
  } catch (e) {
    console.error("❌ خطا در دریافت سرورها از ورکر:", e.message);
    process.exit(1);
  }

  if (servers.length === 0) {
    console.log("⚠️ هیچ سروری برای تست در ورکر وجود ندارد.");
    return;
  }

  const softetherServers = servers.filter(
    (s) => s.protocol === "softether_tcp" || !s.protocol
  );
  const sstpServers = servers.filter((s) => s.protocol === "sstp");

  console.log(
    `📊 تفکیک برای تست: ${softetherServers.length} SoftEther و ${sstpServers.length} SSTP`
  );

  console.log("🧪 در حال تست سرورهای SoftEther...");
  const healthySoftEther = await testAllSoftEther(softetherServers, CONCURRENCY);

  console.log("🧪 در حال تست سرورهای SSTP...");
  const healthySstp = await testAllSstp(sstpServers, SSTP_CONCURRENCY);

  const allHealthyServers = [...healthySoftEther, ...healthySstp];

  console.log(
    `🎉 کل سرورهای سالم نهایی جهت نگهداری در ورکر: ${allHealthyServers.length} از ${servers.length}`
  );

  try {
    await uploadToCloudflare(CF_UPDATE_URL, allHealthyServers, servers.length);
  } catch (e) {
    console.error("❌ خطا در ارسال سرورهای سالم به ورکر:", e.message);
    process.exit(1);
  }

  console.log("✅ عملیات تست و بروزرسانی با موفقیت به پایان رسید.");
}

main().catch((err) => {
  console.error("❌ خطای ناشناخته:", err);
  process.exit(1);
});
