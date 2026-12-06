import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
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
const SSTP_TIMEOUT_MS = Number(process.env.SSTP_TIMEOUT_MS || 30000);

function isIpv4OrIpv6(str) {
  return net.isIP(str) !== 0;
}

function resolveSstpHostname(rawServer) {
  const candidates = [
    rawServer.full_host,
    rawServer.host_name,
    rawServer.hostname,
    rawServer.address,
  ]
    .map((v) => String(v || "").trim())
    .filter(Boolean);

  for (const cand of candidates) {
    if (!isIpv4OrIpv6(cand)) {
      if (cand.startsWith("public-vpn") && !cand.includes(".")) {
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
      const address = String(o.address || o.uri || o.link || "").trim();
      const hostname = resolveSstpHostname(o);
      const rawPort = String(o.port ?? "443").trim();
      const numericPort = Number(rawPort) || 443;
      const protocol = String(o.protocol || "softether_tcp").trim();
      const operator = String(o.operator || "").trim();

      return {
        id: String(o.id ?? i),
        address,
        hostname,
        port: numericPort,
        protocol,
        operator,
        country: String(o.country || o.name || "Unknown").trim(),
        ping: Number.isFinite(Number(o.ping)) ? Number(o.ping) : -1,
        icon: String(o.icon || "").trim(),
      };
    })
    .filter((s) => s.address.length > 0 || s.hostname.length > 0);
}

// =====================================================================
// Cloudflare - UPDATE (جایگزینی لیست سرورها با حذف ناسالم‌ها + محافظ امنیتی)
// =====================================================================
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
  const serversPayload = healthyServers.map((s, index) => ({
    id: String(index),
    address: String(s.address || s.hostname || "").trim(),
    full_host: String(s.hostname || s.address || "").trim(),
    port: Number(s.port) || 443,
    protocol: String(s.protocol || "softether_tcp").trim(),
    operator: String(s.operator || "").trim(),
    country: String(s.country || "Unknown").trim(),
    icon: String(s.icon || "").trim(),
    ok: true,
    reason: "ok",
    ms: Number.isFinite(Number(s.ping)) ? Number(s.ping) : 0,
    tested_at: nowSec,
  }));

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

    const finish = (ok) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok ? Date.now() - start : null);
    };

    socket.setTimeout(timeoutMs);
    socket.on("connect", () => finish(true));
    socket.on("timeout", () => finish(false));
    socket.on("error", () => finish(false));

    try {
      socket.connect(port, ip);
    } catch {
      finish(false);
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
      const address = server.address;
      const port = Number(server.port) || 443;

      const ping = await testSoftEtherTcp(address, port, TEST_TIMEOUT_MS);

      if (ping !== null) {
        healthy.push({ ...server, ping, protocol: "softether_tcp" });
        console.log(
          `✅ [SoftEther] سالم (${ping}ms): ${address}:${port} [operator=${server.operator}]`
        );
      } else {
        console.log(
          `❌ [SoftEther] ناسالم (حذف می‌شود): ${address}:${port} [operator=${server.operator}]`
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
// SSTP Handshake Tester (با استفاده از hostname و SNI)
// =====================================================================
function testSstpHandshake(hostname, port = 443, timeoutMs = SSTP_TIMEOUT_MS) {
  return new Promise((resolve) => {
    if (!hostname) {
      resolve(null);
      return;
    }

    let settled = false;
    let buffer = "";
    const start = Date.now();

    const finish = (ok) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok ? Date.now() - start : null);
    };

    const socket = tls.connect({
      host: hostname,
      port,
      servername: isIpv4OrIpv6(hostname) ? undefined : hostname,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    socket.on("secureConnect", () => {
      const guid = "BA195980-CD49-458b-9E23-C84EE0ADCD75";
      const correlationId = `{${crypto.randomUUID()}}`;
      const req =
        `SSTP_DUPLEX_POST /sra_{${guid}} HTTP/1.1\r\n` +
        `Host: ${hostname}\r\n` +
        `SSTPCORRELATIONID: ${correlationId}\r\n` +
        `Content-Length: 0\r\n\r\n`;
      socket.write(req);
    });

    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      if (
        buffer.includes("HTTP/1.1 200") ||
        buffer.includes("HTTP/1.0 200") ||
        buffer.includes("SSTP_DUPLEX_POST")
      ) {
        finish(true);
      }
    });

    socket.on("error", () => finish(false));
    socket.on("timeout", () => finish(false));
    socket.on("end", () => {
      const has200 =
        buffer.includes("HTTP/1.1 200") || buffer.includes("HTTP/1.0 200");
      finish(has200);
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
      const targetHost = server.hostname || server.address;
      const port = Number(server.port) || 443;
      const ping = await testSstpHandshake(targetHost, port, SSTP_TIMEOUT_MS);

      if (ping !== null) {
        healthy.push({ ...server, ping, protocol: "sstp" });
        console.log(
          `✅ [SSTP] سالم (${ping}ms): ${targetHost}:${port} [operator=${server.operator}]`
        );
      } else {
        console.log(
          `❌ [SSTP] ناسالم (حذف می‌شود): ${targetHost}:${port} [operator=${server.operator}]`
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
