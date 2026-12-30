// spec-sheet: hands over a product specification sheet (a page image to view
// and the PDF to download) in exchange for a company email and phone number.
//
// Same gating as submit-rfq: origin allowlist, POST only, size cap, honeypot,
// HMAC timing token, rate limit (when Upstash is configured), strict checks.
// On top of that, personal mailboxes are refused and the email domain must be
// able to receive mail. Every request is stored and emailed to the owner.
// The sheets live in sheets.ts, generated from the Products page data.

import { FREE, SHEETS } from "./sheets.ts";

const ALLOWED_ORIGINS = new Set([
  "https://www.tradesoil.com",
  "https://tradesoil.com",
]);
const MAX_BODY_BYTES = 4 * 1024;
const MIN_FILL_MS = 3000;
const MAX_TOKEN_AGE_MS = 60 * 60 * 1000;
const RATE_MAX = 10; // sheets per IP per window
const RATE_WINDOW_S = 900;
const FROM = "enquiries@tradesoil.com";
const TO = "info@tradesoil.com";
const RELOAD = "Please reload the page and try again.";
const DISPOSABLE = new Set([
  "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
  "trashmail.com", "yopmail.com", "sharklasers.com", "getnada.com",
]);

function json(body: unknown, status: number, origin: string | null) {
  const allow = origin && ALLOWED_ORIGINS.has(origin)
    ? origin
    : "https://www.tradesoil.com";
  return new Response(body === null ? "ok" : JSON.stringify(body), {
    status,
    headers: {
      "Access-Control-Allow-Origin": allow,
      "Access-Control-Allow-Headers": "content-type, apikey, x-client-info",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Vary": "Origin",
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

const enc = new TextEncoder();
async function hmacHex(secret: string, msg: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let out = 0;
  for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}
function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function clientIp(req: Request): string {
  return (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "unknown";
}

async function limited(ip: string): Promise<boolean> {
  const url = Deno.env.get("UPSTASH_REDIS_REST_URL");
  const token = Deno.env.get("UPSTASH_REDIS_REST_TOKEN");
  if (!url || !token || ip === "unknown") return false;
  try {
    const key = `sheet:${ip}`;
    const res = await fetch(`${url}/pipeline`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: JSON.stringify([["INCR", key], ["EXPIRE", key, RATE_WINDOW_S, "NX"]]),
      signal: AbortSignal.timeout(3000),
    });
    const out = await res.json();
    return Array.isArray(out) && Number(out[0]?.result ?? 0) > RATE_MAX;
  } catch {
    return false;
  }
}

// False only when DNS clearly says the domain cannot receive mail. If the
// lookup itself fails, the visitor gets the benefit of the doubt.
async function receivesMail(domain: string): Promise<boolean> {
  const ask = async (type: string) => {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`,
      { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(4000) },
    );
    if (!res.ok) throw new Error("dns");
    const d = await res.json();
    if (d.Status === 3) return null; // the domain does not exist
    if (d.Status !== 0) throw new Error("dns");
    return ((d.Answer || []) as { type: number; data: string }[]);
  };
  try {
    const mx = await ask("MX");
    if (mx === null) return false;
    const hosts = mx.filter((a) => a.type === 15);
    if (hosts.length) return hosts.some((a) => !/^\d+\s+\.$/.test(a.data.trim()));
    const a = await ask("A"); // mail may go straight to the domain itself
    return a !== null && a.some((x) => x.type === 1);
  } catch {
    return true;
  }
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin");
  const cid = crypto.randomUUID();
  const log = (event: string, extra: Record<string, unknown> = {}) =>
    console.log(JSON.stringify({ cid, fn: "spec-sheet", event, ...extra }));

  if (req.method === "OPTIONS") return json(null, 200, origin);
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405, origin);
  if (origin && !ALLOWED_ORIGINS.has(origin)) {
    log("reject_origin");
    return json({ error: "Forbidden" }, 403, origin);
  }
  if (!(req.headers.get("content-type") || "").includes("application/json")) {
    return json({ error: "Bad request" }, 400, origin);
  }
  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) return json({ error: "Payload too large" }, 413, origin);
  let p: Record<string, unknown>;
  try {
    p = JSON.parse(raw);
  } catch {
    return json({ error: "Bad request" }, 400, origin);
  }
  if (!p || typeof p !== "object") return json({ error: "Bad request" }, 400, origin);

  // Bots: an empty success, so they learn nothing.
  if (typeof p.contact_reference === "string" && p.contact_reference.trim()) {
    log("honeypot");
    return json({ ok: true }, 200, origin);
  }

  const ts = Number(p.ts);
  const secret = Deno.env.get("FORM_HMAC_SECRET") || "";
  if (
    !ts || !secret ||
    !timingSafeEqual(String(p.sig || ""), await hmacHex(secret, String(ts)))
  ) {
    log("reject_token");
    return json({ error: RELOAD }, 400, origin);
  }
  const age = Date.now() - ts;
  if (age < MIN_FILL_MS) {
    log("reject_too_fast");
    return json({ ok: true }, 200, origin);
  }
  if (age > MAX_TOKEN_AGE_MS) return json({ error: RELOAD }, 400, origin);

  if (await limited(clientIp(req))) {
    log("rate_limited");
    return json({ error: "Too many requests. Please try again later." }, 429, origin);
  }

  const product = String(p.product || "");
  const email = String(p.email || "").trim().toLowerCase();
  const phone = String(p.phone || "").trim();
  const digits = phone.replace(/\D/g, "").length;
  if (
    !Object.hasOwn(SHEETS, product) || email.length > 254 ||
    !/^[a-z0-9._%+'-]+@([a-z0-9-]+\.)+[a-z]{2,}$/.test(email) ||
    phone.length > 30 || !/^[\d\s+().-]+$/.test(phone) || digits < 8 || digits > 15
  ) {
    log("validation_fail");
    return json({ error: "Please check your details and try again." }, 422, origin);
  }
  const domain = email.split("@")[1];
  if (FREE.test(domain) || DISPOSABLE.has(domain)) {
    log("personal_email");
    return json({ error: "Please use your company email, not a personal one like Gmail or Yahoo." }, 422, origin);
  }
  if (!(await receivesMail(domain))) {
    log("dead_domain");
    return json({ error: "We could not find that email address's company domain. Please check the spelling." }, 422, origin);
  }

  const sheet = SHEETS[product];
  let kept = false;
  try {
    const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const res = await fetch(`${Deno.env.get("SUPABASE_URL")}/rest/v1/contact_submissions`, {
      method: "POST",
      headers: {
        apikey: key,
        Authorization: `Bearer ${key}`,
        "Content-Type": "application/json",
        Prefer: "return=minimal",
      },
      body: JSON.stringify([{
        name: "Spec sheet request",
        company: domain,
        email,
        product: `Spec sheet: ${sheet.title}`,
        volume: "",
        destination: "",
        message: `Phone: ${phone}`,
      }]),
      signal: AbortSignal.timeout(6000),
    });
    kept = res.ok;
    if (!res.ok) log("db_error", { status: res.status });
  } catch {
    log("db_exception");
  }

  try {
    const wa = phone.replace(/\D/g, "");
    const row = (k: string, v: string) =>
      `<tr><td style="padding:6px 10px;font-weight:600">${k}</td><td style="padding:6px 10px">${v}</td></tr>`;
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${Deno.env.get("RESEND_API_KEY")}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: FROM,
        to: [TO],
        reply_to: email,
        subject: `Spec sheet opened: ${sheet.title} (${domain})`,
        html: `<h2 style="color:#008053;font-family:sans-serif">Someone opened the ${sheet.title} spec sheet</h2>` +
          `<table cellpadding="0" style="font-family:sans-serif;font-size:14px;border-collapse:collapse">` +
          row("Email", escapeHtml(email)) +
          row("Phone", `${escapeHtml(phone)} (<a href="https://wa.me/${wa}">WhatsApp</a>)`) +
          row("Company website", `<a href="https://${escapeHtml(domain)}">${escapeHtml(domain)}</a>`) +
          row("Product", sheet.title) + `</table>` +
          `<p style="color:#888;font-size:12px;margin-top:20px">From tradesoil.com/products, ref ${cid}</p>`,
        text: `Someone opened the ${sheet.title} spec sheet\n\nEmail: ${email}\nPhone: ${phone}\nCompany website: ${domain}\n\nref ${cid}`,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (res.ok) kept = true;
    else log("email_error", { status: res.status });
  } catch {
    log("email_exception");
  }

  // Never hand over a sheet when the contact was lost.
  if (!kept) return json({ error: "Service unavailable" }, 502, origin);
  log("success", { product });
  return json({ ok: true, file: sheet.file, page: sheet.page, pdf: sheet.pdf }, 200, origin);
});
