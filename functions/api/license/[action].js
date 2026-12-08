// Servidor de licencias de Coreus · Cloudflare Pages Function + D1 (binding LIC).
// POST /api/license/auth    {k,h,n,b,p}   -> respuesta FIRMADA (RSA); el programa la verifica con la clave pública que lleva dentro
// POST /api/license/report  {k,h,kind,d}  -> el programa avisa de lo que ha detectado (depurador, herramientas, manipulación)
// POST /api/license/admin   {op,...}      -> Authorization: Bearer LICENSE_ADMIN_KEY
// Secretos: LIC_PRIV (clave privada RSA, PKCS8 base64), LIC_PEPPER, LICENSE_ADMIN_KEY.
const PLANS = { day: 86400, week: 604800, month: 2592000, lifetime: null };
const PRODUCTS = ["hwid", "crosshair", "scope", "cursor", "suite"];
const ALPH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 símbolos, sin I/O/0/1
const MAX_FAILS = 12, WINDOW = 10 * 60000, TOKEN_LIFE = 20 * 60000;

const enc = new TextEncoder();
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const norm = (k) => String(k || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
function same(a, b) {
  a = String(a || ""); b = String(b || "");
  if (!b || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

let priv;
async function sign(env, payload) {
  if (!priv) {
    const der = Uint8Array.from(atob(env.LIC_PRIV), (c) => c.charCodeAt(0));
    priv = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  }
  const d = JSON.stringify(payload);
  const s = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", priv, enc.encode(d)));
  return json({ d, s: btoa(String.fromCharCode(...s)) });
}

const log = (env, kh, ip, kind, detail) =>
  env.LIC.prepare("INSERT INTO events VALUES (?,?,?,?,?)").bind(Date.now(), kh || null, ip, kind, String(detail || "").slice(0, 300)).run();

export function newKey() {
  const r = crypto.getRandomValues(new Uint8Array(20));
  const s = [...r].map((x) => ALPH[x & 31]).join("");
  return s.match(/.{5}/g).join("-");
}

// crea keys (lo usa el panel admin y, más adelante, el pago con Binance)
export async function createKeys(env, { product, plan, count = 1, note = "", order_id = null }) {
  if (!PRODUCTS.includes(product) || !(plan in PLANS)) throw new Error("producto o plan no válido");
  count = Math.max(1, Math.min(100, Math.floor(Number(count) || 1)));
  const out = [], now = Date.now();
  for (let i = 0; i < count; i++) {
    const key = newKey(), k = norm(key);
    await env.LIC.prepare("INSERT INTO keys (kh,hint,product,plan,secs,created,note,order_id) VALUES (?,?,?,?,?,?,?,?)")
      .bind(await sha(env.LIC_PEPPER + k), k.slice(-5), product, plan, PLANS[plan], now, String(note).slice(0, 80), order_id).run();
    out.push(key);
  }
  return out;
}

async function auth(request, env, ip) {
  const now = Date.now();
  if (Math.random() < 0.02) await env.LIC.prepare("DELETE FROM attempts WHERE ts < ?").bind(now - 86400000).run();
  const fails = (await env.LIC.prepare("SELECT COUNT(*) AS c FROM attempts WHERE ip = ? AND ts > ?").bind(ip, now - WINDOW).first()).c;
  if (fails >= MAX_FAILS) return json({ ok: false, e: "rate" }, 429);

  let b; try { b = await request.json(); } catch { return json({ ok: false, e: "bad" }, 400); }
  const k = norm(b.k), h = String(b.h || ""), n = String(b.n || ""), p = String(b.p || ""), bs = String(b.b || "").toLowerCase();
  const fail = async (e, code, kh) => {
    await env.LIC.prepare("INSERT INTO attempts VALUES (?,?)").bind(ip, now).run();
    await log(env, kh, ip, "fail", e);
    return json({ ok: false, e }, code);
  };
  if (k.length !== 20 || !/^[0-9a-f]{64}$/.test(h) || !/^[0-9a-f]{32}$/.test(n) || !PRODUCTS.includes(p) || !/^[0-9a-f]{64}$/.test(bs)) return fail("bad", 400);

  const kh = await sha(env.LIC_PEPPER + k);
  const row = await env.LIC.prepare("SELECT * FROM keys WHERE kh = ?").bind(kh).first();
  if (!row || row.product !== p) return fail("invalid", 401, row ? kh : null);
  if (row.status !== "active") return fail("revoked", 403, kh);

  // solo los .exe oficiales (si hay builds registradas para el producto)
  const builds = (await env.LIC.prepare("SELECT sha FROM builds WHERE product = ?").bind(p).all()).results;
  if (builds.length && !builds.some((r) => r.sha === bs)) { await log(env, kh, ip, "build", bs); return json({ ok: false, e: "build" }, 403); }

  let { hwid, expires } = row;
  if (!hwid) { // primera activación: se ata a este PC y empieza a contar el tiempo
    expires = row.secs ? now + row.secs * 1000 : null;
    const r = await env.LIC.prepare("UPDATE keys SET hwid = ?, activated = ?, expires = ? WHERE kh = ? AND hwid IS NULL").bind(h, now, expires, kh).run();
    if (!r.meta.changes) { const again = await env.LIC.prepare("SELECT hwid, expires FROM keys WHERE kh = ?").bind(kh).first(); hwid = again.hwid; expires = again.expires; }
    else { hwid = h; await log(env, kh, ip, "activate", row.plan); }
  }
  if (!same(hwid, h)) return fail("hwid", 403, kh);
  if (expires && now > expires) return fail("expired", 403, kh);

  await env.LIC.prepare("UPDATE keys SET last_seen = ?, last_ip = ?, uses = uses + 1 WHERE kh = ?").bind(now, ip, kh).run();
  return sign(env, { ok: true, n, h, p, plan: row.plan, x: expires || 0, s: now, ttl: now + TOKEN_LIFE });
}

async function report(request, env, ip) {
  const now = Date.now();
  const recent = (await env.LIC.prepare("SELECT COUNT(*) AS c FROM events WHERE ip = ? AND kind = 'detect' AND ts > ?").bind(ip, now - WINDOW).first()).c;
  if (recent >= 30) return json({ ok: true });
  let b; try { b = await request.json(); } catch { return json({ ok: false }, 400); }
  const k = norm(b.k), kh = k.length === 20 ? await sha(env.LIC_PEPPER + k) : null;
  await log(env, kh, ip, "detect", String(b.kind || "").slice(0, 40) + " · " + String(b.d || "").slice(0, 200) + " · " + String(b.h || "").slice(0, 16));
  return json({ ok: true });
}

async function admin(request, env) {
  const got = (request.headers.get("authorization") || "").replace(/^Bearer /, "");
  if (!same(got, env.LICENSE_ADMIN_KEY)) return json({ ok: false }, 401);
  const b = await request.json().catch(() => ({}));
  const byHint = (h) => env.LIC.prepare("SELECT kh FROM keys WHERE hint = ?").bind(norm(h).slice(-5)).all();
  switch (b.op) {
    case "create":
      return json({ ok: true, keys: await createKeys(env, b) });
    case "import": { // keys ya existentes (p. ej. las 10 del Test Lab), como lifetime
      let n = 0;
      for (const key of b.keys || []) {
        const k = norm(key); if (k.length !== 20) continue;
        const r = await env.LIC.prepare("INSERT OR IGNORE INTO keys (kh,hint,product,plan,secs,created,note) VALUES (?,?,?,?,?,?,?)")
          .bind(await sha(env.LIC_PEPPER + k), k.slice(-5), b.product || "hwid", b.plan || "lifetime", PLANS[b.plan || "lifetime"], Date.now(), b.note || "importada").run();
        n += r.meta.changes;
      }
      return json({ ok: true, imported: n });
    }
    case "list":
      return json({ ok: true, keys: (await env.LIC.prepare("SELECT hint,product,plan,created,activated,expires,status,note,last_seen,uses, hwid IS NOT NULL AS bound FROM keys ORDER BY created DESC LIMIT 500").all()).results });
    case "revoke": case "unrevoke": case "reset_hwid": {
      const rows = (await byHint(b.hint)).results;
      if (rows.length !== 1) return json({ ok: false, e: rows.length ? "varias keys con ese final, usa más caracteres" : "no existe" }, 404);
      const sql = b.op === "reset_hwid" ? "UPDATE keys SET hwid = NULL WHERE kh = ?" : "UPDATE keys SET status = ? WHERE kh = ?";
      const st = b.op === "reset_hwid" ? env.LIC.prepare(sql).bind(rows[0].kh) : env.LIC.prepare(sql).bind(b.op === "revoke" ? "revoked" : "active", rows[0].kh);
      await st.run(); return json({ ok: true });
    }
    case "addbuild":
      await env.LIC.prepare("INSERT OR REPLACE INTO builds VALUES (?,?,?)").bind(b.product, String(b.sha).toLowerCase(), Date.now()).run();
      return json({ ok: true });
    case "clearbuilds":
      await env.LIC.prepare("DELETE FROM builds WHERE product = ?").bind(b.product).run();
      return json({ ok: true });
    case "events":
      return json({ ok: true, events: (await env.LIC.prepare("SELECT * FROM events ORDER BY ts DESC LIMIT 200").all()).results });
  }
  return json({ ok: false, e: "op" }, 400);
}

export async function onRequestPost({ request, env, params }) {
  const ip = request.headers.get("cf-connecting-ip") || "?";
  try {
    if (params.action === "auth") return await auth(request, env, ip);
    if (params.action === "report") return await report(request, env, ip);
    if (params.action === "admin") return await admin(request, env);
  } catch (e) { return json({ ok: false, e: "server" }, 500); }
  return json({ ok: false }, 404);
}
