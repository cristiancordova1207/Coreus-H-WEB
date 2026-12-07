// Cloudflare Pages Function · API de reseñas de Coreus. Reseñas en KV (clave "reviews"), imágenes en KV ("img:<id>").
// GET    /api/reviews          -> lista pública
// POST   /api/reviews          -> añadir   (Authorization: Bearer ADMIN_KEY)
// PUT    /api/reviews?id=...   -> editar   (Authorization)
// DELETE /api/reviews?id=...   -> borrar   (Authorization; borra también sus imágenes)
// Cuerpo: { n: nombre, c: país (2 letras), e: estrellas 1-5, t: texto, p: producto, keep: [ids de imágenes que se quedan], imgs: [data:image/...;base64] }
const MAX_IMGS = 4, MAX_IMG_BYTES = 1_500_000;
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });

function authed(req, env) {
  const got = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const want = env.ADMIN_KEY || "";
  if (!want || got.length !== want.length) return false;
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0;
}

const list = async (env) => JSON.parse((await env.REVIEWS.get("reviews")) || "[]");
const save = (env, all) => env.REVIEWS.put("reviews", JSON.stringify(all));

// valida los campos de texto; devuelve null si algo no vale
function fields(b) {
  const n = String(b.n || "").trim().slice(0, 32);
  const c = String(b.c || "").toLowerCase();
  const e = Math.round(Number(b.e));
  const t = String(b.t || "").trim().slice(0, 400);
  const p = String(b.p || "").trim().slice(0, 32);
  if (!n || !t || !/^[a-z]{2}$/.test(c) || !(e >= 1 && e <= 5)) return null;
  return { n, c, e, t, p };
}

// guarda las imágenes nuevas (data URLs) y devuelve sus ids
async function storeImgs(env, imgs) {
  const ids = [];
  for (const d of imgs) {
    const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(String(d));
    if (!m) throw new Error("Imagen no válida");
    const bytes = Uint8Array.from(atob(m[2]), (ch) => ch.charCodeAt(0));
    if (bytes.length > MAX_IMG_BYTES) throw new Error("Imagen demasiado grande");
    const id = crypto.randomUUID();
    await env.REVIEWS.put("img:" + id, bytes, { metadata: { type: m[1] } });
    ids.push(id);
  }
  return ids;
}
const dropImgs = (env, ids = []) => Promise.all(ids.map((id) => env.REVIEWS.delete("img:" + id)));

export async function onRequest({ request: req, env }) {
  const url = new URL(req.url);
  if (req.method === "GET") return json(await list(env));
  // contraseña corta = adivinable: el panel no funciona hasta que tenga 16+ caracteres
  if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 16) return json({ error: "Falta configurar ADMIN_KEY (mínimo 16 caracteres)" }, 503);
  if (!authed(req, env)) return json({ error: "Contraseña incorrecta" }, 401);

  // ponytail: todas las reseñas en un solo valor de KV; si dos admins guardan a la vez gana el último. Pasar a D1 si hay varios admins.
  const all = await list(env);
  const id = url.searchParams.get("id");

  if (req.method === "DELETE") {
    const r = all.find((x) => x.id === id);
    await save(env, all.filter((x) => x.id !== id));
    if (r) await dropImgs(env, r.i);
    return json({ ok: true });
  }
  if (req.method !== "POST" && req.method !== "PUT") return json({ error: "Método no permitido" }, 405);

  const b = await req.json().catch(() => ({}));
  const f = fields(b);
  if (!f) return json({ error: "Datos no válidos (nombre, país, estrellas y texto)" }, 400);
  const old = req.method === "PUT" ? all.find((x) => x.id === id) : null;
  if (req.method === "PUT" && !old) return json({ error: "Esa reseña ya no existe" }, 404);
  const keep = (old?.i || []).filter((x) => (b.keep || []).includes(x));
  const imgs = Array.isArray(b.imgs) ? b.imgs : [];
  if (keep.length + imgs.length > MAX_IMGS) return json({ error: `Máximo ${MAX_IMGS} imágenes` }, 400);
  let added;
  try { added = await storeImgs(env, imgs); } catch (ex) { return json({ error: ex.message }, 400); }

  if (old) {
    await dropImgs(env, (old.i || []).filter((x) => !keep.includes(x)));
    Object.assign(old, f, { i: [...keep, ...added], u: Date.now() });
    await save(env, all);
    return json(old);
  }
  const r = { id: crypto.randomUUID(), ...f, i: added, d: Date.now() };
  all.unshift(r);
  await save(env, all);
  return json(r, 201);
}
