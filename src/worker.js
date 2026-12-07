// API de reseñas de Coreus. Las reseñas viven en KV (clave "reviews").
// GET    /api/reviews          -> lista pública
// POST   /api/reviews          -> añadir (requiere Authorization: Bearer ADMIN_KEY)
// DELETE /api/reviews?id=...   -> borrar (requiere Authorization)
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });

function authed(req, env) {
  const got = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const want = env.ADMIN_KEY || "";
  if (!want || got.length !== want.length) return false;
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0;
}

async function list(env) {
  return JSON.parse((await env.REVIEWS.get("reviews")) || "[]");
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== "/api/reviews") return env.ASSETS.fetch(req);

    if (req.method === "GET") return json(await list(env));
    // contraseña corta = adivinable: el panel no funciona hasta que tenga 16+ caracteres
    if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 16) return json({ error: "Falta configurar ADMIN_KEY (mínimo 16 caracteres)" }, 503);
    if (!authed(req, env)) return json({ error: "Contraseña incorrecta" }, 401);

    // ponytail: un solo valor en KV; si dos admins guardan a la vez gana el último. Pasar a D1 si hay varios admins.
    const all = await list(env);
    if (req.method === "POST") {
      const b = await req.json().catch(() => ({}));
      const n = String(b.n || "").trim().slice(0, 32);
      const c = String(b.c || "").toLowerCase();
      const e = Math.round(Number(b.e));
      const t = String(b.t || "").trim().slice(0, 400);
      if (!n || !t || !/^[a-z]{2}$/.test(c) || !(e >= 1 && e <= 5)) return json({ error: "Datos no válidos" }, 400);
      const r = { id: crypto.randomUUID(), n, c, e, t, d: Date.now() };
      all.unshift(r);
      await env.REVIEWS.put("reviews", JSON.stringify(all));
      return json(r, 201);
    }
    if (req.method === "DELETE") {
      const id = url.searchParams.get("id");
      await env.REVIEWS.put("reviews", JSON.stringify(all.filter(r => r.id !== id)));
      return json({ ok: true });
    }
    return json({ error: "Método no permitido" }, 405);
  },
};
