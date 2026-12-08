import indexHtml from "./index.html";
import adminHtml from "./admin.html";

const WEEK = 7 * 24 * 3600 * 1000;
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const sha = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function hashPw(pw, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, key, 256));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
const json = (d, s = 200, h = {}) =>
  new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", ...h } });
const page = (b) =>
  new Response(b, {
    headers: {
      "content-type": "text/html;charset=utf-8",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "strict-origin-when-cross-origin",
      "content-security-policy":
        "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
    },
  });

async function currentUser(req, env) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.get("cookie") || "");
  if (!m) return null;
  return await env.DB.prepare(
    "SELECT u.id, u.email, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha(m[1]), Date.now()).first();
}
async function startSession(env, userId) {
  const t = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha(t), userId, Date.now() + WEEK).run();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(Date.now()).run();
  return `sid=${t}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${WEEK / 1000}`;
}
const clearCookie = "sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";

function cleanJob(b) {
  const s = (v, max) => String(v ?? "").trim().slice(0, max);
  const j = {
    name: s(b.name, 100), category: s(b.category, 40),
    sal_min: parseInt(b.sal_min, 10), sal_max: parseInt(b.sal_max, 10),
    difficulty: parseInt(b.difficulty, 10), time_to_learn: s(b.time_to_learn, 60), how_to_start: s(b.how_to_start, 300),
  };
  const ok = j.name && j.category && j.time_to_learn && j.how_to_start &&
    Number.isInteger(j.sal_min) && Number.isInteger(j.sal_max) && j.sal_min >= 0 && j.sal_max >= j.sal_min && j.sal_max <= 10000000 &&
    j.difficulty >= 1 && j.difficulty <= 5;
  return ok ? j : null;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname.replace(/\/+$/, "") || "/";
    const method = req.method;
    try {
      if (method === "GET" && p === "/") return page(indexHtml);
      if (method === "GET" && p === "/admin") return page(adminHtml);
      if (!p.startsWith("/api/")) return new Response("Not found", { status: 404 });

      // CSRF defence: cookies are SameSite=Strict, and writes must come from this origin.
      if (method !== "GET" && req.headers.get("origin") !== url.origin) return json({ error: "Bad origin." }, 403);
      const body = async () => { try { return await req.json(); } catch { return {}; } };
      const user = await currentUser(req, env);

      if (p === "/api/jobs" && method === "GET") {
        const { results } = await env.DB.prepare("SELECT id, name, category, sal_min, sal_max, difficulty, time_to_learn, how_to_start FROM jobs ORDER BY id").all();
        return json({ jobs: results });
      }
      if (p === "/api/me" && method === "GET") return json({ user: user || null });

      if (p === "/api/register" && method === "POST") {
        const b = await body();
        const email = String(b.email || "").trim().toLowerCase();
        const pw = String(b.password || "");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({ error: "Enter a valid email address." }, 400);
        if (pw.length < 8 || pw.length > 128) return json({ error: "Password must be 8 to 128 characters." }, 400);
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hash = await hashPw(pw, salt);
        const role = email === String(env.ADMIN_EMAIL || "").trim().toLowerCase() ? "admin" : "user";
        let r;
        try {
          r = await env.DB.prepare("INSERT INTO users (email, pass_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(email, hash, hex(salt), role, Date.now()).run();
        } catch { return json({ error: "That email is already registered." }, 409); }
        const id = r.meta.last_row_id;
        return json({ user: { id, email, role } }, 201, { "set-cookie": await startSession(env, id) });
      }

      if (p === "/api/login" && method === "POST") {
        const b = await body();
        const email = String(b.email || "").trim().toLowerCase();
        const pw = String(b.password || "").slice(0, 128);
        const u = await env.DB.prepare("SELECT id, email, role, pass_hash, salt FROM users WHERE email = ?").bind(email).first();
        const h = await hashPw(pw, u ? unhex(u.salt) : new Uint8Array(16)); // same work whether or not the user exists
        if (!u || !safeEq(h, u.pass_hash)) return json({ error: "Wrong email or password." }, 401);
        return json({ user: { id: u.id, email: u.email, role: u.role } }, 200, { "set-cookie": await startSession(env, u.id) });
      }

      if (p === "/api/logout" && method === "POST") {
        const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.get("cookie") || "");
        if (m) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha(m[1])).run();
        return json({ ok: true }, 200, { "set-cookie": clearCookie });
      }

      if (p === "/api/favorites") {
        if (!user) return json({ error: "Log in to save careers." }, 401);
        if (method === "GET") {
          const { results } = await env.DB.prepare("SELECT job_id FROM favorites WHERE user_id = ?").bind(user.id).all();
          return json({ ids: results.map((r) => r.job_id) });
        }
        if (method === "POST") {
          const id = parseInt((await body()).job_id, 10);
          if (!Number.isInteger(id)) return json({ error: "Invalid career." }, 400);
          const del = await env.DB.prepare("DELETE FROM favorites WHERE user_id = ? AND job_id = ?").bind(user.id, id).run();
          if (del.meta.changes) return json({ saved: false });
          try { await env.DB.prepare("INSERT INTO favorites (user_id, job_id) VALUES (?, ?)").bind(user.id, id).run(); }
          catch { return json({ error: "Career not found." }, 404); }
          return json({ saved: true });
        }
      }

      if (p.startsWith("/api/admin/")) {
        if (!user) return json({ error: "Log in first." }, 401);
        if (user.role !== "admin") return json({ error: "Admins only." }, 403);

        if (p === "/api/admin/users" && method === "GET") {
          const { results } = await env.DB.prepare("SELECT id, email, role, created_at FROM users ORDER BY id DESC").all();
          return json({ users: results });
        }
        let m = /^\/api\/admin\/users\/(\d+)$/.exec(p);
        if (m && method === "DELETE") {
          if (Number(m[1]) === user.id) return json({ error: "You cannot delete your own account." }, 400);
          await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(Number(m[1])).run();
          return json({ ok: true });
        }
        if (p === "/api/admin/jobs" && method === "POST") {
          const j = cleanJob(await body());
          if (!j) return json({ error: "Check the fields: all are required, max pay must be at least min pay, difficulty 1 to 5." }, 400);
          const r = await env.DB.prepare("INSERT INTO jobs (name, category, sal_min, sal_max, difficulty, time_to_learn, how_to_start) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(j.name, j.category, j.sal_min, j.sal_max, j.difficulty, j.time_to_learn, j.how_to_start).run();
          return json({ id: r.meta.last_row_id }, 201);
        }
        m = /^\/api\/admin\/jobs\/(\d+)$/.exec(p);
        if (m && method === "PUT") {
          const j = cleanJob(await body());
          if (!j) return json({ error: "Check the fields: all are required, max pay must be at least min pay, difficulty 1 to 5." }, 400);
          await env.DB.prepare("UPDATE jobs SET name=?, category=?, sal_min=?, sal_max=?, difficulty=?, time_to_learn=?, how_to_start=? WHERE id=?")
            .bind(j.name, j.category, j.sal_min, j.sal_max, j.difficulty, j.time_to_learn, j.how_to_start, Number(m[1])).run();
          return json({ ok: true });
        }
        if (m && method === "DELETE") {
          await env.DB.prepare("DELETE FROM jobs WHERE id = ?").bind(Number(m[1])).run();
          return json({ ok: true });
        }
      }
      return json({ error: "Not found." }, 404);
    } catch (e) {
      return json({ error: "Server error." }, 500);
    }
  },
};
