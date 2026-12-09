import { getStore } from "@netlify/blobs";
import type { Config, Context } from "@netlify/functions";
import { pbkdf2Sync, randomBytes, createHmac, timingSafeEqual, createHash } from "node:crypto";

/*
  SamGest API
  - Accesso riservato a due utenti fissi: alessandro e samuele.
  - Password salvate solo come hash PBKDF2-SHA256 (210.000 iterazioni).
  - Sessione in un cookie HttpOnly firmato (HMAC), valido 15 minuti e rinnovato a ogni richiesta.
  - Ognuno può cambiare solo la propria password. Samuele si attiva con un codice monouso creato da Alessandro.
  - Archivio: un unico documento JSON su Netlify Blobs, scritto con controllo di concorrenza (onlyIfMatch).
*/

const USERS = ["alessandro", "samuele"] as const;
type User = (typeof USERS)[number];
const SESSION_MS = 15 * 60 * 1000;
const IT = 210000;


type Cred = { salt: string; it: number; hash: string; ver: number };
type Auth = {
  users: Record<User, Cred | null>;
  fails: Record<string, { n: number; until: number }>;
  invite: { hash: string; exp: number } | null;
};

const store = () => getStore({ name: "samgest", consistency: "strong" });

const json = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });

const hashPw = (pw: string, salt: string, it: number) =>
  pbkdf2Sync(pw, Buffer.from(salt, "utf8"), it, 32, "sha256").toString("hex");

const safeEq = (a: string, b: string) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

async function getSecret(): Promise<string> {
  const s = store();
  const cur = await s.get("secret");
  if (cur) return cur;
  const fresh = randomBytes(32).toString("hex");
  await s.set("secret", fresh, { onlyIfNew: true });
  return (await s.get("secret")) || fresh;
}

async function readAuth(): Promise<{ auth: Auth; etag?: string }> {
  const r = await store().getWithMetadata("auth", { type: "json" });
  if (r && r.data) return { auth: r.data as Auth, etag: r.etag };
  // L'archivio degli accessi esiste già sul server: se mancasse, nessuno può entrare finché non viene ripristinato.
  const auth: Auth = { users: { alessandro: null, samuele: null }, fails: {}, invite: null };
  await store().setJSON("auth", auth, { onlyIfNew: true });
  const again = await store().getWithMetadata("auth", { type: "json" });
  return { auth: (again?.data as Auth) || auth, etag: again?.etag };
}

async function updateAuth(fn: (a: Auth) => void | string): Promise<string | void> {
  for (let i = 0; i < 6; i++) {
    const { auth, etag } = await readAuth();
    const err = fn(auth);
    if (typeof err === "string") return err;
    const res = await store().setJSON("auth", auth, etag ? { onlyIfMatch: etag } : {});
    if (res.modified) return;
  }
  throw new Error("busy");
}

const b64u = (s: string) => Buffer.from(s).toString("base64url");
async function makeCookie(user: User, ver: number) {
  const payload = b64u(JSON.stringify({ u: user, v: ver, e: Date.now() + SESSION_MS }));
  const sig = createHmac("sha256", await getSecret()).update(payload).digest("base64url");
  return `sg=${payload}.${sig}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MS / 1000}`;
}
const clearCookie = "sg=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";

async function session(req: Request, auth: Auth): Promise<User | null> {
  const m = /(?:^|;\s*)sg=([^;]+)/.exec(req.headers.get("cookie") || "");
  if (!m) return null;
  const [payload, sig] = m[1].split(".");
  if (!payload || !sig) return null;
  const good = createHmac("sha256", await getSecret()).update(payload).digest("base64url");
  if (!safeEq(sig, good)) return null;
  try {
    const p = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!USERS.includes(p.u) || p.e < Date.now()) return null;
    const c = auth.users[p.u as User];
    if (!c || c.ver !== p.v) return null; // password cambiata: sessioni vecchie annullate
    return p.u;
  } catch {
    return null;
  }
}

const acc = (a: Auth) => ({
  alessandro: !!a.users.alessandro,
  samuele: !!a.users.samuele,
  invite: !!(a.invite && a.invite.exp > Date.now()),
});

const pwOk = (pw: unknown) => typeof pw === "string" && pw.length >= 8 && pw.length <= 200;

export default async (req: Request, context: Context) => {
  const url = new URL(req.url);
  const route = url.pathname.replace(/^\/api\//, "");
  if (req.method === "POST" && req.headers.get("x-sg") !== "1") return json({ error: "Richiesta non valida" }, 400);
  let body: any = {};
  if (req.method === "POST") {
    try { body = await req.json(); } catch { body = {}; }
  }

  try {
    const { auth } = await readAuth();

    /* ----- accesso ----- */
    if (route === "login" && req.method === "POST") {
      const user = body.user as User;
      if (!USERS.includes(user)) return json({ error: "Scegli Alessandro o Samuele." }, 400);
      const f = auth.fails[user];
      if (f && f.until > Date.now()) return json({ error: `Troppi tentativi. Riprova tra ${Math.ceil((f.until - Date.now()) / 1000)} secondi.` }, 429);
      const c = auth.users[user];
      const ok = !!c && typeof body.pw === "string" && safeEq(hashPw(body.pw, c.salt, c.it), c.hash);
      if (!ok) {
        await updateAuth((a) => {
          const cur = a.fails[user] || { n: 0, until: 0 };
          cur.n += 1;
          if (cur.n >= 5) { cur.until = Date.now() + 60_000; cur.n = 0; }
          a.fails[user] = cur;
        });
        return json({ error: c ? "Password non corretta." : "Questo accesso non è ancora attivo." }, 401);
      }
      if (f) await updateAuth((a) => { delete a.fails[user]; });
      return json({ user, acc: acc(auth) }, 200, { "set-cookie": await makeCookie(user, c!.ver) });
    }

    if (route === "activate" && req.method === "POST") {
      if (auth.users.samuele) return json({ error: "Samuele ha già attivato il suo accesso." }, 400);
      const code = String(body.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (!pwOk(body.pw)) return json({ error: "La password deve avere almeno 8 caratteri." }, 400);
      const f = auth.fails["activate"];
      if (f && f.until > Date.now()) return json({ error: "Troppi tentativi. Riprova tra un minuto." }, 429);
      const inv = auth.invite;
      const good = !!inv && inv.exp > Date.now() && safeEq(createHash("sha256").update(code).digest("hex"), inv.hash);
      if (!good) {
        await updateAuth((a) => {
          const cur = a.fails["activate"] || { n: 0, until: 0 };
          cur.n += 1;
          if (cur.n >= 5) { cur.until = Date.now() + 60_000; cur.n = 0; }
          a.fails["activate"] = cur;
        });
        return json({ error: "Codice di attivazione non valido o scaduto." }, 401);
      }
      const salt = randomBytes(16).toString("hex");
      const cred: Cred = { salt, it: IT, hash: hashPw(body.pw, salt, IT), ver: 1 };
      const err = await updateAuth((a) => {
        if (a.users.samuele) return "Samuele ha già attivato il suo accesso.";
        a.users.samuele = cred;
        a.invite = null;
        delete a.fails["activate"];
      });
      if (err) return json({ error: err }, 400);
      const fresh = (await readAuth()).auth;
      return json({ user: "samuele", acc: acc(fresh) }, 200, { "set-cookie": await makeCookie("samuele", 1) });
    }

    if (route === "health") {
      let wms = 0;
      try { wms = (await fetch("https://wms.cartografia.agenziaentrate.gov.it/inspire/wms/ows01.php?SERVICE=WMS&VERSION=1.3.0&REQUEST=GetCapabilities", { signal: AbortSignal.timeout(8000) })).status; } catch { wms = -1; }
      return json({ ok: true, wms });
    }

    const me = await session(req, auth);

    if (route === "me") {
      if (!me) return json({ user: null, acc: acc(auth) }, 401, { "set-cookie": clearCookie });
      return json({ user: me, acc: acc(auth) }, 200, { "set-cookie": await makeCookie(me, auth.users[me]!.ver) });
    }

    if (route === "logout") return json({ ok: true }, 200, { "set-cookie": clearCookie });

    if (!me) return json({ error: "Sessione scaduta" }, 401, { "set-cookie": clearCookie });
    const renew = { "set-cookie": await makeCookie(me, auth.users[me]!.ver) };

    if (route === "password" && req.method === "POST") {
      const c = auth.users[me]!;
      if (typeof body.cur !== "string" || !safeEq(hashPw(body.cur, c.salt, c.it), c.hash))
        return json({ error: "La password attuale non è corretta." }, 400, renew);
      if (!pwOk(body.pw)) return json({ error: "La password deve avere almeno 8 caratteri." }, 400, renew);
      const salt = randomBytes(16).toString("hex");
      const ver = c.ver + 1;
      await updateAuth((a) => { a.users[me] = { salt, it: IT, hash: hashPw(body.pw, salt, IT), ver }; });
      return json({ ok: true }, 200, { "set-cookie": await makeCookie(me, ver) });
    }

    if (route === "invite" && req.method === "POST") {
      if (me !== "alessandro") return json({ error: "Solo Alessandro può creare il codice." }, 403, renew);
      if (auth.users.samuele) return json({ error: "Samuele ha già attivato il suo accesso." }, 400, renew);
      const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
      const bytes = randomBytes(8);
      const code = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
      await updateAuth((a) => { a.invite = { hash: createHash("sha256").update(code).digest("hex"), exp: Date.now() + 72 * 3600_000 }; });
      return json({ code: code.slice(0, 4) + "-" + code.slice(4) }, 200, renew);
    }

    /* ----- catasto: foglio e particella in un punto (Agenzia delle Entrate, CC BY 4.0) + indirizzo (OpenStreetMap) ----- */
    if (route === "catasto") {
      const lat = Number(url.searchParams.get("lat")), lng = Number(url.searchParams.get("lng"));
      if (!isFinite(lat) || !isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return json({ error: "Coordinate non valide" }, 400, renew);
      const d = 0.0003, bbox = [lat - d, lng - d, lat + d, lng + d].map((v) => v.toFixed(6)).join(",");
      const wms = `https://wms.cartografia.agenziaentrate.gov.it/inspire/wms/ows01.php?SERVICE=WMS&VERSION=1.3.0&REQUEST=GetFeatureInfo&LAYERS=CP.CadastralParcel&QUERY_LAYERS=CP.CadastralParcel&STYLES=&CRS=EPSG:4258&BBOX=${bbox}&WIDTH=101&HEIGHT=101&I=50&J=50&INFO_FORMAT=text/html`;
      const nom = `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${lat.toFixed(6)}&lon=${lng.toFixed(6)}&zoom=18&addressdetails=1&accept-language=it`;
      const [w, n] = await Promise.allSettled([
        fetch(wms, { signal: AbortSignal.timeout(9000) }).then((r) => r.text()),
        fetch(nom, { headers: { "User-Agent": "SamGest/1.0 (samgest-timavo.netlify.app)" }, signal: AbortSignal.timeout(6000) }).then((r) => r.json()),
      ]);
      const out: Record<string, string> = {};
      if (w.status === "fulfilled") {
        const txt = w.value.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
        const m = /NationalCadastralReference ([A-Z]\d{3})_(\d{4})(\w{2})\.([\w-]+)/.exec(txt);
        if (m) { out.comune = m[1]; out.foglio = String(parseInt(m[2], 10)); out.allegato = m[3]; out.particella = m[4]; }
      }
      if (n.status === "fulfilled" && n.value && n.value.address) {
        const a = n.value.address;
        out.indirizzo = [a.road || a.pedestrian || a.footway || a.square, a.house_number].filter(Boolean).join(" ");
        out.zona = a.suburb || a.neighbourhood || a.quarter || a.hamlet || "";
      }
      if (w.status !== "fulfilled" && !out.particella) return json({ error: "Servizio catastale non raggiungibile, riprova." }, 502, renew);
      return json(out, 200, renew);
    }

    /* ----- archivio ----- */
    if (route === "data") {
      const r = await store().getWithMetadata("archive", { type: "json" });
      const arch = (r?.data as any) || { v: 0, docs: {} };
      const known = Number(url.searchParams.get("v") || -1);
      if (known === arch.v) return json({ v: arch.v }, 200, renew);
      return json(arch, 200, renew);
    }

    if (route === "write" && req.method === "POST") {
      const ops = Array.isArray(body.ops) ? body.ops : [];
      if (!ops.length || ops.length > 500) return json({ error: "Operazione non valida" }, 400, renew);
      for (const op of ops) {
        if (!Array.isArray(op) || (op[0] !== "set" && op[0] !== "del") || typeof op[1] !== "string" || !/^[upcl]_[\w-]{1,120}$/.test(op[1]))
          return json({ error: "Operazione non valida" }, 400, renew);
        if (op[0] === "set" && (typeof op[2] !== "object" || !op[2] || JSON.stringify(op[2]).length > 20000))
          return json({ error: "Dati non validi" }, 400, renew);
      }
      for (let i = 0; i < 8; i++) {
        const r = await store().getWithMetadata("archive", { type: "json" });
        const arch = (r?.data as any) || { v: 0, docs: {} };
        for (const [t, key, doc] of ops) {
          if (t === "set") {
            const clean: Record<string, string> = {};
            for (const [k, v] of Object.entries(doc)) if (typeof v === "string" && k.length < 20) clean[k] = v.slice(0, 5000);
            arch.docs[key] = clean;
          } else delete arch.docs[key];
        }
        arch.v = (arch.v || 0) + 1;
        const res = await store().setJSON("archive", arch, r?.etag ? { onlyIfMatch: r.etag } : { onlyIfNew: true });
        if (res.modified) return json({ v: arch.v }, 200, renew);
      }
      return json({ error: "Archivio occupato, riprova" }, 503, renew);
    }

    return json({ error: "Non trovato" }, 404, renew);
  } catch (e) {
    console.error(e);
    return json({ error: "Errore del server, riprova" }, 500);
  }
};

export const config: Config = { path: "/api/*" };
