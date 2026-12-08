/* functions/sign.js : relais ADAPTH -> Filebase, hébergé DANS le même projet Cloudflare Pages que l'appli.
   Adresse automatique : https://<votre-site>.pages.dev/sign  (même origine que l'appli : pas de CORS pour le relais).
   Les autres pages (index.html, etc.) restent servies normalement : un fichier dans /functions ne touche qu'à sa propre route.

   Variables à définir dans Cloudflare > Workers & Pages > (votre projet Pages) > Settings > Variables and Secrets :
     FILEBASE_KEY      (secret)  Access Key ID Filebase
     FILEBASE_SECRET   (secret)  Secret Access Key Filebase
     BUCKET            (texte)   nom du bucket, ex. adapth-dossiers
     TEAM_CODES        (secret)  codes d'équipe séparés par des virgules, ex. K7m-Xq92,P4n-Zt81
     ALLOWED_ORIGIN    (texte, facultatif)  adresse exacte de l'appli, ex. https://rapsoacc.pages.dev   (sans / final)
*/
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const sha256Hex = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
const rfc3986 = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());

/* URL pré-signée AWS Signature V4 (compatible S3 / Filebase) */
async function presign({ method, host, path, accessKey, secretKey, region = 'auto', service = 's3', expires = 600, now = new Date() }) {
  const amz = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const date = amz.slice(0, 8);
  const scope = `${date}/${region}/${service}/aws4_request`;
  const q = {
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKey}/${scope}`,
    'X-Amz-Date': amz,
    'X-Amz-Expires': String(expires),
    'X-Amz-SignedHeaders': 'host',
  };
  const cq = Object.keys(q).sort().map((k) => `${rfc3986(k)}=${rfc3986(q[k])}`).join('&');
  const cpath = path.split('/').map(rfc3986).join('/');
  const creq = [method, cpath, cq, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const sts = ['AWS4-HMAC-SHA256', amz, scope, await sha256Hex(creq)].join('\n');
  let k = await hmac(enc.encode('AWS4' + secretKey), date);
  k = await hmac(k, region); k = await hmac(k, service); k = await hmac(k, 'aws4_request');
  const sig = hex(await hmac(k, sts));
  return `https://${host}${cpath}?${cq}&X-Amz-Signature=${sig}`;
}


const METHODS = { put: 'PUT', get: 'GET', head: 'HEAD', delete: 'DELETE' };
const KEY_RE = /^d\/[A-Za-z0-9._-]{1,80}(\/[A-Za-z0-9._-]{1,80}){1,3}$/;   /* d/<dossier>/<dossier.json | ph/ID.jpg | pl/ID.jpg> */
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }

export async function onRequest({ request, env }) {
  const out = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  if (request.method === 'GET') return new Response('Relais ADAPTH actif', { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  if (request.method !== 'POST') return out({ error: 'méthode refusée' }, 405);
  const o = request.headers.get('Origin');
  if (env.ALLOWED_ORIGIN && o && o !== env.ALLOWED_ORIGIN) return out({ error: 'origine refusée' }, 403);
  let b; try { b = await request.json(); } catch (e) { return out({ error: 'requête invalide' }, 400); }
  const codes = String(env.TEAM_CODES || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!codes.length) return out({ error: 'relais mal configuré : la variable TEAM_CODES est vide ou absente (projet Pages, environnement Production, puis redéployer)' }, 500);
  const given = String(b.code || '');
  if (!codes.some((c) => same(c, given))) return out({ error: 'code d\'équipe incorrect' }, 401);
  const method = METHODS[b.op];
  const key = String(b.key || '');
  if (!method || !KEY_RE.test(key) || key.includes('..')) return out({ error: 'demande refusée' }, 400);
  if (!env.FILEBASE_KEY || !env.FILEBASE_SECRET || !env.BUCKET) return out({ error: 'relais mal configuré (variables manquantes)' }, 500);
  const link = await presign({ method, host: `${env.BUCKET}.s3.filebase.io`, path: '/' + key, accessKey: env.FILEBASE_KEY, secretKey: env.FILEBASE_SECRET, expires: 600 });
  return out({ url: link, expires: 600 });
}
