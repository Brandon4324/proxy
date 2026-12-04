// Simple web proxy. Requires Node 18+ (no npm packages needed).
// Run:  node proxy.js      then open http://localhost:8080
const http = require('http');
const net = require('net');

const PORT = process.env.PORT || 8080;
const PREFIX = '/p/';
const PASSWORD = process.env.PROXY_PASSWORD || ''; // set to require a login (username can be anything)

const HOME = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unblock</title>
<style>
:root{--bg:#0b0d12;--card:#151922;--line:#2a3140;--text:#e8ecf3;--muted:#8b95a7;--accent:#5b8cff}
@media(prefers-color-scheme:light){:root{--bg:#f4f6fb;--card:#fff;--line:#d8deea;--text:#12161f;--muted:#5d6779}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,sans-serif}
main{width:min(640px,92vw);text-align:center}
h1{font-size:2.2rem;margin:0 0 6px}
p{color:var(--muted);margin:0 0 28px}
form{display:flex;gap:8px;background:var(--card);border:1px solid var(--line);padding:8px;border-radius:14px}
input{flex:1;min-width:0;padding:12px 14px;border:0;background:transparent;color:var(--text);font-size:16px;outline:none}
button{padding:12px 22px;border:0;border-radius:10px;background:var(--accent);color:#fff;font-size:16px;font-weight:600;cursor:pointer}
.quick{margin-top:22px;display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
.quick a{color:var(--muted);border:1px solid var(--line);padding:6px 14px;border-radius:99px;text-decoration:none;font-size:14px;background:var(--card)}
.quick a:hover{color:var(--text)}
</style>
<main>
  <h1>Unblock</h1>
  <p>Enter a web address or search term.</p>
  <form onsubmit="go(event)">
    <input id="u" placeholder="example.com or search..." autofocus autocomplete="off">
    <button>Go</button>
  </form>
  <div class="quick">
    <a href="#" onclick="open_('https://duckduckgo.com/html/')">DuckDuckGo</a>
    <a href="#" onclick="open_('https://en.wikipedia.org')">Wikipedia</a>
    <a href="#" onclick="open_('https://news.ycombinator.com')">Hacker News</a>
  </div>
</main>
<script>
function open_(v){location.href='${PREFIX}'+encodeURIComponent(v);return false}
function go(e){
  e.preventDefault();
  let v=document.getElementById('u').value.trim();
  if(!v)return;
  if(!/^https?:\\/\\//i.test(v)) v = v.includes('.')&&!v.includes(' ') ? 'https://'+v : 'https://duckduckgo.com/html/?q='+encodeURIComponent(v);
  open_(v);
}
</script>`;

// Injected into proxied pages so fetch/XHR/dynamic requests also go through the proxy.
const CLIENT_PATCH = (base) => `<script>(function(){
var BASE=${JSON.stringify(base)},P=${JSON.stringify(PREFIX)};
function px(u){try{
  if(typeof u!=='string')u=String(u);
  if(/^(data:|blob:|javascript:|#)/i.test(u)||u.startsWith(P))return u;
  return P+encodeURIComponent(new URL(u,BASE).href);}catch(e){return u}}
var f=window.fetch;window.fetch=function(i,o){
  if(typeof i==='string'||i instanceof URL)i=px(i);
  else if(i&&i.url)i=new Request(px(i.url),i);
  return f.call(this,i,o)};
var x=XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open=function(m,u){arguments[1]=px(u);return x.apply(this,arguments)};
})();</script>`;

function proxify(abs) {
  return PREFIX + encodeURIComponent(abs);
}

function resolveUrl(u, base) {
  try { return new URL(u, base).href; } catch { return null; }
}

function rewriteAttrUrl(val, base) {
  if (/^\s*(#|javascript:|data:|mailto:|tel:|blob:)/i.test(val)) return null;
  const abs = resolveUrl(val.replace(/&amp;/g, '&'), base);
  return abs ? proxify(abs) : null;
}

function rewriteHtml(html, base) {
  html = html.replace(/<base[^>]*>/gi, '');
  html = html.replace(/<meta[^>]+http-equiv=["']?content-security-policy["']?[^>]*>/gi, '');
  html = html.replace(/\s(?:integrity|nonce)=("[^"]*"|'[^']*')/gi, '');
  html = html.replace(/\b(href|src|action|poster|data-src)=("|')(.*?)\2/gi, (m, attr, q, val) => {
    const out = rewriteAttrUrl(val, base);
    return out ? `${attr}=${q}${out}${q}` : m;
  });
  html = html.replace(/\bsrcset=("|')(.*?)\1/gi, (m, q, val) => {
    const out = val.split(',').map(part => {
      const [u, ...rest] = part.trim().split(/\s+/);
      const r = rewriteAttrUrl(u, base);
      return [r || u, ...rest].join(' ');
    }).join(', ');
    return `srcset=${q}${out}${q}`;
  });
  html = html.replace(/(<head[^>]*>)/i, `$1${CLIENT_PATCH(base)}`);
  if (!/<head/i.test(html)) html = CLIENT_PATCH(base) + html;
  return html;
}

function rewriteCss(css, base) {
  return css.replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (m, q, val) => {
    const out = rewriteAttrUrl(val, base);
    return out ? `url(${q}${out}${q})` : m;
  });
}

// Basic SSRF guard so a public deployment can't be used to hit your internal network.
function isPrivateHost(host) {
  host = host.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (net.isIPv4(host)) {
    const [a, b] = host.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
           (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  if (net.isIPv6(host)) return host === '::1' || /^f[cd]/i.test(host) || /^fe80/i.test(host);
  return false;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    if (PASSWORD) {
      const given = Buffer.from((req.headers.authorization || '').slice(6), 'base64').toString();
      if (given.split(':').slice(1).join(':') !== PASSWORD) {
        res.writeHead(401, { 'www-authenticate': 'Basic realm="Proxy"' });
        return res.end('Password required');
      }
    }
    if (!req.url.startsWith(PREFIX)) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(HOME);
    }

    // /p/<encoded-url>[?extra=query]  (extra query comes from proxied GET forms)
    const qi = req.url.indexOf('?');
    const rawPath = qi === -1 ? req.url : req.url.slice(0, qi);
    const extraQuery = qi === -1 ? '' : req.url.slice(qi + 1);
    let target = decodeURIComponent(rawPath.slice(PREFIX.length));
    if (extraQuery) target += (target.includes('?') ? '&' : '?') + extraQuery;

    let url;
    try { url = new URL(target); } catch {
      res.writeHead(400); return res.end('Invalid URL');
    }
    if (!/^https?:$/.test(url.protocol) || isPrivateHost(url.hostname)) {
      res.writeHead(403); return res.end('Blocked target');
    }

    const headers = {
      'user-agent': req.headers['user-agent'] || 'Mozilla/5.0',
      'accept': req.headers['accept'] || '*/*',
      'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.9',
    };
    if (req.headers['content-type']) headers['content-type'] = req.headers['content-type'];
    if (req.headers['range']) headers['range'] = req.headers['range'];

    const hasBody = !['GET', 'HEAD'].includes(req.method);
    const upstream = await fetch(url, {
      method: req.method,
      headers,
      body: hasBody ? await readBody(req) : undefined,
      redirect: 'manual',
    });

    const out = {};
    upstream.headers.forEach((v, k) => {
      if (['content-security-policy', 'content-security-policy-report-only', 'x-frame-options',
           'content-encoding', 'content-length', 'transfer-encoding', 'set-cookie',
           'strict-transport-security', 'location'].includes(k)) return;
      out[k] = v;
    });
    out['access-control-allow-origin'] = '*';

    const loc = upstream.headers.get('location');
    if (loc) {
      const abs = resolveUrl(loc, url.href);
      if (abs) out['location'] = proxify(abs);
    }

    const type = upstream.headers.get('content-type') || '';
    let body = Buffer.from(await upstream.arrayBuffer());

    if (/text\/html/i.test(type)) {
      body = Buffer.from(rewriteHtml(body.toString('utf8'), url.href));
    } else if (/text\/css/i.test(type)) {
      body = Buffer.from(rewriteCss(body.toString('utf8'), url.href));
    }

    out['content-length'] = body.length;
    res.writeHead(upstream.status, out);
    res.end(body);
  } catch (err) {
    res.writeHead(502, { 'content-type': 'text/plain' });
    res.end('Proxy error: ' + err.message);
  }
});

server.listen(PORT, () => console.log(`Proxy running on http://localhost:${PORT}`));
