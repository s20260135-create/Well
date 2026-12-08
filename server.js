const http = require('http');
const https = require('https');
const zlib = require('zlib');
const { SocksProxyAgent } = require('socks-proxy-agent');

const agent = new SocksProxyAgent('socks5h://127.0.0.1:9050');
const PORT = 7860;
const forceHttpsHosts = new Set();

function fetchOnion(targetHost, targetPath, req, res, useHttps = false) {
  const protocol = useHttps ? https : http;
  const targetUrl = `${useHttps ? 'https' : 'http'}://${targetHost}${targetPath}`;

  // 深度偽裝請求標頭，避免 CDN 網域校驗拒絕連線
  const headers = {
    'user-agent': req.headers['user-agent'] || 'Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0',
    'accept': req.headers['accept'] || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'accept-language': req.headers['accept-language'] || 'en-US,en;q=0.5',
    'accept-encoding': 'gzip, deflate',
    'host': targetHost,
    'referer': `${useHttps ? 'https' : 'http'}://${targetHost}/`,
    'origin': `${useHttps ? 'https' : 'http'}://${targetHost}`
  };

  const proxyReq = protocol.request(
    targetUrl,
    {
      method: req.method,
      headers,
      agent,
      rejectUnauthorized: false,
      timeout: 60000,
    },
    (proxyRes) => {
      // 1. 攔截所有 HTTP 跳轉標頭
      if (proxyRes.headers.location) {
        let loc = proxyRes.headers.location;

        // 若目標站點要求升級 HTTPS，直接在後端切換協定重試
        if (!useHttps && loc.startsWith(`https://${targetHost}`)) {
          forceHttpsHosts.add(targetHost);
          const newPath = loc.replace(`https://${targetHost}`, '') || '/';
          return fetchOnion(targetHost, newPath, req, res, true);
        }

        // 將跳轉網址（含 www. 子網域）鎖回閘道相對路徑
        loc = loc.replace(/^https?:\/\/([a-z2-7.-]+\.onion)(\/.*)?$/i, (_, host, path) => {
          return `/${host.toLowerCase()}${path || '/'}`;
        });
        proxyRes.headers.location = loc;

        // 改用 302 臨時跳轉並禁止瀏覽器快取，防止舊跳轉殘留
        if (proxyRes.statusCode === 301 || proxyRes.statusCode === 308) {
          proxyRes.statusCode = 302;
        }
        proxyRes.headers['cache-control'] = 'no-store, no-cache, must-revalidate';
      }

      delete proxyRes.headers['content-security-policy'];
      delete proxyRes.headers['x-frame-options'];
      delete proxyRes.headers['strict-transport-security'];

      const contentType = proxyRes.headers['content-type'] || '';
      const isText = /text\/html|text\/css|javascript|json/i.test(contentType);

      if (!isText) {
        res.writeHead(proxyRes.statusCode, proxyRes.headers);
        return proxyRes.pipe(res);
      }

      let stream = proxyRes;
      const encoding = proxyRes.headers['content-encoding'];
      if (encoding === 'gzip') stream = proxyRes.pipe(zlib.createGunzip());
      else if (encoding === 'deflate') stream = proxyRes.pipe(zlib.createInflate());

      const chunks = [];
      stream.on('data', (chunk) => chunks.push(chunk));
      stream.on('end', () => {
        let body = Buffer.concat(chunks).toString('utf8');

        // 重寫所有絕對網址與相對路徑，並移除 meta refresh 自動跳轉
        body = body
          .replace(/<meta[^>]*http-equiv=["']?refresh["']?[^>]*>/gi, '')
          .replace(/https?:\/\/([a-z2-7.-]+\.onion)/gi, '/$1')
          .replace(/\/\/([a-z2-7.-]+\.onion)/gi, '/$1')
          .replace(/(href|src|action)=["']\/(?!\/)/gi, `$1="/${targetHost}/`);

        // 注入前端點擊與 JS 跳轉攔截器
        if (contentType.includes('text/html')) {
          const injectScript = `<script>
            (function() {
              function rewriteOnion(url) {
                try {
                  const u = new URL(url, window.location.origin);
                  if (u.hostname.endsWith('.onion')) {
                    return '/' + u.hostname + u.pathname + u.search + u.hash;
                  }
                } catch (_) {}
                return url;
              }
              document.addEventListener('click', function(e) {
                const a = e.target.closest('a');
                if (a && a.href && a.href.includes('.onion')) {
                  e.preventDefault();
                  window.location.href = rewriteOnion(a.href);
                }
              }, true);
              const origAssign = window.location.assign;
              const origReplace = window.location.replace;
              window.location.assign = function(u) { origAssign.call(window.location, rewriteOnion(u)); };
              window.location.replace = function(u) { origReplace.call(window.location, rewriteOnion(u)); };
            })();
          </script>`;
          body = body.replace(/<head[^>]*>/i, (match) => `${match}${injectScript}`);
        }

        delete proxyRes.headers['content-encoding'];
        delete proxyRes.headers['content-length'];
        res.writeHead(proxyRes.statusCode, proxyRes.headers);
        res.end(body);
      });
    }
  );

  proxyReq.on('error', (err) => {
    res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<h3>Tor 連線中或節點無回應</h3><p>錯誤原因：${err.message}</p><p>請等待 10 秒後重新整理。</p>`);
  });

  req.pipe(proxyReq);
}

const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url === '') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!DOCTYPE html>
      <html>
      <head><meta name="viewport" content="width=device-width, initial-scale=1"><title>Onion Gateway</title></head>
      <body style="font-family:sans-serif; max-width:600px; margin:50px auto; padding:20px;">
        <h3>動態 Onion 存取閘道</h3>
        <input type="text" id="u" placeholder="貼上 .onion 網址" style="width:100%; padding:10px; box-sizing:border-box; margin-bottom:10px;">
        <button onclick="go()" style="padding:10px 20px; cursor:pointer;">前往瀏覽</button>
        <script>
          function go() {
            let v = document.getElementById('u').value.trim().replace(/^https?:\\/\\//i, '');
            if (!v.includes('/')) v += '/';
            window.location.href = '/' + v;
          }
        </script>
      </body>
      </html>`);
  }

  const match = req.url.match(/^\/([a-z2-7.-]+\.onion)(\/.*)?$/i);
  if (!match) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('無效的 .onion 路徑格式');
  }

  const targetHost = match[1].toLowerCase();
  const targetPath = match[2];

  if (!targetPath) {
    res.writeHead(302, { Location: `/${targetHost}/`, 'Cache-Control': 'no-store' });
    return res.end();
  }

  fetchOnion(targetHost, targetPath, req, res, forceHttpsHosts.has(targetHost));
});

server.listen(PORT, () => {
  console.log(`Onion Gateway running on port ${PORT}`);
});
