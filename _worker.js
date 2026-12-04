// سيبها فاضية "" عشان يفتحلك الصفحة الرئيسية للمتصفح، أو اكتب رابط لو عايز موقع يفتح تلقائياً
const DEFAULT_TARGET = "";

// اختياري: باسورد لحماية البروكسي، أو سيبه فاضي ""
const SECRET_KEY = "";

const ALLOW_ANY_EXTERNAL = true;
const REWRITE_HTML_AND_CSS = true;

const NO_BODY_STATUSES = new Set([101, 204, 205, 304]);

const HOP_BY_HOP_REQ_HEADERS = [
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailers", "transfer-encoding", "upgrade",
];

const STRIP_REQ_HEADERS = [
  "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor", "cf-worker",
  "cf-ew-via", "cdn-loop", "x-forwarded-for", "x-forwarded-host",
  "x-forwarded-proto", "x-real-ip", "true-client-ip", "x-proxy-key",
  "accept-encoding",
];

const STRIP_RES_HEADERS = [
  "connection", "keep-alive", "transfer-encoding", "upgrade",
  "content-security-policy", "content-security-policy-report-only",
  "x-frame-options", "strict-transport-security",
  "cross-origin-embedder-policy", "cross-origin-opener-policy",
  "cross-origin-resource-policy", "clear-site-data",
];

export default {
  async fetch(request) {
    try {
      const proxyUrl = new URL(request.url);
      const baseTarget = DEFAULT_TARGET
        ? new URL(/^https?:\/\//i.test(DEFAULT_TARGET) ? DEFAULT_TARGET : `https://${DEFAULT_TARGET}`)
        : null;

      // 1. فحص الباسورد
      const auth = checkAndHandleAuth(request, proxyUrl);
      if (auth.response) return auth.response;
      const { cleanPathname, cleanSearch, keyPrefix } = auth;

      // 2. الصفحة الرئيسية للمتصفح
      if (
        cleanPathname === "/__home__" ||
        cleanPathname === "/__home__/" ||
        ((cleanPathname === "/" || cleanPathname === "") && !baseTarget && !hasGoReferer(request, proxyUrl))
      ) {
        return renderBrowserHome(keyPrefix);
      }

      // 3. استخراج الرابط المستهدف
      const parsed = resolveTargetUrl(
        cleanPathname,
        cleanSearch,
        proxyUrl,
        baseTarget,
        request.headers.get("referer")
      );
      if (parsed.error) {
        return new Response(parsed.error, { status: parsed.status || 400 });
      }
      const { targetUrl, forceDownload, isExternal } = parsed;

      // 4. حماية SSRF ومنع الـ Loop
      if (targetUrl.hostname === proxyUrl.hostname) {
        return new Response("Error: Proxy loop detected.", { status: 400 });
      }
      if (isPrivateOrLocalHost(targetUrl.hostname)) {
        return new Response("Error: Forbidden target.", { status: 403 });
      }
      if (
        !ALLOW_ANY_EXTERNAL &&
        baseTarget &&
        targetUrl.hostname !== baseTarget.hostname &&
        !targetUrl.hostname.endsWith("." + baseTarget.hostname)
      ) {
        return new Response("Error: External host not allowed.", { status: 403 });
      }

      // 5. تجهيز هيدرز الطلب
      const isWebSocket = request.headers.get("upgrade")?.toLowerCase() === "websocket";
      const reqHeaders = new Headers(request.headers);

      for (const h of STRIP_REQ_HEADERS) reqHeaders.delete(h);
      if (!isWebSocket) {
        for (const h of HOP_BY_HOP_REQ_HEADERS) reqHeaders.delete(h);
      }

      const rawCookie = reqHeaders.get("cookie");
      if (rawCookie) {
        const filtered = rawCookie
          .split(";")
          .map((c) => c.trim())
          .filter((c) => c && !c.startsWith("__proxy_auth="))
          .join("; ");
        if (filtered) reqHeaders.set("cookie", filtered);
        else reqHeaders.delete("cookie");
      }

      reqHeaders.set("host", targetUrl.host);
      if (reqHeaders.has("origin")) reqHeaders.set("origin", targetUrl.origin);

      const incomingReferer = reqHeaders.get("referer");
      if (incomingReferer) {
        try {
          const refUrl = new URL(incomingReferer);
          if (refUrl.origin === proxyUrl.origin) {
            const refAuth = stripKeyPrefixFromPath(refUrl.pathname);
            const refParsed = resolveTargetUrl(refAuth.pathname, refUrl.search, proxyUrl, baseTarget, null);
            if (refParsed.targetUrl) reqHeaders.set("referer", refParsed.targetUrl.href);
            else reqHeaders.delete("referer");
          }
        } catch {
          reqHeaders.delete("referer");
        }
      }

      if (!reqHeaders.has("user-agent")) {
        reqHeaders.set(
          "user-agent",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        );
      }

      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      const upstreamRequest = new Request(targetUrl.href, {
        method: request.method,
        headers: reqHeaders,
        body: hasBody ? request.body : null,
        redirect: "manual",
      });

      if (isWebSocket) return fetch(upstreamRequest);

      // 6. جلب الاستجابة
      const upstreamResponse = await fetch(upstreamRequest);

      // 7. تجهيز هيدرز الرد
      const resHeaders = new Headers(upstreamResponse.headers);
      for (const h of STRIP_RES_HEADERS) resHeaders.delete(h);

      // معالجة التحويلات (301/302/303/307/308)
      if (
        upstreamResponse.status >= 300 &&
        upstreamResponse.status < 400 &&
        resHeaders.has("location")
      ) {
        try {
          const resolvedLoc = new URL(resHeaders.get("location"), targetUrl);
          if (resolvedLoc.protocol === "http:" || resolvedLoc.protocol === "https:") {
            const dlPrefix = forceDownload ? "/__dl__" : "";
            if (!isExternal && baseTarget && resolvedLoc.origin === baseTarget.origin) {
              resHeaders.set(
                "location",
                `${proxyUrl.origin}${keyPrefix}${dlPrefix}${resolvedLoc.pathname}${resolvedLoc.search}${resolvedLoc.hash}`
              );
            } else {
              resHeaders.set(
                "location",
                `${proxyUrl.origin}${keyPrefix}${dlPrefix}/go/${resolvedLoc.href}`
              );
            }
          }
        } catch {}
      }

      // معالجة الكوكيز
      if (typeof upstreamResponse.headers.getSetCookie === "function") {
        const cookies = upstreamResponse.headers.getSetCookie();
        if (cookies.length > 0) {
          resHeaders.delete("set-cookie");
          for (const c of cookies) {
            const cleaned = c
              .replace(/;\s*domain=[^;]+/gi, "")
              .replace(/;\s*partitioned\b/gi, "")
              .replace(/;\s*samesite=strict/gi, "; SameSite=Lax");
            resHeaders.append("set-cookie", cleaned);
          }
        }
      }

      // CORS
      const reqOrigin = request.headers.get("origin");
      if (reqOrigin) {
        resHeaders.set("access-control-allow-origin", reqOrigin);
        resHeaders.set("access-control-allow-credentials", "true");
        resHeaders.append("vary", "Origin");
      } else {
        resHeaders.set("access-control-allow-origin", "*");
      }
      resHeaders.set("access-control-expose-headers", "*");

      // إجبار التحميل مع /__dl__/
      if (forceDownload && upstreamResponse.ok) {
        const existingDisp = resHeaders.get("content-disposition");
        if (existingDisp) {
          let updatedDisp = existingDisp.replace(/^inline\b/i, "attachment");
          if (!/^attachment/i.test(updatedDisp)) updatedDisp = `attachment; ${updatedDisp}`;
          resHeaders.set("content-disposition", updatedDisp);
        } else {
          const rawName = targetUrl.pathname.split("/").pop() || "download";
          const safeName = decodeURIComponentSafe(rawName).replace(/["\\/\r\n]/g, "_") || "download";
          const asciiName = safeName.replace(/[^\x20-\x7E]/g, "_") || "download";
          resHeaders.set(
            "content-disposition",
            `attachment; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(safeName)}`
          );
        }
      }

      if (NO_BODY_STATUSES.has(upstreamResponse.status) || request.method === "HEAD") {
        return new Response(null, {
          status: upstreamResponse.status,
          statusText: upstreamResponse.statusText,
          headers: resHeaders,
        });
      }

      const contentType = (resHeaders.get("content-type") || "").toLowerCase();
      const contentDisp = (resHeaders.get("content-disposition") || "").toLowerCase();
      const isAttachment = contentDisp.includes("attachment") || forceDownload;

      // 8. تعديل ملفات CSS
      const contentLen = Number(resHeaders.get("content-length") || 0);
      if (
        REWRITE_HTML_AND_CSS &&
        request.method === "GET" &&
        upstreamResponse.status === 200 &&
        contentType.includes("text/css") &&
        !isAttachment &&
        contentLen < 2 * 1024 * 1024 &&
        upstreamResponse.body
      ) {
        const cssText = await upstreamResponse.text();
        const rewrittenCss = rewriteCssUrls(cssText, targetUrl, proxyUrl.origin, keyPrefix, isExternal);
        for (const h of ["content-length", "content-encoding", "etag", "content-md5", "digest", "content-digest"]) {
          resHeaders.delete(h);
        }
        return new Response(rewrittenCss, {
          status: upstreamResponse.status,
          statusText: upstreamResponse.statusText,
          headers: resHeaders,
        });
      }

      // 9. تعديل صفحات HTML وحقن حارس التنقل والواجهة
      if (
        REWRITE_HTML_AND_CSS &&
        request.method === "GET" &&
        upstreamResponse.status === 200 &&
        contentType.includes("text/html") &&
        !isAttachment &&
        upstreamResponse.body
      ) {
        const fetchDest = (request.headers.get("sec-fetch-dest") || "").toLowerCase();
        const isXhr = request.headers.get("x-requested-with")?.toLowerCase() === "xmlhttprequest";
        const injectHook = !isXhr && (!fetchDest || fetchDest === "document" || fetchDest === "iframe");
        const injectToolbar = injectHook && fetchDest !== "iframe";

        const rewriter = createHtmlRewriter(
          targetUrl,
          proxyUrl.origin,
          keyPrefix,
          isExternal,
          injectHook,
          injectToolbar
        );
        const transformed = rewriter.transform(
          new Response(upstreamResponse.body, {
            status: upstreamResponse.status,
            statusText: upstreamResponse.statusText,
            headers: upstreamResponse.headers,
          })
        );

        for (const h of ["content-length", "content-encoding", "etag", "content-md5", "digest", "content-digest", "repr-digest"]) {
          resHeaders.delete(h);
        }
        return new Response(transformed.body, {
          status: transformed.status,
          statusText: transformed.statusText,
          headers: resHeaders,
        });
      }

      // 10. تمرير الملفات الضخمة مباشرة كـ Stream بدون تدخل
      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: resHeaders,
      });
    } catch (err) {
      return new Response(`Proxy Error (502): ${err?.message || "Failed"}`, {
        status: 502,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
  },
};

// ================= Helper Functions =================

function hasGoReferer(request, proxyUrl) {
  const ref = request.headers.get("referer");
  if (!ref) return false;
  try {
    const r = new URL(ref);
    if (r.origin !== proxyUrl.origin) return false;
    const p = stripKeyPrefixFromPath(r.pathname).pathname;
    return p.startsWith("/go/") || p.startsWith("/__dl__/go/") || /^\/https?:\/+/i.test(p);
  } catch {
    return false;
  }
}

function stripKeyPrefixFromPath(pathname) {
  const match = pathname.match(/^\/__key__\/([^/]+)(\/.*)?$/);
  if (match) {
    return {
      pathKey: decodeURIComponentSafe(match[1]),
      keyPrefix: `/__key__/${match[1]}`,
      pathname: match[2] || "/",
    };
  }
  return { pathKey: "", keyPrefix: "", pathname };
}

function checkAndHandleAuth(request, proxyUrl) {
  if (!SECRET_KEY) {
    return { cleanPathname: proxyUrl.pathname, cleanSearch: proxyUrl.search, keyPrefix: "" };
  }
  const { pathKey, keyPrefix, pathname } = stripKeyPrefixFromPath(proxyUrl.pathname);
  const headerKey = request.headers.get("x-proxy-key");
  const cookieKey = getCookie(request.headers.get("cookie"), "__proxy_auth");
  const queryKey = proxyUrl.searchParams.get("__key");

  if (queryKey === SECRET_KEY) {
    const redirectUrl = new URL(proxyUrl.href);
    redirectUrl.searchParams.delete("__key");
    return {
      response: new Response(null, {
        status: 302,
        headers: {
          location: redirectUrl.href,
          "set-cookie": `__proxy_auth=${encodeURIComponent(SECRET_KEY)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`,
        },
      }),
    };
  }

  const authorized = pathKey === SECRET_KEY || headerKey === SECRET_KEY || cookieKey === SECRET_KEY;
  if (!authorized) return { response: renderLoginUI() };

  return {
    cleanPathname: pathname,
    cleanSearch: proxyUrl.search,
    keyPrefix: pathKey === SECRET_KEY ? keyPrefix : "",
  };
}

function resolveTargetUrl(pathname, search, proxyUrl, baseTarget, refererHeader) {
  let path = pathname;
  let forceDownload = false;

  if (path === "/__dl__" || path.startsWith("/__dl__/")) {
    forceDownload = true;
    path = path.slice(7) || "/";
  }

  if (path.startsWith("/go/")) {
    const raw = normalizeCollapsedScheme(path.slice(4)) + search;
    return parseValidatedUrl(raw, forceDownload, true);
  }

  if (/^\/https?:\/+/i.test(path)) {
    const raw = normalizeCollapsedScheme(path.slice(1)) + search;
    return parseValidatedUrl(raw, forceDownload, true);
  }

  if (refererHeader) {
    try {
      const refUrl = new URL(refererHeader);
      if (refUrl.origin === proxyUrl.origin) {
        const refStripped = stripKeyPrefixFromPath(refUrl.pathname);
        let refPath = refStripped.pathname;
        if (refPath === "/__dl__" || refPath.startsWith("/__dl__/")) {
          refPath = refPath.slice(7) || "/";
        }
        if (refPath.startsWith("/go/") || /^\/https?:\/+/i.test(refPath)) {
          const refRaw = refPath.startsWith("/go/")
            ? normalizeCollapsedScheme(refPath.slice(4))
            : normalizeCollapsedScheme(refPath.slice(1));
          const refTarget = new URL(refRaw);
          return {
            targetUrl: new URL(`${refTarget.origin}${path}${search}`),
            forceDownload,
            isExternal: true,
          };
        }
      }
    } catch {}
  }

  if (!baseTarget) {
    return { error: "Missing target URL. Go to /__home__ or use /go/https://...", status: 400 };
  }

  const finalPath =
    path === "/" && baseTarget.pathname !== "/"
      ? baseTarget.pathname + (search || baseTarget.search)
      : path + search;

  return {
    targetUrl: new URL(`${baseTarget.origin}${finalPath}`),
    forceDownload,
    isExternal: false,
  };
}

function parseValidatedUrl(raw, forceDownload, isExternal) {
  try {
    const targetUrl = new URL(raw);
    if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
      return { error: "Only HTTP/HTTPS supported.", status: 400 };
    }
    return { targetUrl, forceDownload, isExternal };
  } catch {
    return { error: "Invalid URL.", status: 400 };
  }
}

function normalizeCollapsedScheme(str) {
  return str.replace(/^(https?):\/+/i, (_, proto) => `${proto.toLowerCase()}://`);
}

function safeJson(val) {
  return JSON.stringify(val).replace(/</g, "\\u003c");
}

function buildClientInjection(targetUrl, keyPrefix, isExternal, injectToolbar) {
  const hook =
    "(function(){if(window.__px)return;window.__px=1;" +
    "var P=location.origin,K=" + safeJson(keyPrefix) + ",C=" + safeJson(targetUrl.href) + ",T=" + safeJson(targetUrl.origin) + ",E=" + (isExternal ? 1 : 0) + ";" +
    "var blockedPopups=[];" +
    "function getCfg(){try{return Object.assign({showBar:true,blockPopups:true,pos:'top',minimized:false,engine:'bing'},JSON.parse(localStorage.getItem('__px_settings_v1')||'{}'))}catch(e){return{showBar:true,blockPopups:true,pos:'top',minimized:false,engine:'bing'}}}" +
    "function saveCfg(c){try{localStorage.setItem('__px_settings_v1',JSON.stringify(c))}catch(e){}}" +
    "function w(u){if(!u||typeof u!=='string')return u;var s=u.trim();if(!s||s[0]==='#'||s.indexOf(P+K+'/go/')===0||/^(javascript|mailto|tel|data|blob|about|magnet):/i.test(s))return u;try{if(s.indexOf(P+'/')===0){var x=new URL(s);return E&&x.pathname.indexOf(K+'/go/')!==0?P+K+'/go/'+T+x.pathname+x.search+x.hash:u}if(s[0]==='/'&&s[1]!=='/'){if(K&&s.indexOf(K+'/')===0)return u;return E?P+K+'/go/'+T+s:K+s}var r=new URL(s,C);if(r.protocol!=='http:'&&r.protocol!=='https:')return u;return(!E&&r.origin===T)?K+r.pathname+r.search+r.hash:P+K+'/go/'+r.href}catch(e){return u}}" +
    "function navInput(q,dl){q=(q||'').trim();if(!q)return;var isUrl=/^https?:\\/\\//i.test(q)||(!/\\s/.test(q)&&/^[a-z0-9-]+(\\.[a-z0-9-]+)+([\\/:?#].*)?$/i.test(q));var dest;if(isUrl){dest=/^https?:\\/\\//i.test(q)?q:'https://'+q}else{var eng=getCfg().engine||'bing';var map={bing:'https://www.bing.com/search?q=',ddg:'https://lite.duckduckgo.com/lite/?q=',wiki_ar:'https://ar.wikipedia.org/w/index.php?search=',wiki_en:'https://en.wikipedia.org/w/index.php?search='};dest=(map[eng]||map.bing)+encodeURIComponent(q)}location.href=P+K+(dl?'/__dl__':'')+'/go/'+dest}" +
    // صائد التنقلات المركزي (Navigation API) لمنع الهروب عبر location.href أو JS أو أزرار التحميل
    "if(window.navigation&&window.navigation.addEventListener){window.navigation.addEventListener('navigate',function(ev){try{if(!ev.cancelable||ev.hashChange||!ev.destination||ev.destination.sameDocument||ev.formData||ev.navigationType==='reload'||ev.navigationType==='traverse')return;var d=ev.destination.url;if(!d||d.indexOf(P+K+'/__home__')===0||d.indexOf(P+K+'/go/')===0||d.indexOf(P+K+'/__dl__/')===0)return;var u=new URL(d);if(u.protocol!=='http:'&&u.protocol!=='https:')return;var need=(u.origin!==P)||(E&&u.pathname.indexOf(K+'/go/')!==0);if(!need)return;var t=(u.origin!==P)?u.href:(T+u.pathname+u.search+u.hash);var pre=ev.downloadRequest?'/__dl__':'';var fin=P+K+pre+'/go/'+t;ev.preventDefault();setTimeout(function(){if(ev.navigationType==='replace')location.replace(fin);else location.assign(fin)},0)}catch(e){}})}" +
    "window.open=function(u){if(!u)return null;var dest=w(u);var cfg=getCfg();if(cfg.blockPopups){blockedPopups.push({url:u,proxied:dest});if(window.__pxUpdateShield)window.__pxUpdateShield();return null}location.href=dest;return null};" +
    "document.addEventListener('click',function(e){var a=e.target&&e.target.closest?e.target.closest('a'):null;if(a&&a.href){a.target='_self';var n=w(a.href);if(n!==a.href)a.href=n}},true);" +
    "try{var _c=HTMLAnchorElement.prototype.click;HTMLAnchorElement.prototype.click=function(){if(this.href){this.target='_self';this.href=w(this.href)}return _c.apply(this,arguments)}}catch(e){}" +
    "var f=window.fetch;window.fetch=function(a,b){try{if(typeof a==='string')a=w(a);else if(a instanceof URL)a=w(a.href);else if(a&&a.url)a=new Request(w(a.url),a)}catch(e){}return f.call(this,a,b)};" +
    "var o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){try{if(typeof u==='string')arguments[1]=w(u);else if(u instanceof URL)arguments[1]=w(u.href)}catch(e){}return o.apply(this,arguments)};" +
    "document.addEventListener('submit',function(e){var m=e.target;if(m&&m.tagName==='FORM'){var a=m.getAttribute('action');if(a)m.setAttribute('action',w(a))}},true);" +
    (injectToolbar ? (
      "function saveHistory(){try{var list=JSON.parse(localStorage.getItem('__px_history_v1')||'[]').filter(function(i){return i.url!==C});list.unshift({url:C,title:(document.title||C).slice(0,80),t:Date.now()});localStorage.setItem('__px_history_v1',JSON.stringify(list.slice(0,25)))}catch(e){}}" +
      "function isBookmarked(){try{var b=JSON.parse(localStorage.getItem('__px_bookmarks_v1')||'[]');return b.some(function(i){return i.url===C})}catch(e){return false}}" +
      "function toggleBookmark(){try{var b=JSON.parse(localStorage.getItem('__px_bookmarks_v1')||'[]');if(b.some(function(i){return i.url===C})){b=b.filter(function(i){return i.url!==C})}else{b.unshift({url:C,title:(document.title||C).slice(0,40)})}localStorage.setItem('__px_bookmarks_v1',JSON.stringify(b))}catch(e){}}" +
      "function initUI(){if(window.self!==window.top||document.getElementById('__px_ui_host'))return;saveHistory();var cfg=getCfg();if(!cfg.showBar)return;" +
      "var host=document.createElement('div');host.id='__px_ui_host';host.style.cssText='all:initial;position:fixed;z-index:2147483647;left:0;right:0;'+(cfg.pos==='bottom'?'bottom:0;':'top:0;')+'pointer-events:none;';" +
      "var sh=host.attachShadow({mode:'closed'});" +
      "var css='*{box-sizing:border-box;font-family:system-ui,-apple-system,sans-serif}.bar{pointer-events:auto;display:flex;align-items:center;gap:6px;padding:6px 8px;background:rgba(15,23,42,0.94);backdrop-filter:blur(10px);color:#e2e8f0;border-'+(cfg.pos==='bottom'?'top':'bottom')+':1px solid #334155;box-shadow:0 4px 18px rgba(0,0,0,.35);width:100%}.btn{background:#1e293b;color:#e2e8f0;border:1px solid #334155;border-radius:8px;height:34px;min-width:34px;padding:0 8px;font-size:14px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;text-decoration:none}.btn:active{transform:scale(.96)}.btn.on{background:#1d4ed8;border-color:#3b82f6;color:#fff}.btn.gold{color:#facc15}.urlbox{flex:1;min-width:80px;height:34px;border-radius:8px;border:1px solid #334155;background:#020617;color:#f8fafc;padding:0 10px;font-size:13px;direction:ltr;outline:none}.urlbox:focus{border-color:#3b82f6}.pill{pointer-events:auto;position:fixed;right:12px;'+(cfg.pos==='bottom'?'bottom:12px;':'top:12px;')+'height:40px;padding:0 12px;border-radius:999px;background:rgba(15,23,42,.92);color:#fff;border:1px solid #3b82f6;box-shadow:0 4px 14px rgba(0,0,0,.4);cursor:pointer;display:flex;align-items:center;gap:6px;font-size:13px;font-weight:600}.popbox{pointer-events:auto;position:fixed;right:10px;'+(cfg.pos==='bottom'?'bottom:52px;':'top:52px;')+'width:300px;max-width:92vw;max-height:260px;overflow:auto;background:#0f172a;border:1px solid #334155;border-radius:10px;padding:10px;color:#e2e8f0;font-size:12px;box-shadow:0 10px 25px rgba(0,0,0,.5);display:none}.popitem{display:block;padding:6px;margin-top:6px;background:#1e293b;border-radius:6px;color:#93c5fd;text-decoration:none;word-break:break-all}';" +
      "var st=document.createElement('style');st.textContent=css;sh.appendChild(st);" +
      "var root=document.createElement('div');sh.appendChild(root);" +
      "function render(){" +
      "  cfg=getCfg();host.style.top=cfg.pos==='bottom'?'auto':'0';host.style.bottom=cfg.pos==='bottom'?'0':'auto';" +
      "  if(cfg.minimized){root.innerHTML='<button class=\"pill\" id=\"px_exp\">🌐 متصفح</button>';sh.getElementById('px_exp').onclick=function(){cfg.minimized=false;saveCfg(cfg);render()};return}" +
      "  var starCls=isBookmarked()?'btn gold':'btn';" +
      "  var shCls=cfg.blockPopups?'btn on':'btn';" +
      "  root.innerHTML='<div class=\"bar\">'+" +
      "    '<button class=\"btn\" id=\"px_bk\" title=\"رجوع\">◀</button>'+" +
      "    '<button class=\"btn\" id=\"px_fw\" title=\"تقدم\">▶</button>'+" +
      "    '<button class=\"btn\" id=\"px_rl\" title=\"تحديث\">↻</button>'+" +
      "    '<button class=\"btn\" id=\"px_hm\" title=\"الرئيسية\">🏠</button>'+" +
      "    '<input class=\"urlbox\" id=\"px_in\" value=\"\" placeholder=\"اكتب رابط أو بحث...\">'+" +
      "    '<button class=\"btn\" id=\"px_dl\" title=\"إجبار التحميل\">⬇</button>'+" +
      "    '<button class=\"'+starCls+'\" id=\"px_bm\" title=\"مفضلة\">★</button>'+" +
      "    '<button class=\"'+shCls+'\" id=\"px_sh\" title=\"درع الإعلانات\">🛡<span id=\"px_cnt\"></span></button>'+" +
      "    '<button class=\"btn\" id=\"px_cp\" title=\"نسخ الرابط\">📋</button>'+" +
      "    '<button class=\"btn\" id=\"px_fl\" title=\"تبديل فوق/تحت\">⇅</button>'+" +
      "    '<button class=\"btn\" id=\"px_mn\" title=\"تصغير\">—</button>'+" +
      "  '</div><div class=\"popbox\" id=\"px_pops\"></div>';" +
      "  var inp=sh.getElementById('px_in');inp.value=C;" +
      "  inp.onkeydown=function(e){if(e.key==='Enter'){e.preventDefault();navInput(inp.value,false)}};" +
      "  sh.getElementById('px_bk').onclick=function(){history.back()};" +
      "  sh.getElementById('px_fw').onclick=function(){history.forward()};" +
      "  sh.getElementById('px_rl').onclick=function(){location.reload()};" +
      "  sh.getElementById('px_hm').onclick=function(){location.href=P+K+'/__home__'};" +
      "  sh.getElementById('px_dl').onclick=function(){location.href=P+K+'/__dl__/go/'+C};" +
      "  sh.getElementById('px_bm').onclick=function(){toggleBookmark();render()};" +
      "  sh.getElementById('px_cp').onclick=function(){if(navigator.clipboard)navigator.clipboard.writeText(C);var b=sh.getElementById('px_cp');b.textContent='✓';setTimeout(function(){b.textContent='📋'},1200)};" +
      "  sh.getElementById('px_fl').onclick=function(){cfg.pos=cfg.pos==='top'?'bottom':'top';saveCfg(cfg);render()};" +
      "  sh.getElementById('px_mn').onclick=function(){cfg.minimized=true;saveCfg(cfg);render()};" +
      "  var pops=sh.getElementById('px_pops');" +
      "  sh.getElementById('px_sh').onclick=function(){" +
      "    if(pops.style.display==='block'){pops.style.display='none';return}" +
      "    var h='<div style=\"display:flex;justify-content:space-between;align-items:center\"><b>درع الإعلانات المنبثقة</b><button id=\"px_tog_p\" class=\"btn\" style=\"height:26px;font-size:11px\">'+(cfg.blockPopups?'مفعّل (إيقاف)':'معطّل (تفعيل)')+'</button></div>';" +
      "    if(!blockedPopups.length){h+='<div style=\"margin-top:8px;color:#94a3b8\">مفيش نوافذ اتمنعت في الصفحة دي.</div>'}else{h+='<div style=\"margin-top:6px;color:#cbd5e1\">روابط حاولت تفتح نافذة جديدة (اضغط لفتحها جوه البروكسي):</div>';blockedPopups.forEach(function(x){h+='<a class=\"popitem\" href=\"'+x.proxied+'\">'+x.url+'</a>'})}" +
      "    pops.innerHTML=h;pops.style.display='block';" +
      "    sh.getElementById('px_tog_p').onclick=function(){cfg.blockPopups=!cfg.blockPopups;saveCfg(cfg);render()}" +
      "  };" +
      "  window.__pxUpdateShield=function(){var c=sh.getElementById('px_cnt');if(c&&blockedPopups.length)c.textContent=' '+blockedPopups.length};" +
      "  window.__pxUpdateShield();" +
      "}" +
      "render();" +
      "(document.body||document.documentElement).appendChild(host);" +
      "}" +
      "if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',initUI)}else{initUI()}"
    ) : "") +
    "})();";

  return `<script>${hook}</script>`;
}

function createHtmlRewriter(targetUrl, proxyOrigin, keyPrefix, isExternal, injectHook, injectToolbar) {
  let effectiveBase = targetUrl;

  const rewriteAttr = (attrName) => ({
    element(el) {
      const val = el.getAttribute(attrName);
      if (val) {
        el.setAttribute(attrName, toProxyUrl(val, effectiveBase, proxyOrigin, keyPrefix, isExternal));
      }
    },
  });

  const rewriteSrcsetAttr = (attrName) => ({
    element(el) {
      const val = el.getAttribute(attrName);
      if (val) {
        const updated = val
          .split(",")
          .map((part) => {
            const trimmed = part.trim();
            if (!trimmed) return part;
            const idx = trimmed.search(/\s/);
            if (idx === -1) return toProxyUrl(trimmed, effectiveBase, proxyOrigin, keyPrefix, isExternal);
            return `${toProxyUrl(trimmed.slice(0, idx), effectiveBase, proxyOrigin, keyPrefix, isExternal)}${trimmed.slice(idx)}`;
          })
          .join(", ");
        el.setAttribute(attrName, updated);
      }
    },
  });

  let rewriter = new HTMLRewriter();

  if (injectHook) {
    const clientCode = buildClientInjection(targetUrl, keyPrefix, isExternal, injectToolbar);
    rewriter = rewriter.on("head", {
      element(el) {
        el.prepend(clientCode, { html: true });
      },
    });
  }

  return rewriter
    .on("base[href]", {
      element(el) {
        const val = el.getAttribute("href");
        if (val) {
          try {
            effectiveBase = new URL(val, targetUrl);
          } catch {}
        }
        el.remove();
      },
    })
    .on('meta[http-equiv="content-security-policy" i]', {
      element(el) {
        el.remove();
      },
    })
    .on("a[href], area[href], link[href]", rewriteAttr("href"))
    .on(
      "img[src], script[src], iframe[src], source[src], track[src], video[src], audio[src], embed[src]",
      rewriteAttr("src")
    )
    .on("img[data-src], source[data-src]", rewriteAttr("data-src"))
    .on("img[data-lazy-src]", rewriteAttr("data-lazy-src"))
    .on("img[data-original]", rewriteAttr("data-original"))
    .on("img[srcset], source[srcset]", rewriteSrcsetAttr("srcset"))
    .on("img[data-srcset], source[data-srcset]", rewriteSrcsetAttr("data-srcset"))
    .on("form[action]", rewriteAttr("action"))
    .on("object[data]", rewriteAttr("data"))
    .on("video[poster]", rewriteAttr("poster"))
    .on("a[target]", {
      element(el) {
        el.setAttribute("target", "_self");
      },
    })
    .on("script[integrity], link[integrity]", {
      element(el) {
        el.removeAttribute("integrity");
      },
    })
    .on("[style]", {
      element(el) {
        const style = el.getAttribute("style");
        if (style && style.includes("url(")) {
          el.setAttribute("style", rewriteCssUrls(style, effectiveBase, proxyOrigin, keyPrefix, isExternal));
        }
      },
    })
    .on('meta[http-equiv="refresh" i]', {
      element(el) {
        const content = el.getAttribute("content");
        if (!content) return;
        const match = content.match(/^(\d+\s*;\s*url=)(.+)$/i);
        if (match) {
          const urlPart = match[2].trim().replace(/^['"]|['"]$/g, "");
          const proxied = toProxyUrl(urlPart, effectiveBase, proxyOrigin, keyPrefix, isExternal);
          el.setAttribute("content", `${match[1]}${proxied}`);
        }
      },
    });
}

function rewriteCssUrls(cssText, baseUrl, proxyOrigin, keyPrefix, isExternal) {
  return cssText
    .replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (full, quote, rawUrl) => {
      const t = rawUrl.trim();
      if (!t || /^(data|blob|#)/i.test(t)) return full;
      const proxied = toProxyUrl(t, baseUrl, proxyOrigin, keyPrefix, isExternal);
      return `url(${quote}${proxied}${quote})`;
    })
    .replace(/@import\s+(['"])([^'"]+)\1/gi, (full, quote, rawUrl) => {
      const proxied = toProxyUrl(rawUrl.trim(), baseUrl, proxyOrigin, keyPrefix, isExternal);
      return `@import ${quote}${proxied}${quote}`;
    });
}

function toProxyUrl(rawUrl, baseTargetUrl, proxyOrigin, keyPrefix, isExternal) {
  const trimmed = rawUrl.trim();
  if (
    !trimmed ||
    trimmed.startsWith("#") ||
    /^(javascript|mailto|tel|data|blob|about|magnet):/i.test(trimmed)
  ) {
    return rawUrl;
  }
  try {
    const resolved = new URL(trimmed, baseTargetUrl);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      return rawUrl;
    }
    if (!isExternal && resolved.origin === baseTargetUrl.origin) {
      return `${keyPrefix}${resolved.pathname}${resolved.search}${resolved.hash}`;
    }
    return `${proxyOrigin}${keyPrefix}/go/${resolved.href}`;
  } catch {
    return rawUrl;
  }
}

function isPrivateOrLocalHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    h === "localhost" || h.endsWith(".localhost") ||
    h.endsWith(".local") || h.endsWith(".internal") ||
    h === "::1" || h === "::" ||
    h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")
  ) {
    return true;
  }
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [, a, b] = ipv4.map(Number);
    if (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
  }
  return false;
}

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return "";
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponentSafe(rest.join("="));
  }
  return "";
}

function decodeURIComponentSafe(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

function renderLoginUI() {
  const html = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>تسجيل الدخول</title>
  <style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
  form{background:#1e293b;padding:2rem;border-radius:12px;width:90%;max-width:360px;box-shadow:0 10px 25px rgba(0,0,0,.3)}
  input,button{width:100%;padding:.75rem;margin-top:.75rem;border-radius:8px;border:1px solid #334155;box-sizing:border-box;font-size:1rem}
  input{background:#0f172a;color:#fff}button{background:#3b82f6;color:#fff;border:none;cursor:pointer;font-weight:600}</style></head>
  <body><form method="GET"><h3 style="margin:0">أدخل كلمة المرور</h3><input type="password" name="__key" placeholder="Secret Key" required><button type="submit">دخول</button></form></body></html>`;
  return new Response(html, {
    status: 401,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function renderBrowserHome(keyPrefix) {
  const safeKey = safeJson(keyPrefix);
  const html = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cloud Mini Browser</title>
  <style>
    *{box-sizing:border-box}
    body{font-family:system-ui,-apple-system,sans-serif;background:radial-gradient(circle at top,#1e293b,#020617);color:#e2e8f0;margin:0;min-height:100vh;padding:1.25rem}
    .wrap{max-width:760px;margin:0 auto}
    .hero{text-align:center;margin:1.2rem 0 1.5rem}
    .hero h1{margin:0;font-size:1.6rem;background:linear-gradient(90deg,#60a5fa,#38bdf8);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
    .hero p{margin:.35rem 0 0;color:#94a3b8;font-size:.9rem}
    .card{background:rgba(15,23,42,.85);border:1px solid #1e293b;border-radius:16px;padding:1.15rem;margin-bottom:1rem;box-shadow:0 10px 30px rgba(0,0,0,.35)}
    .omnibar{display:flex;gap:8px;flex-wrap:wrap}
    .omnibar input{flex:1;min-width:200px;padding:.85rem 1rem;border-radius:12px;border:1px solid #334155;background:#020617;color:#fff;font-size:1rem;direction:ltr;outline:none}
    .omnibar input:focus{border-color:#3b82f6}
    .btn{padding:.8rem 1.2rem;border-radius:12px;border:none;background:#2563eb;color:#fff;font-size:.95rem;font-weight:600;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
    .btn:hover{background:#1d4ed8}
    .btn.sec{background:#1e293b;border:1px solid #334155}
    .opts{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-top:.85rem;font-size:.88rem;color:#cbd5e1}
    select{background:#020617;color:#fff;border:1px solid #334155;border-radius:8px;padding:.4rem .6rem;font-size:.85rem}
    .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(135px,1fr));gap:10px;margin-top:.75rem}
    .tile{position:relative;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:.75rem;text-align:center;cursor:pointer;transition:.15s;text-decoration:none;color:#f1f5f9;display:block}
    .tile:hover{border-color:#3b82f6;transform:translateY(-2px)}
    .tile-title{font-weight:600;font-size:.88rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .tile-url{font-size:.72rem;color:#94a3b8;direction:ltr;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:3px}
    .del{position:absolute;top:4px;left:6px;background:none;border:none;color:#94a3b8;cursor:pointer;font-size:14px;padding:0 4px}
    .del:hover{color:#f87171}
    .hlist{display:flex;flex-direction:column;gap:6px;margin-top:.75rem;max-height:220px;overflow:auto}
    .hitem{display:flex;justify-content:space-between;align-items:center;gap:8px;background:#1e293b;padding:.55rem .8rem;border-radius:10px;text-decoration:none;color:#e2e8f0;font-size:.86rem}
    .hitem span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .hurl{color:#94a3b8;font-size:.75rem;direction:ltr;max-width:45%}
    .row-hdr{display:flex;justify-content:space-between;align-items:center;gap:8px}
    h3{margin:0;font-size:1rem;color:#f8fafc}
    .add-bm{display:none;margin-top:.75rem;gap:6px;flex-wrap:wrap}
    .add-bm input{flex:1;min-width:130px;padding:.55rem .75rem;border-radius:8px;border:1px solid #334155;background:#020617;color:#fff;font-size:.85rem}
  </style></head>
  <body>
    <div class="wrap">
      <div class="hero">
        <h1>🌐 المتصفح السحابي السريع</h1>
        <p>تصفح المواقع واستكمل تحميل الملفات الضخمة مباشرة بدون قيود</p>
      </div>

      <div class="card">
        <div class="omnibar">
          <input id="q" type="text" placeholder="اكتب رابط موقع (https://...) أو ابحث عن أي شيء..." autocomplete="off">
          <button class="btn" onclick="launch(false)">فتح / بحث</button>
          <button class="btn sec" onclick="launch(true)" title="إجبار التحميل المباشر للملف">⬇️ تحميل مباشر</button>
        </div>
        <div class="opts">
          <label>محرك البحث:
            <select id="eng" onchange="saveSet()">
              <option value="bing">Bing</option>
              <option value="ddg">DuckDuckGo Lite</option>
              <option value="wiki_ar">ويكيبيديا عربي</option>
              <option value="wiki_en">Wikipedia EN</option>
            </select>
          </label>
          <label style="cursor:pointer"><input type="checkbox" id="showBar" onchange="saveSet()"> إظهار شريط المتصفح جوه المواقع</label>
          <label style="cursor:pointer"><input type="checkbox" id="blkPop" onchange="saveSet()"> درع الإعلانات المنبثقة</label>
        </div>
      </div>

      <div class="card">
        <div class="row-hdr">
          <h3>⭐ المواقع المفضلة</h3>
          <button class="btn sec" style="padding:.4rem .75rem;font-size:.8rem" onclick="toggleAdd()">+ إضافة موقع</button>
        </div>
        <div class="add-bm" id="addBox">
          <input id="bmName" placeholder="اسم الموقع (مثلاً: أرشيف)">
          <input id="bmUrl" placeholder="https://example.com" style="direction:ltr">
          <button class="btn" style="padding:.5rem .9rem;font-size:.85rem" onclick="addBm()">حفظ</button>
        </div>
        <div class="grid" id="bmGrid"></div>
      </div>

      <div class="card">
        <div class="row-hdr">
          <h3>🕘 آخر الزيارات</h3>
          <button class="btn sec" style="padding:.4rem .75rem;font-size:.8rem" onclick="clearHist()">مسح السجل</button>
        </div>
        <div class="hlist" id="histList"></div>
      </div>
    </div>

    <script>
      var K=${safeKey};
      var DEFAULTS=[
        {title:"أرشيف الإنترنت",url:"https://archive.org"},
        {title:"GitHub",url:"https://github.com"},
        {title:"ويكيبيديا",url:"https://ar.wikipedia.org"},
        {title:"Bing بحث",url:"https://www.bing.com"},
        {title:"توزيعات Ubuntu",url:"https://releases.ubuntu.com"}
      ];
      function getCfg(){
        try{return Object.assign({showBar:true,blockPopups:true,pos:"top",minimized:false,engine:"bing"},JSON.parse(localStorage.getItem("__px_settings_v1")||"{}"))}
        catch(e){return{showBar:true,blockPopups:true,pos:"top",minimized:false,engine:"bing"}}
      }
      function loadUI(){
        var c=getCfg();
        document.getElementById("eng").value=c.engine||"bing";
        document.getElementById("showBar").checked=c.showBar!==false;
        document.getElementById("blkPop").checked=c.blockPopups!==false;
        renderBms();
        renderHist();
      }
      function saveSet(){
        var c=getCfg();
        c.engine=document.getElementById("eng").value;
        c.showBar=document.getElementById("showBar").checked;
        c.blockPopups=document.getElementById("blkPop").checked;
        localStorage.setItem("__px_settings_v1",JSON.stringify(c));
      }
      function launch(dl){
        var q=document.getElementById("q").value.trim();
        if(!q)return;
        var isUrl=/^https?:\\/\\//i.test(q)||(!/\\s/.test(q)&&/^[a-z0-9-]+(\\.[a-z0-9-]+)+([\\/:?#].*)?$/i.test(q));
        var dest;
        if(isUrl){
          dest=/^https?:\\/\\//i.test(q)?q:"https://"+q;
        }else{
          var eng=document.getElementById("eng").value;
          var map={
            bing:"https://www.bing.com/search?q=",
            ddg:"https://lite.duckduckgo.com/lite/?q=",
            wiki_ar:"https://ar.wikipedia.org/w/index.php?search=",
            wiki_en:"https://en.wikipedia.org/w/index.php?search="
          };
          dest=(map[eng]||map.bing)+encodeURIComponent(q);
        }
        location.href=K+(dl?"/__dl__":"")+"/go/"+dest;
      }
      document.getElementById("q").addEventListener("keydown",function(e){if(e.key==="Enter")launch(false)});
      function getBms(){
        try{
          var raw=localStorage.getItem("__px_bookmarks_v1");
          if(!raw){localStorage.setItem("__px_bookmarks_v1",JSON.stringify(DEFAULTS));return DEFAULTS}
          return JSON.parse(raw);
        }catch(e){return DEFAULTS}
      }
      function renderBms(){
        var bms=getBms();
        var g=document.getElementById("bmGrid");
        g.innerHTML="";
        bms.forEach(function(b,i){
          var el=document.createElement("div");
          el.className="tile";
          el.innerHTML='<button class="del" title="حذف" onclick="event.stopPropagation();delBm('+i+')">×</button><div class="tile-title"></div><div class="tile-url"></div>';
          el.querySelector(".tile-title").textContent=b.title;
          el.querySelector(".tile-url").textContent=b.url.replace(/^https?:\\/\\//,"");
          el.onclick=function(){location.href=K+"/go/"+b.url};
          g.appendChild(el);
        });
      }
      function toggleAdd(){
        var x=document.getElementById("addBox");
        x.style.display=x.style.display==="flex"?"none":"flex";
      }
      function addBm(){
        var t=document.getElementById("bmName").value.trim();
        var u=document.getElementById("bmUrl").value.trim();
        if(!u)return;
        if(!/^https?:\\/\\//i.test(u))u="https://"+u;
        var bms=getBms();
        bms.unshift({title:t||u,url:u});
        localStorage.setItem("__px_bookmarks_v1",JSON.stringify(bms));
        document.getElementById("bmName").value="";
        document.getElementById("bmUrl").value="";
        toggleAdd();
        renderBms();
      }
      function delBm(i){
        var bms=getBms();bms.splice(i,1);
        localStorage.setItem("__px_bookmarks_v1",JSON.stringify(bms));
        renderBms();
      }
      function renderHist(){
        var h=[];try{h=JSON.parse(localStorage.getItem("__px_history_v1")||"[]")}catch(e){}
        var box=document.getElementById("histList");
        if(!h.length){box.innerHTML='<div style="color:#64748b;font-size:.85rem">مفيش زيارات مسجلة لسه.</div>';return}
        box.innerHTML="";
        h.forEach(function(item){
          var a=document.createElement("a");
          a.className="hitem";
          a.href=K+"/go/"+item.url;
          a.innerHTML='<span></span><span class="hurl"></span>';
          a.children[0].textContent=item.title||item.url;
          a.children[1].textContent=item.url;
          box.appendChild(a);
        });
      }
      function clearHist(){localStorage.removeItem("__px_history_v1");renderHist()}
      loadUI();
    </script>
  </body></html>`;
  return new Response(html, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}
