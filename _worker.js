// 👇 غير example.com بالرابط اللي عايزه يفتح افتراضياً
const TARGET = "fitgirl-repacks.site";

// اختياري: باسورد لحماية البروكسي لو حبيت، أو سيبه فاضي ""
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
      const baseStr = /^https?:\/\//i.test(TARGET) ? TARGET : `https://${TARGET}`;
      const baseTarget = new URL(baseStr);

      // 1. فحص الباسورد
      const auth = checkAndHandleAuth(request, proxyUrl);
      if (auth.response) return auth.response;
      const { cleanPathname, cleanSearch, keyPrefix } = auth;

      // 2. تحديد الرابط المستهدف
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

      // 3. منع الـ Loop وحماية SSRF
      if (targetUrl.hostname === proxyUrl.hostname) {
        return new Response("Error: Proxy loop detected.", { status: 400 });
      }
      if (isPrivateOrLocalHost(targetUrl.hostname)) {
        return new Response("Error: Forbidden target.", { status: 403 });
      }
      if (
        !ALLOW_ANY_EXTERNAL &&
        targetUrl.hostname !== baseTarget.hostname &&
        !targetUrl.hostname.endsWith("." + baseTarget.hostname)
      ) {
        return new Response("Error: External host not allowed.", { status: 403 });
      }

      // 4. تجهيز هيدرز الطلب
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

      // 5. جلب الاستجابة
      const upstreamResponse = await fetch(upstreamRequest);

      // 6. هيدرز الرد
      const resHeaders = new Headers(upstreamResponse.headers);
      for (const h of STRIP_RES_HEADERS) resHeaders.delete(h);

      // توجيه التحويلات عبر البروكسي
      if (
        upstreamResponse.status >= 300 &&
        upstreamResponse.status < 400 &&
        resHeaders.has("location")
      ) {
        try {
          const resolvedLoc = new URL(resHeaders.get("location"), targetUrl);
          if (resolvedLoc.protocol === "http:" || resolvedLoc.protocol === "https:") {
            const dlPrefix = forceDownload ? "/__dl__" : "";
            if (!isExternal && resolvedLoc.origin === baseTarget.origin) {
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

      // إصلاح الكوكيز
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

      // إضافة CORS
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

      // 7. تعديل ملفات CSS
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

      // 8. تعديل صفحات HTML وحقن صائد النوافذ والإعلانات
      if (
        REWRITE_HTML_AND_CSS &&
        request.method === "GET" &&
        upstreamResponse.status === 200 &&
        contentType.includes("text/html") &&
        !isAttachment &&
        upstreamResponse.body
      ) {
        const rewriter = createHtmlRewriter(targetUrl, proxyUrl.origin, keyPrefix, isExternal);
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

      // 9. تمرير الملفات الضخمة كـ Stream مباشر بدون وسيط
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

function createHtmlRewriter(targetUrl, proxyOrigin, keyPrefix, isExternal) {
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

  // سكريبت صائد النوافذ والروابط الديناميكية المحسّن
  const hookScript = `<script>(function(){if(window.__px)return;window.__px=1;var P=location.origin,K=${JSON.stringify(keyPrefix)},C=${JSON.stringify(targetUrl.href)},T=${JSON.stringify(targetUrl.origin)},E=${isExternal ? 1 : 0};function w(u){if(!u||typeof u!=="string")return u;var s=u.trim();if(!s||s[0]==="#"||s.indexOf(P+K+"/go/")===0||/^(javascript|mailto|tel|data|blob|about|magnet):/i.test(s))return u;try{if(s.indexOf(P+"/")===0){var x=new URL(s);return E&&x.pathname.indexOf(K+"/go/")!==0?P+K+"/go/"+T+x.pathname+x.search+x.hash:u}if(s[0]==="/"&&s[1]!=="/"){if(K&&s.indexOf(K+"/")===0)return u;return E?P+K+"/go/"+T+s:K+s}var r=new URL(s,C);if(r.protocol!=="http:"&&r.protocol!=="https:")return u;return(!E&&r.origin===T)?K+r.pathname+r.search+r.hash:P+K+"/go/"+r.href}catch(e){return u}}window.open=function(u){if(u)location.href=w(u);return null;};document.addEventListener("click",function(e){var a=e.target.closest("a");if(a&&a.href){a.target="_self";var n=w(a.href);if(n!==a.href){a.href=n;}}},true);try{var _c=HTMLAnchorElement.prototype.click;HTMLAnchorElement.prototype.click=function(){if(this.href){this.target="_self";this.href=w(this.href);}return _c.apply(this,arguments);};}catch(e){}var f=window.fetch;window.fetch=function(a,b){try{if(typeof a==="string")a=w(a);else if(a instanceof URL)a=w(a.href);else if(a&&a.url)a=new Request(w(a.url),a)}catch(e){}return f.call(this,a,b)};var o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){try{if(typeof u==="string")arguments[1]=w(u);else if(u instanceof URL)arguments[1]=w(u.href)}catch(e){}return o.apply(this,arguments)};document.addEventListener("submit",function(e){var m=e.target;if(m&&m.tagName==="FORM"){var a=m.getAttribute("action");if(a)m.setAttribute("action",w(a))}},true)})();</script>`;

  return new HTMLRewriter()
    .on("head", {
      element(el) {
        el.prepend(hookScript, { html: true });
      },
    })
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
        el.setAttribute("target", "_self"); // منع فتح نوافذ جديدة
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
