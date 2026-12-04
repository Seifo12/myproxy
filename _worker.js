// 👇 غير example.com بالرابط المباشر اللي عايز تحمله أو تفتحه
const TARGET = "https://example.com";

export default {
  async fetch(request) {
    try {
      const proxyUrl = new URL(request.url);
      const base = new URL(TARGET);

      let targetUrl;
      let isExternal = false;

      // لو دخلت رابط خارجي بعد /go/
      if (proxyUrl.pathname.startsWith("/go/")) {
        const raw = proxyUrl.pathname.slice(4).replace(/^(https?):\/+/i, "$1://") + proxyUrl.search;
        targetUrl = new URL(raw);
        isExternal = true;
      } else {
        targetUrl = new URL(`${base.origin}${proxyUrl.pathname}${proxyUrl.search}`);
      }

      if (targetUrl.hostname === proxyUrl.hostname) {
        return new Response("Loop detected", { status: 400 });
      }

      const reqHeaders = new Headers(request.headers);
      for (const h of [
        "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor", "cf-worker",
        "x-forwarded-for", "x-forwarded-host", "x-real-ip",
        "connection", "keep-alive", "transfer-encoding", "upgrade",
      ]) {
        reqHeaders.delete(h);
      }
      reqHeaders.set("host", targetUrl.host);
      if (reqHeaders.has("origin")) reqHeaders.set("origin", targetUrl.origin);
      if (reqHeaders.has("referer")) reqHeaders.set("referer", `${targetUrl.origin}/`);

      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      const res = await fetch(targetUrl.href, {
        method: request.method,
        headers: reqHeaders,
        body: hasBody ? request.body : null,
        redirect: "manual",
      });

      const resHeaders = new Headers(res.headers);
      for (const h of ["content-security-policy", "x-frame-options", "strict-transport-security"]) {
        resHeaders.delete(h);
      }

      // توجيه التحويلات (Redirects) عبر نفس الرابط
      if (res.status >= 300 && res.status < 400 && resHeaders.has("location")) {
        const loc = new URL(resHeaders.get("location"), targetUrl);
        if (!isExternal && loc.origin === base.origin) {
          resHeaders.set("location", `${proxyUrl.origin}${loc.pathname}${loc.search}${loc.hash}`);
        } else {
          resHeaders.set("location", `${proxyUrl.origin}/go/${loc.href}`);
        }
      }

      // تمرير الملف كـ Stream فوري عشان التحميلات الكبيرة جداً
      return new Response(res.body, {
        status: res.status,
        statusText: res.statusText,
        headers: resHeaders,
      });
    } catch (err) {
      return new Response("Error: " + err.message, { status: 502 });
    }
  },
};
