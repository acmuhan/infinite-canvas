import { assertPublicHttpUrl, parseAllowedHosts, resolvePublicAddresses } from "./ssrf.js";

const VERSION = "0.1.0";
/** Same identity the web app already checks in 配置 → 本地代理. */
const PROXY_ID = "@basketikun/canvas-proxy";
const TOKEN_HEADER = "x-canvas-proxy-token";
const MAX_REDIRECTS = 5;

const CORS_HEADERS = {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "*",
    "access-control-allow-headers": "*",
    "access-control-expose-headers": "*",
    "access-control-max-age": "86400",
};

const SKIP_REQUEST_HEADERS = new Set([
    "host",
    "connection",
    "content-length",
    "accept-encoding",
    "origin",
    "referer",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    TOKEN_HEADER,
    "cf-connecting-ip",
    "cf-ipcountry",
    "cf-ray",
    "cf-visitor",
    "cf-ew-via",
    "cdn-loop",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-real-ip",
]);
const SKIP_RESPONSE_HEADERS = new Set(["content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"]);
const SYNC_STRIP_HEADERS = ["cookie", "cookie2", "proxy-authorization", "x-canvas-token", "x-canvas-client-id", "x-canvas-project-id", "x-canvas-sync-proxy"];

function json(status, payload, extra) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: { ...CORS_HEADERS, "content-type": "application/json; charset=utf-8", ...extra },
    });
}

function rawPathAndSearch(requestUrl) {
    const withoutHash = requestUrl.split("#")[0];
    const scheme = withoutHash.indexOf("://");
    const pathStart = withoutHash.indexOf("/", scheme + 3);
    return pathStart >= 0 ? withoutHash.slice(pathStart) : "/";
}

async function tokensEqual(provided, expected) {
    const encoder = new TextEncoder();
    const [left, right] = await Promise.all([
        crypto.subtle.digest("SHA-256", encoder.encode(provided)),
        crypto.subtle.digest("SHA-256", encoder.encode(expected)),
    ]);
    const a = new Uint8Array(left);
    const b = new Uint8Array(right);
    if (typeof crypto.subtle.timingSafeEqual === "function") return crypto.subtle.timingSafeEqual(a, b);
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

async function authenticate(request, pathAndQuery, expected) {
    if (!expected) return { ok: false, status: 503, error: "代理未配置访问令牌。" };
    const headerToken = request.headers.get(TOKEN_HEADER) || "";
    const match = pathAndQuery.match(/^\/([^/?#]+)(.*)$/);
    if (match) {
        let segment = match[1];
        try {
            segment = decodeURIComponent(match[1]);
        } catch {
            // Keep the raw segment when it is not valid encoding.
        }
        if (await tokensEqual(segment, expected)) {
            const rest = match[2] || "/";
            return { ok: true, path: rest.startsWith("/") ? rest : `/${rest}` };
        }
    }
    if (headerToken && (await tokensEqual(headerToken, expected))) return { ok: true, path: pathAndQuery };
    return { ok: false, status: 401, error: "代理访问令牌无效。" };
}

function readTarget(pathAndQuery, scoped) {
    if (scoped) {
        try {
            const target = decodeURIComponent(pathAndQuery.split("?")[0].slice("/_sync/".length));
            return /^https?:\/\/[^/]/i.test(target) ? target : "";
        } catch {
            return "";
        }
    }
    let target = pathAndQuery.slice(1);
    try {
        target = decodeURI(pathAndQuery.slice(1));
    } catch {
        // Malformed escape sequence: forward the raw form instead of failing.
    }
    target = target.replace(/^(https?:)\/*/i, "$1//");
    return /^https?:\/\/[^/]/i.test(target) ? target : "";
}

function requestHeaders(request, scoped) {
    const headers = new Headers();
    for (const [key, value] of request.headers) {
        if (SKIP_REQUEST_HEADERS.has(key) || (scoped && SYNC_STRIP_HEADERS.includes(key))) continue;
        headers.set(key, value);
    }
    return headers;
}

function responseHeaders(upstream, scoped) {
    const headers = new Headers(CORS_HEADERS);
    upstream.headers.forEach((value, key) => {
        if (SKIP_RESPONSE_HEADERS.has(key) || key.startsWith("access-control-") || key === "x-canvas-sync-proxy") return;
        if (scoped && (key === "set-cookie" || key === "set-cookie2")) return;
        headers.set(key, value);
    });
    if (scoped) headers.set("x-canvas-sync-proxy", "1");
    return headers;
}

function isRedirect(status) {
    return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

async function guardTarget(target, selfHost, allowedHosts, fetchImpl) {
    const checked = assertPublicHttpUrl(target, selfHost, allowedHosts);
    if (!checked.ok) return checked;
    try {
        const addresses = await resolvePublicAddresses(checked.url.hostname, fetchImpl);
        if (!addresses.length) return { ok: false, error: "目标地址不被允许。" };
    } catch {
        return { ok: false, error: "无法解析目标地址。" };
    }
    return checked;
}

async function forward(request, target, scoped, selfHost, allowedHosts, fetchImpl) {
    const method = request.method || "GET";
    const headers = requestHeaders(request, scoped);
    let current = target;
    let currentMethod = method;
    let body = currentMethod === "GET" || currentMethod === "HEAD" ? undefined : request.body ?? undefined;
    let hops = 0;

    while (true) {
        const checked = await guardTarget(current, selfHost, allowedHosts, fetchImpl);
        if (!checked.ok) return json(403, { error: scoped ? "同步地址无效。" : checked.error }, scoped ? { "x-canvas-sync-proxy": "1" } : undefined);
        const init = { method: currentMethod, headers, redirect: "manual", signal: request.signal };
        if (body !== undefined) {
            init.body = body;
            init.duplex = "half";
        }
        const upstream = await fetchImpl(checked.url.href, init);
        if (scoped && isRedirect(upstream.status)) {
            await upstream.body?.cancel();
            throw new Error("redirect");
        }
        if (!scoped && isRedirect(upstream.status) && hops < MAX_REDIRECTS) {
            const location = upstream.headers.get("location");
            await upstream.body?.cancel();
            if (!location) break;
            current = new URL(location, checked.url).href;
            hops += 1;
            if (upstream.status === 303 || ((upstream.status === 301 || upstream.status === 302) && currentMethod !== "GET" && currentMethod !== "HEAD")) {
                currentMethod = "GET";
                body = undefined;
            } else if (body !== undefined) {
                return json(502, { error: "上游跳转无法重放请求体。" });
            }
            continue;
        }
        return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: responseHeaders(upstream, scoped) });
    }
    return json(502, { error: scoped ? "同步请求未完成，请检查连接后重试。" : "上游跳转无效。" });
}

export async function handleProxy(request, env, hooks = {}) {
    const fetchImpl = hooks.fetch || fetch;
    const pathAndQuery = rawPathAndSearch(request.url);
    const selfHost = new URL(request.url).hostname;
    const allowedHosts = parseAllowedHosts(env.ALLOWED_HOSTS);
    const auth = await authenticate(request, pathAndQuery, env.PROXY_TOKEN);
    const scopedPreview = (auth.ok ? auth.path : pathAndQuery).startsWith("/_sync/");

    if (!auth.ok) {
        const headers = scopedPreview ? { "x-canvas-sync-proxy": "1" } : undefined;
        return json(auth.status, { error: auth.error }, headers);
    }

    const path = auth.path.split("?")[0] || "/";
    const scoped = path.startsWith("/_sync/");
    if (request.method === "OPTIONS" && (!scoped || request.headers.get("access-control-request-method"))) {
        const requested = request.headers.get("access-control-request-headers");
        const headers = scoped && requested ? { ...CORS_HEADERS, "access-control-allow-headers": requested, vary: "Access-Control-Request-Headers" } : CORS_HEADERS;
        if (scoped) headers["x-canvas-sync-proxy"] = "1";
        return new Response(null, { status: 204, headers });
    }

    const target = readTarget(auth.path, scoped);
    if (!target) {
        if (scoped) return json(400, { error: "同步地址无效。" }, { "x-canvas-sync-proxy": "1" });
        return json(200, { app: "infinite-canvas", proxy: PROXY_ID, version: VERSION, usage: "/<token>/<full-target-url>" });
    }

    try {
        return await forward(request, target, scoped, selfHost, allowedHosts, fetchImpl);
    } catch {
        return json(502, { error: scoped ? "同步请求未完成，请检查连接后重试。" : "转发失败。" }, scoped ? { "x-canvas-sync-proxy": "1" } : undefined);
    }
}

export default {
    fetch(request, env) {
        return handleProxy(request, env);
    },
};
