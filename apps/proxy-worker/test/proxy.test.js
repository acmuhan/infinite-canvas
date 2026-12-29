import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { handleProxy } from "../src/index.js";
import { hostnameBlocked, ipBlocked } from "../src/ssrf.js";

function assertAuthSafe(response) {
    assert.equal(response.headers.get("referrer-policy"), "no-referrer");
    assert.equal(response.headers.get("cache-control"), "no-store");
}

const TOKEN = "test-proxy-token-value";
const ENV = { PROXY_TOKEN: TOKEN, ALLOWED_HOSTS: "" };
const WORKER = "https://infinite-canvas-proxy.example.workers.dev";

function dnsResponse(name) {
    const answers = {
        "api.example.com": [{ type: 1, data: "93.184.216.34" }],
        "cdn.example.com": [{ type: 1, data: "93.184.216.34" }],
        "evil.example": [{ type: 1, data: "127.0.0.1" }],
        "metadata.google.internal": [{ type: 1, data: "169.254.169.254" }],
    };
    return Response.json({ Answer: answers[name] || [{ type: 1, data: "93.184.216.34" }] });
}

function mockFetch(handler) {
    return async (input, init) => {
        const url = String(input);
        if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
            const name = new URL(url).searchParams.get("name");
            return dnsResponse(name);
        }
        return handler(url, init);
    };
}

function request(path, init) {
    return new Request(`${WORKER}${path}`, init);
}

describe("routing", () => {
    it("returns identity on the token root path", async () => {
        const response = await handleProxy(request(`/${TOKEN}/`), ENV, { fetch: mockFetch(() => new Response("nope")) });
        assert.equal(response.status, 200);
        const data = await response.json();
        assert.equal(data.app, "infinite-canvas");
        assert.equal(data.proxy, "@basketikun/canvas-proxy");
        assert.equal(data.version, "0.1.0");
        assert.equal(response.headers.get("access-control-allow-origin"), "*");
    });

    it("forwards method, headers, and body to the embedded target URL", async () => {
        let seen;
        const response = await handleProxy(
            request(`/${TOKEN}/https://api.example.com/v1/models?limit=1`, {
                method: "POST",
                headers: { authorization: "Bearer sk-test", "content-type": "application/json", origin: "https://canvas.openrealm.dev" },
                body: JSON.stringify({ ping: true }),
            }),
            ENV,
            {
                fetch: mockFetch(async (url, init) => {
                    seen = { url, method: init.method, headers: init.headers, body: await new Response(init.body).text() };
                    return new Response("event: ok\n\n", { status: 200, headers: { "content-type": "text/event-stream", "x-upstream": "1" } });
                }),
            },
        );
        assert.equal(seen.url, "https://api.example.com/v1/models?limit=1");
        assert.equal(seen.method, "POST");
        assert.equal(seen.headers.get("authorization"), "Bearer sk-test");
        assert.equal(seen.headers.get("origin"), null);
        assert.equal(seen.body, JSON.stringify({ ping: true }));
        assert.equal(response.status, 200);
        assert.equal(response.headers.get("content-type"), "text/event-stream");
        assert.equal(response.headers.get("x-upstream"), "1");
        assert.equal(response.headers.get("access-control-allow-origin"), "*");
        assert.equal(await response.text(), "event: ok\n\n");
    });

    it("restores a collapsed scheme slash in the target URL", async () => {
        let seen;
        await handleProxy(request(`/${TOKEN}/https:/api.example.com/v1/models`), ENV, {
            fetch: mockFetch((url) => {
                seen = url;
                return new Response("ok");
            }),
        });
        assert.equal(seen, "https://api.example.com/v1/models");
    });
});

describe("auth", () => {
    it("rejects missing and wrong tokens", async () => {
        const missing = await handleProxy(request("/https://api.example.com/v1/models"), ENV, { fetch: mockFetch(() => new Response("ok")) });
        assert.equal(missing.status, 401);
        assertAuthSafe(missing);
        const wrong = await handleProxy(request("/wrong-token/https://api.example.com/v1/models"), ENV, { fetch: mockFetch(() => new Response("ok")) });
        assert.equal(wrong.status, 401);
        const unconfigured = await handleProxy(request(`/${TOKEN}/`), { PROXY_TOKEN: "" }, { fetch: mockFetch(() => new Response("ok")) });
        assert.equal(unconfigured.status, 503);
        assertAuthSafe(unconfigured);
    });

    it("accepts the token header on the original proxy paths", async () => {
        const response = await handleProxy(request("/", { headers: { "x-canvas-proxy-token": TOKEN } }), ENV, { fetch: mockFetch(() => new Response("nope")) });
        assert.equal(response.status, 200);
        const data = await response.json();
        assert.equal(data.app, "infinite-canvas");
    });
});

describe("CORS preflight", () => {
    it("answers non-sync OPTIONS locally", async () => {
        let forwarded = false;
        const response = await handleProxy(
            request(`/${TOKEN}/https://api.example.com/v1/models`, {
                method: "OPTIONS",
                headers: { origin: "https://canvas.openrealm.dev", "access-control-request-method": "POST" },
            }),
            ENV,
            {
                fetch: mockFetch(() => {
                    forwarded = true;
                    return new Response("nope");
                }),
            },
        );
        assert.equal(forwarded, false);
        assert.equal(response.status, 204);
        assert.equal(response.headers.get("access-control-allow-origin"), "*");
        assert.equal(response.headers.get("access-control-allow-methods"), "*");
    });

    it("answers header-token preflight without requiring the token", async () => {
        let forwarded = false;
        const response = await handleProxy(
            request("/https://api.example.com/v1/models", {
                method: "OPTIONS",
                headers: {
                    origin: "https://canvas.openrealm.dev",
                    "access-control-request-method": "POST",
                    "access-control-request-headers": "authorization,x-canvas-proxy-token",
                },
            }),
            ENV,
            {
                fetch: mockFetch(() => {
                    forwarded = true;
                    return new Response("nope");
                }),
            },
        );
        assert.equal(forwarded, false);
        assert.equal(response.status, 204);
        assert.equal(response.headers.get("access-control-allow-origin"), "*");
    });

    it("answers sync preflight locally and forwards other sync OPTIONS", async () => {
        const target = encodeURIComponent("https://api.example.com/dav");
        let forwarded = 0;
        const preflight = await handleProxy(
            request(`/${TOKEN}/_sync/${target}`, {
                method: "OPTIONS",
                headers: { "access-control-request-method": "PROPFIND", "access-control-request-headers": "authorization,depth" },
            }),
            ENV,
            {
                fetch: mockFetch(() => {
                    forwarded += 1;
                    return new Response("nope");
                }),
            },
        );
        assert.equal(preflight.status, 204);
        assert.equal(preflight.headers.get("access-control-allow-headers"), "authorization,depth");
        assert.equal(preflight.headers.get("x-canvas-sync-proxy"), "1");
        assert.equal(forwarded, 0);

        const probe = await handleProxy(request(`/${TOKEN}/_sync/${target}`, { method: "OPTIONS" }), ENV, {
            fetch: mockFetch((url, init) => {
                forwarded += 1;
                assert.equal(url, "https://api.example.com/dav");
                assert.equal(init.method, "OPTIONS");
                return new Response(null, { status: 200, headers: { allow: "OPTIONS,PROPFIND" } });
            }),
        });
        assert.equal(forwarded, 1);
        assert.equal(probe.status, 200);
        assert.equal(probe.headers.get("x-canvas-sync-proxy"), "1");
    });
});

describe("sync path", () => {
    it("strips cookies, workspace auth, and proxy auth headers and drops Set-Cookie", async () => {
        const target = encodeURIComponent("https://api.example.com/remote.php/dav/file%2Fname.txt");
        let seen;
        const response = await handleProxy(
            request(`/${TOKEN}/_sync/${target}`, {
                method: "PROPFIND",
                headers: {
                    authorization: "Basic abc",
                    cookie: "session=1",
                    "x-canvas-token": "workspace",
                    "x-canvas-client-id": "client",
                    "x-canvas-project-id": "project",
                    "x-canvas-sync-proxy": "1",
                    depth: "1",
                },
            }),
            ENV,
            {
                fetch: mockFetch((url, init) => {
                    seen = { url, headers: init.headers };
                    return new Response("ok", { status: 207, headers: { "set-cookie": "upstream=1", "content-type": "application/xml" } });
                }),
            },
        );
        assert.equal(seen.url, "https://api.example.com/remote.php/dav/file%2Fname.txt");
        assert.equal(seen.headers.get("authorization"), "Basic abc");
        assert.equal(seen.headers.get("depth"), "1");
        assert.equal(seen.headers.get("cookie"), null);
        assert.equal(seen.headers.get("x-canvas-token"), null);
        assert.equal(seen.headers.get("x-canvas-client-id"), null);
        assert.equal(seen.headers.get("x-canvas-project-id"), null);
        assert.equal(response.status, 207);
        assert.equal(response.headers.get("set-cookie"), null);
        assert.equal(response.headers.get("x-canvas-sync-proxy"), "1");
    });

    it("stops on upstream redirects", async () => {
        const target = encodeURIComponent("https://api.example.com/dav");
        const response = await handleProxy(request(`/${TOKEN}/_sync/${target}`), ENV, {
            fetch: mockFetch(() => new Response(null, { status: 302, headers: { location: "https://api.example.com/other" } })),
        });
        assert.equal(response.status, 502);
        const data = await response.json();
        assert.equal(data.error, "同步请求未完成，请检查连接后重试。");
    });

    it("rejects an invalid sync target", async () => {
        const response = await handleProxy(request(`/${TOKEN}/_sync/not-a-url`), ENV, { fetch: mockFetch(() => new Response("nope")) });
        assert.equal(response.status, 400);
        assert.equal(response.headers.get("x-canvas-sync-proxy"), "1");
    });
});

describe("SSRF blocking", () => {
    it("blocks private, loopback, link-local, and metadata hosts", async () => {
        const blocked = [
            "http://127.0.0.1/secret",
            "http://localhost/secret",
            "http://10.0.0.8/secret",
            "http://192.168.1.9/secret",
            "http://172.16.0.4/secret",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/secret",
            "http://metadata.google.internal/",
            "https://infinite-canvas-proxy.example.workers.dev/loop",
        ];
        for (const target of blocked) {
            const response = await handleProxy(request(`/${TOKEN}/${target}`), ENV, { fetch: mockFetch(() => new Response("leaked")) });
            assert.equal(response.status, 403, target);
        }
        assert.equal(ipBlocked("127.0.0.1"), true);
        assert.equal(hostnameBlocked("localhost", "example.workers.dev"), true);
        assert.equal(ipBlocked("fec0::1"), true);
        assert.equal(ipBlocked("64:ff9b::808:808"), true);
        assert.equal(ipBlocked("2002:c000:0201::1"), true);
        assert.equal(ipBlocked("2001:4860:4860::8888"), false);
    });

    it("blocks DNS answers that resolve to private addresses", async () => {
        const response = await handleProxy(request(`/${TOKEN}/https://evil.example/secret`), ENV, { fetch: mockFetch(() => new Response("leaked")) });
        assert.equal(response.status, 403);
    });

    it("enforces ALLOWED_HOSTS when set", async () => {
        const env = { PROXY_TOKEN: TOKEN, ALLOWED_HOSTS: "api.example.com,*.cdn.example.com" };
        const denied = await handleProxy(request(`/${TOKEN}/https://other.example/v1`), env, { fetch: mockFetch(() => new Response("ok")) });
        assert.equal(denied.status, 403);
        const allowed = await handleProxy(request(`/${TOKEN}/https://api.example.com/v1`), env, { fetch: mockFetch(() => new Response("ok")) });
        assert.equal(allowed.status, 200);
    });

    it("rejects non-http targets", async () => {
        const response = await handleProxy(request(`/${TOKEN}/file:///etc/passwd`), ENV, { fetch: mockFetch(() => new Response("nope")) });
        assert.equal(response.status, 200);
        const data = await response.json();
        assert.equal(data.app, "infinite-canvas");
    });
});

describe("redirect safety", () => {
    it("strips credentials on cross-origin redirects", async () => {
        const hops = [];
        const response = await handleProxy(
            request(`/${TOKEN}/https://api.example.com/v1/models`, {
                headers: { authorization: "Bearer secret", cookie: "sid=1", "x-api-key": "k", "x-goog-api-key": "g" },
            }),
            ENV,
            {
                fetch: mockFetch((url, init) => {
                    hops.push({
                        url,
                        authorization: init.headers.get("authorization"),
                        cookie: init.headers.get("cookie"),
                        apiKey: init.headers.get("x-api-key"),
                        goog: init.headers.get("x-goog-api-key"),
                    });
                    if (url === "https://api.example.com/v1/models") return new Response(null, { status: 302, headers: { location: "https://other.example.com/next" } });
                    return new Response("ok");
                }),
            },
        );
        assert.equal(response.status, 200);
        assert.equal(hops[0].authorization, "Bearer secret");
        assert.equal(hops[1].url, "https://other.example.com/next");
        assert.equal(hops[1].authorization, null);
        assert.equal(hops[1].cookie, null);
        assert.equal(hops[1].apiKey, null);
        assert.equal(hops[1].goog, null);
    });

    it("refuses HTTPS to HTTP redirect downgrade", async () => {
        const response = await handleProxy(request(`/${TOKEN}/https://api.example.com/v1/models`), ENV, {
            fetch: mockFetch(() => new Response(null, { status: 302, headers: { location: "http://api.example.com/next" } })),
        });
        assert.equal(response.status, 403);
        assertAuthSafe(response);
    });

    it("rewrites only POST to GET on 301/302 and keeps PUT", async () => {
        const methods = [];
        await handleProxy(request(`/${TOKEN}/https://api.example.com/v1/models`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), ENV, {
            fetch: mockFetch((url, init) => {
                methods.push({ url, method: init.method, type: init.headers.get("content-type") });
                if (url.endsWith("/v1/models")) return new Response(null, { status: 302, headers: { location: "https://api.example.com/v1/next" } });
                return new Response("ok");
            }),
        });
        assert.equal(methods[1].method, "GET");
        assert.equal(methods[1].type, null);

        const putMethods = [];
        await handleProxy(request(`/${TOKEN}/https://api.example.com/v1/models`, { method: "PUT", body: "payload" }), ENV, {
            fetch: mockFetch((url, init) => {
                putMethods.push(init.method);
                if (url.endsWith("/v1/models")) return new Response(null, { status: 301, headers: { location: "https://api.example.com/v1/next" } });
                return new Response("ok");
            }),
        });
        assert.deepEqual(putMethods, ["PUT", "PUT"]);
    });

    it("keeps HEAD on 303 and replays a buffered body on 307", async () => {
        const headMethods = [];
        await handleProxy(request(`/${TOKEN}/https://api.example.com/v1/models`, { method: "HEAD" }), ENV, {
            fetch: mockFetch((url, init) => {
                headMethods.push(init.method);
                if (url.endsWith("/v1/models")) return new Response(null, { status: 303, headers: { location: "https://api.example.com/v1/next" } });
                return new Response(null, { status: 200 });
            }),
        });
        assert.deepEqual(headMethods, ["HEAD", "HEAD"]);

        const bodies = [];
        await handleProxy(request(`/${TOKEN}/https://api.example.com/v1/models`, { method: "POST", body: "replay-me" }), ENV, {
            fetch: mockFetch(async (url, init) => {
                bodies.push(init.body ? await new Response(init.body).text() : "");
                if (url.endsWith("/v1/models")) return new Response(null, { status: 307, headers: { location: "https://api.example.com/v1/next" } });
                return new Response("ok");
            }),
        });
        assert.deepEqual(bodies, ["replay-me", "replay-me"]);
    });
});

describe("origin allowlist and HTML sandbox", () => {
    it("rejects disallowed origins when ALLOWED_ORIGINS is set", async () => {
        const env = { ...ENV, ALLOWED_ORIGINS: "https://canvas.openrealm.dev,https://canvas.nachoneko.chat" };
        const denied = await handleProxy(request(`/${TOKEN}/`, { headers: { origin: "https://evil.example" } }), env, { fetch: mockFetch(() => new Response("nope")) });
        assert.equal(denied.status, 403);
        const allowed = await handleProxy(request(`/${TOKEN}/`, { headers: { origin: "https://canvas.openrealm.dev" } }), env, { fetch: mockFetch(() => new Response("nope")) });
        assert.equal(allowed.status, 200);
        assert.equal(allowed.headers.get("access-control-allow-origin"), "https://canvas.openrealm.dev");
    });

    it("adds a sandbox CSP to passthrough HTML", async () => {
        const response = await handleProxy(request(`/${TOKEN}/https://api.example.com/page`), ENV, {
            fetch: mockFetch(() => new Response("<html></html>", { headers: { "content-type": "text/html; charset=utf-8" } })),
        });
        assert.equal(response.headers.get("content-security-policy"), "sandbox; default-src 'none'");
    });
});
