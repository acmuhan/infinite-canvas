# Infinite Canvas CORS proxy (Cloudflare Workers)

把本地 `@basketikun/canvas-proxy` 的转发规则搬到 Cloudflare Workers，供部署在公网的网页版（例如 `https://canvas.openrealm.dev`）通过「配置 → 本地代理」使用。Worker 需要访问令牌，并拒绝内网、回环和云 metadata 地址，因此不能当作开放代理。

Cloudflare Workers port of the local CORS forwarder. Use it from the hosted web app by pasting the Worker URL (including the token path) into **配置 → 本地代理**. A secret token is required; private, loopback, link-local, and metadata targets are blocked.

原作者品牌与本地代理包名保持不变。连通性检测仍返回网页已识别的 `app` / `proxy` / `version` 字段，因此无需改前端。

## 部署 / Deploy

需要 Node.js **>= 22.19**（当前 Wrangler 的 engines 要求）和已登录的 Wrangler。免费套餐即可：无 KV / D1 等绑定，请求体和 SSE 响应按流透传。

```bash
cd apps/proxy-worker
pnpm install
# 生成足够长的随机令牌，不要写进仓库。
# 若账号里还没有名为 infinite-canvas-proxy 的 Worker，第一次 secret put 会创建它。
pnpm exec wrangler secret put PROXY_TOKEN
pnpm exec wrangler deploy
```

建议同时限制来源和目标主机，写进 `wrangler.jsonc` 的 `vars` 后重新 deploy：

```jsonc
"vars": {
  "ALLOWED_HOSTS": "api.openai.com,*.openai.com",
  "ALLOWED_ORIGINS": "https://canvas.openrealm.dev,https://canvas.nachoneko.chat"
}
```

- `ALLOWED_HOSTS`：逗号分隔主机名，支持 `*.example.com`。留空则允许任意公网 http/https 主机。
- `ALLOWED_ORIGINS`：逗号分隔浏览器 Origin。设置后，缺少或不在列表中的 `Origin` 会被拒绝。网页跨域请求会带 Origin；`curl` 默认不带。

Rate Limiting binding 未接入：官方文档未确认 Workers Free 可用，且本 Worker 按无绑定部署。

本地调试：

```bash
cp .dev.vars.example .dev.vars   # 填入 PROXY_TOKEN
pnpm exec wrangler dev
```

## 填进网页 / App setup

部署后会得到类似 `https://infinite-canvas-proxy.<account>.workers.dev` 的地址。把**带令牌路径**的地址填进「配置 → 本地代理」并打开开关：

```
https://infinite-canvas-proxy.<account>.workers.dev/<PROXY_TOKEN>
```

网页会请求：

- 连通性：`GET <代理地址>/`
- 普通转发：`<代理地址>/https://api.example.com/v1/models`
- 同步：`<代理地址>/_sync/<encodeURIComponent(完整目标地址)>`

因此实际 URL 形如 `https://…workers.dev/<PROXY_TOKEN>/https://api.example.com/v1/models`。令牌请使用 URL 安全字符（字母、数字、`-`、`_`）。不要把该地址发给他人。

无法改路径时，也可以对 Worker 根地址发请求，并带上请求头 `X-Canvas-Proxy-Token: <PROXY_TOKEN>`。浏览器预检不会带上该自定义头，Worker 对带 `Access-Control-Request-Method` 的 OPTIONS 直接应答。当前网页不会发送该头，所以默认请用路径令牌。

Paste `https://<worker-host>/<PROXY_TOKEN>` into **配置 → 本地代理**. The existing client already prefixes that base URL, so no web-app change is required.

## 行为 / Behavior

与 `apps/proxy/index.js` 对齐：

- `/<完整目标 URL>`：转发方法、请求头（去掉逐跳头）和请求体；返回状态码、响应头、响应体，并加上宽松 CORS。SSE 按块透传。
- `/`：返回版本信息，供「测试连接」使用。
- `/_sync/<encodeURIComponent(target)>`：去掉 Cookie、工作区口令和代理认证头，不向上游回传 `Set-Cookie`，遇到跳转即停止，响应带 `x-canvas-sync-proxy: 1`。带 `Access-Control-Request-Method` 的预检由 Worker 直接应答，其余 `OPTIONS` 转发给上游。

额外限制：

- 必须提供 `PROXY_TOKEN`（路径第一段或 `X-Canvas-Proxy-Token`）。
- 只允许 `http`/`https`；阻止私网、回环、链路本地、非全球单播 IPv6、metadata、以及 Worker 自身主机。
- 跨域跳转会去掉 Authorization、Cookie 和 API key 类请求头；拒绝 HTTPS→HTTP 降级。
- 不记录请求体或密钥。Traces 已关闭，invocation logs 已关闭，避免路径令牌进入追踪。请仍把带令牌的 URL 当作密钥保管。

## 测试 / Tests

```bash
cd apps/proxy-worker
pnpm test
```
