# HTTP API

`api` 块的端口上除了 gRPC 和 `/debug/*`，还有一套 HTTP + JSON 的控制 API，
以及一个内置的网页面板。不需要生成客户端、不需要 `.proto`，`curl` 或浏览器就能用。

```json
{
  "api": {
    "listen": "127.0.0.1:10085",
    "secret": "change-me"
  }
}
```

| 字段 | 作用 |
|---|---|
| `secret` | 设置后每个请求都要带 `Authorization: Bearer <secret>`，浏览器 WebSocket 等加不了头的场合用 `?token=<secret>`。同时保护 `/debug/*`；gRPC 不受影响 |
| `allowOrigins` | 允许从浏览器跨域调用的来源，`"*"` 为全部。**不填时：有 secret 则允许任意来源，没有 secret 则一律不允许**——防止任意网页借你的浏览器操作一个没设密码的本地 API。不被允许的来源发来的修改请求（POST/PUT/DELETE…）直接 403，哪怕它用的是浏览器不做预检的 `text/plain` |
| `ui` | 不填：`/ui/` 提供内置面板。填一个目录：改为提供该目录里的静态文件（自己的面板）。填 `"off"`：不提供面板。内置面板自己要求输入 secret；目录里的静态文件不需要 secret 即可读取 |

`listen` 不是回环地址又没设 `secret` 时，启动日志会打一条 warning。

## 面板

浏览器打开 API 地址（如 `http://127.0.0.1:10085`）会自动跳到 `/ui/`。面板编译进二进制，
不联网、不加载任何第三方资源，只用这套 API：

- **概览**：实时上下行速度与累计、连接数、内存；近两分钟流量曲线（可切换成表格）；各出站的连接与速度。
- **连接**：实时连接表，显示每条连接命中的规则和出站、速度、时长；筛选、排序、暂停、单条或批量断开。
- **出站**：健康状态（配了 observatory 时）、单个或全部测速、查看详情、按配置写法新增、删除。
- **路由**：输入目标查"会走哪条规则、哪个出站"；按实例的 DNS 配置做一次解析；负载均衡器成员测速与钉住；规则列表、追加、删除。
- **入站**：入站列表与新增、删除；用户列表（含在线 IP）、新增用户、断开其连接、移除。
- **日志**：实时日志，按级别和关键字筛选，可暂停、清屏。

界面中文/英文、主题（默认跟随系统的浅色/深色，另有几套 daisyUI 主题）在右上角切换。

面板在服务端渲染（Go 的 [gomponents](https://maragu.dev/gomponents)），样式是
[daisyUI](https://daisyui.com)，页面靠 [htmx](https://htmx.org) 局部刷新；它在进程内调用这套 API，
所以能看到、能做的和 API 完全一致。设了 `secret` 时面板先要求输入一次，之后用一个 HttpOnly、
SameSite=Strict 的会话 cookie（由 secret 派生，不含 secret 本身；它只能打开面板，不能调 API），
"退出"即清除。修改操作只接受面板自己页面发出的请求——同一台机器上其他端口的网页也不行。
响应头带严格的 Content-Security-Policy（只允许本站脚本和样式），页面不执行任何内联脚本。

样式表 `app/commander/rest/dashboard/assets/app.css` 是生成的，改了页面里的 class 之后按
`app/commander/rest/dashboard/style/input.css` 开头的说明重新生成。

## 约定

- 资源都是普通的 `GET`，返回 JSON。`GET /` 列出全部路由。
- **用配置文件的写法提交配置**：新增出站、入站、规则、用户时，请求体就是它在
  `config.json` 里的样子，不是另一套 schema。
- 实时资源（`/traffic`、`/memory`、`/connections`、`/logs`）默认返回一份快照；
  加 `?watch` 变成流（每行一个 JSON，`application/x-ndjson`），或者直接以
  WebSocket 打开（每条消息一个 JSON）。`?interval=<毫秒>` 调节频率，默认 1000，最小 100。
- 出错时返回合适的状态码和 `{"error": "人读的说明", "code": "机器判断用的代码"}`。
  常见：`401 unauthorized`、`404 not_found`、`409 exists`、`400 bad_config`。

## 一览

| 路由 | 说明 |
|---|---|
| `GET /version` | 版本、Go 版本、平台、启动时间、uptime |
| `GET /memory` | 堆、向 OS 申请的内存、goroutine 数、GC 次数 |
| `GET /traffic` | 当前每秒上下行、累计上下行、连接数 |
| `GET /connections` | 正在承载的连接；可按 `?inbound` `?outbound` `?user` `?network` `?host` 过滤 |
| `DELETE /connections` | 关闭全部连接，或按同样的过滤条件关闭一部分，返回 `{"closed": n}` |
| `DELETE /connections/{id}` | 关闭一条连接 |
| `GET /logs` | 最近 500 行日志；`?watch` 实时跟随；`?level=error\|warning\|info\|debug` |
| `GET /inbounds` | 入站列表：协议、监听地址与端口、用户数、连接数 |
| `POST /inbounds` | 新增入站：一个、一组，或 `{"inbounds": [...]}` |
| `GET /inbounds/{tag}` | 单个入站，含完整设置 |
| `PUT /inbounds/{tag}` | 替换入站；新的起不来时恢复旧的 |
| `DELETE /inbounds/{tag}` | 删除入站 |
| `GET /inbounds/{tag}/users` | 用户列表 |
| `POST /inbounds/{tag}/users` | 新增用户：`clients` 里的一项或一组 |
| `GET /inbounds/{tag}/users/{email}` | 单个用户 |
| `DELETE /inbounds/{tag}/users/{email}` | 删除用户并立即断开其连接 |
| `GET /outbounds` | 出站列表：协议、是否默认、健康状态（有 observatory 时）、连接数 |
| `POST /outbounds` | 新增出站：一个、一组，或 `{"outbounds": [...]}` |
| `GET /outbounds/{tag}` | 单个出站，含完整设置 |
| `PUT /outbounds/{tag}` | 替换出站；新的起不来时恢复旧的 |
| `DELETE /outbounds/{tag}` | 删除出站 |
| `GET /outbounds/{tag}/delay` | 经该出站请求 `?url`（默认 generate_204），返回毫秒；`?timeout=<毫秒>` 默认 5000 |
| `GET /balancers` | 负载均衡器：策略、选择器、当前成员、策略偏好的成员、fallback、钉住的出站 |
| `GET /balancers/{tag}` | 单个负载均衡器 |
| `PUT /balancers/{tag}/override` | 钉住到某个出站：`{"outbound": "tag"}` |
| `DELETE /balancers/{tag}/override` | 取消钉住，交还给策略 |
| `GET /balancers/{tag}/delay` | 并发测所有成员的延迟 |
| `GET /rules` | 路由规则，按匹配顺序；`match` 是可以贴回配置的写法 |
| `POST /rules` | 追加规则：一条、一组，或 `{"rules": [...], "balancers": [...]}` |
| `PUT /rules` | 用提交的规则与负载均衡器整体替换 |
| `DELETE /rules/{ruleTag}` | 删除规则 |
| `GET /route` | 不发连接，回答"这个目标会走哪"：`?target=host[:port]`，可选 `?network` `?inbound` `?source` `?user` `?protocol` |
| `GET /dns` | 按实例的 DNS 配置解析 `?name`，`?type=A\|AAAA`，附带命中的 hosts、DNS 规则和服务器顺序 |
| `GET /stats` | 流量计数器，按 inbound / outbound / user 分组 |
| `POST /stats/reset` | 清零所有计数器，返回清零前的值 |
| `GET /stats/online` | 每个用户在线的 IP（需要策略里开 `statsUserOnline`） |

## 例子

```bash
export API=http://127.0.0.1:10085 AUTH="Authorization: Bearer change-me"

# 现在有哪些连接，哪条规则把它们送去了哪
curl -H "$AUTH" $API/connections

# 实时流量，一秒一行
curl -N -H "$AUTH" "$API/traffic?watch"

# 断开某个用户的全部连接
curl -X DELETE -H "$AUTH" "$API/connections?user=alice@example.com"

# 加一个出站——就是 config.json 里的那段
curl -H "$AUTH" -X POST $API/outbounds -d '{
  "tag": "hk", "protocol": "vless",
  "settings": {"address": "hk.example.com", "port": 443, "id": "…", "encryption": "none"},
  "streamSettings": {"security": "tls"}
}'

# 测一下它
curl -H "$AUTH" "$API/outbounds/hk/delay?timeout=3000"

# 让负载均衡器先固定走它
curl -H "$AUTH" -X PUT $API/balancers/auto/override -d '{"outbound": "hk"}'

# 给 VLESS 入站加用户——就是 clients 里的一项
curl -H "$AUTH" -X POST $API/inbounds/vless-in/users -d '{"id": "…", "email": "bob@example.com"}'

# 这个域名会怎么走
curl -H "$AUTH" "$API/route?target=www.example.com:443"
```

## 连接对象

```json
{
  "id": 42,
  "start": "2026-12-08T09:30:00Z",
  "network": "tcp",
  "inbound": "socks-in",
  "source": "127.0.0.1:51234",
  "user": "alice@example.com",
  "target": "93.184.215.14:443",
  "host": "www.example.com:443",
  "protocol": "tls",
  "outbound": "hk",
  "balancer": "auto",
  "rule": "proxy-rule",
  "ruleIndex": 3,
  "upload": 1532,
  "download": 48211
}
```

`target` 是客户端请求的目标，`host` 是最好读的形式（有嗅探到的域名就用域名）。
`ruleIndex` 为 -1 表示没有规则命中、走了默认出站。一条复用（mux）连接里的每个子流
各算一条连接。

## 注意

- 连接表只在配置了 `api` 时开启；没有 `api` 块的实例不做这部分计数。
- 日志流看不到低于配置 `loglevel` 的内容——那些日志根本没有产生。
- `PUT /inbounds/{tag}` 是删了重建：运行时通过 API 加进去的用户随旧入站一起消失。
- 运行时的增删改都不写回配置文件，重启后以配置文件为准。
- `GET /route` 不触发规则上的 webhook；负载均衡器仍然会做一次选择（与真实请求一致）。
