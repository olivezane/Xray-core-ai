# 与上游 XTLS/Xray-core 的差异

本仓库是 XTLS/Xray-core 的下游分支。协议、线路格式、分享链接与上游完全一致，
可以和上游节点互通；差别只有五处：**部分配置块被合并/搬家**、**protobuf 不再是配置格式**、
**新增 `xray lookup` 命令**、**新增 `tailscale` 出站与 DNS**、**若干行为修复**。升级前只需改配置。

## 1. 破坏性配置变更（必须迁移）

| 旧写法 | 现状 | 新写法 |
|---|---|---|
| `"stats": {}` | 删除 | 不需要：有 `api` 块就自动统计 |
| `"metrics": {...}` | 删除 | 端口并入 `api.listen`，同端口提供 gRPC 与 `/debug/vars`、`/debug/pprof` |
| `"observatory": {...}` | 删除 | `api.observatory` |
| `"burstObservatory": {...}` | 删除 | `api.burstObservatory` |
| 顶层 `"fakeDns": {...}` | 删除 | `dns.fakeDns` |
| `"reverse": {...}` | 启动报错（与上游一致） | 用 VLESS Reverse Proxy |

**注意**：`stats` / `metrics` / `observatory` / `burstObservatory` / `fakeDns` 这几块现在
只打一行 warning 然后忽略，不会让启动失败。迁移前它们等于静默失效——fake DNS 失效会导致
域名被真实解析、分流规则按真实 IP 命中。

`api` 块本身也放宽了：`tag` 和 `listen` 至少填一个（以前必须填 `tag`）。
`listen` 仍支持 `127.0.0.1:10085`、`/path/to.sock`、`@abstract`。
`services` 里的 `StatsService` 可以不写，写了也不重复。

迁移示例：

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:10085",
    "services": ["HandlerService", "LoggerService", "RoutingService"],
    "observatory": { "subjectSelector": ["proxy"], "probeUrl": "https://www.google.com/generate_204" },
    "burstObservatory": { "subjectSelector": ["proxy"], "pingConfig": { "destination": "https://www.google.com/generate_204" } }
  },
  "dns": {
    "servers": ["fakedns", "1.1.1.1"],
    "fakeDns": {
      "pools": [
        { "ipPool": "198.18.0.0/15", "poolSize": 32768 },
        { "ipPool": "fc00::/18", "poolSize": 32768 }
      ]
    }
  }
}
```

`/debug/vars` 与 pprof 与 gRPC 共用同一个端口：HTTP/1.1 走调试端点，
`Content-Type: application/grpc` 的 HTTP/2 请求走 gRPC，控制端不用改。

同一个端口上还有一套 **HTTP + JSON 控制 API**（新增，不影响 gRPC）：实时连接列表与断开、
实时流量与日志流（NDJSON 或 WebSocket）、出站测速、负载均衡器钉住、按配置文件写法
增删出站/入站/规则/用户、`/route` 查分流。`api` 块新增 `secret`、`allowOrigins`、`ui`
三个可选字段。浏览器打开 API 地址就是**内置的网页面板**（编译进二进制，`"ui": "off"` 可关）。
详见 [http-api.md](http-api.md)。

## 2. protobuf 不再是配置格式（必须迁移）

配置模型现在是普通的 Go 结构体，protobuf 只保留在 API 边界——它是值跨 gRPC 时的形状，
不是配置文件的形状。因此：

| 旧用法 | 现状 |
|---|---|
| `xray run -c config.pb` | 报错 `protobuf is not a configuration format` |
| `-format=protobuf` | 同上 |
| `xray convert pb` | 保留命令，只回同一句话 |

JSON / YAML / TOML 配置写法一个字段都没变，只改扩展名即可。手上有 `.pb` 配置的话，
**用升级前的二进制**把它导成 JSON：

```bash
xray run -dump -c config.pb > config.json
```
**API 客户端也要跟着改**：设置现在按"类型自己声明的名字 + JSON"跨 gRPC，不再是 protobuf。
用上游 `.proto` 生成的老客户端（面板、脚本、旧版 `xray api`）调用 `AddUser` / `AddInbound` /
`AddOutbound` 会收到 `setting <name> is not readable: settings cross the API as JSON now` 的报错——
这不是 bug，是这条设计变更的另一半。换成仓库自带的 `xray api`，或按同样的"名字 + JSON"
构造 `TypedMessage` 即可；协议、线路格式、分享链接与上游仍然完全一致。


得到的 `config.json` 新版可以直接读。

## 3. 新增命令：`xray lookup`

不启动任何入站，只回答"这个域名/IP 会走哪条规则、哪个出站、哪个 DNS"。

```bash
xray lookup -c config.json example.com
xray lookup -c config.json -port 80 1.1.1.1
xray lookup -c config.json -network udp example.com:53
xray lookup -c config.json -inbound socks -protocol http example.com
xray lookup -c config.json -resolve example.com        # 顺带真的查一次 DNS
xray lookup -c config.json -json -f domains.txt        # 一行一个结果，便于脚本
```

输出包含：命中规则编号与条件、balancer 与其成员、出站（含 "tag 不存在 = 连接被关闭"、
"没匹配则走默认出站"）、freedom firewall 的最终判决、DNS 命中规则与查询顺序、
静态 hosts 覆盖，以及 `note:` 提示（哪些规则 lookup 没法模拟：process / localOS /
sourcePort / localPort / vlessRoute；routing.script 或 dns.script 存在时结果可能不适用；
入站嗅探会在路由前改写目标）。

与真实运行一致的部分：配置加载方式（`-c` / `-confdir` / `-format` 照旧）、
规则求值、balancer 选择、freedom 隐式 firewall。`-json` 模式把日志赶到 stderr，
stdout 只有 JSON。

## 4. 新增出站：`tailscale`

在 Xray 进程里跑一个 Tailscale 节点（tsnet），把路由到这个出站的连接经 tailnet 送出去。
节点用自己的用户态协议栈和状态目录，**不建 TUN、不改系统路由**，所以能和本机装的
Tailscale 客户端、以及 Xray 自己的 TUN 入站同时使用；它在 tailnet 里是一台独立的设备。

```json
{
  "outbounds": [
    {
      "protocol": "tailscale",
      "tag": "tailnet",
      "settings": {
        "hostname": "xray",                      // 在 tailnet 里显示的设备名，默认 xray
        "authKey": "tskey-auth-...",             // 首次注册用；注册后身份存在 stateDir，可删掉
        "controlUrl": "https://headscale.example.com", // 自建控制服务器，留空为官方
        "stateDir": "/var/lib/xray/tailscale",   // 留空为 <用户配置目录>/xray/tailscale/<hostname>
        "ephemeral": false,                      // 临时节点，下线后自动从 tailnet 移除
        "exitNode": "",                          // 出口节点的 IP 或 MagicDNS 名
        "exitNodeAllowLanAccess": false,         // 用出口节点时局域网是否直连
        "acceptRoutes": false,                   // 接受其它节点宣告的子网路由
        "advertiseTags": ["tag:xray"],           // 申请的 ACL tag
        "port": 0                                // WireGuard UDP 端口，0 为自动
      }
    }
  ],
  "routing": {
    "rules": [
      { "ip": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"], "outboundTag": "tailnet" },
      { "domain": ["domain:ts.net"], "outboundTag": "tailnet" }
    ]
  }
}
```

- 没有 `authKey` 又没注册过时，日志会以 warning 级别每隔几秒打印一个登录 URL，
  浏览器打开授权即可；登录前到达的连接最多等 30 秒。
- 支持 TCP 和 UDP；目标可以是 tailnet IP、子网路由里的地址，或 MagicDNS 名
  （`peer`、`peer.xxx.ts.net`，由节点自己解析）。
- 不在 tailnet 路由里的目标：设了 `exitNode` 走出口节点；**没设则由本机直接连出去**，
  不经过 Xray 的 `sockopt`。所以路由规则只把 tailnet 的地址和域名指到这个出站。
- 每个 `tailscale` 出站需要独立的 `stateDir`；多个出站共用会互相覆盖身份。
- `exitNode`、`acceptRoutes`、`exitNodeAllowLanAccess` 每次启动都会按配置重设，
  从配置里删掉就是关闭，不会沿用上次保存的状态。
- 节点的日志不会上传到 log.tailscale.com（整个进程内关闭）。
- 出站的 `Start` 现在会被调用：出站代理实现 `common.Runnable` 时，Xray 启动时就运行它，
  和入站一致。`tailscale` 靠这个在启动时就入网，而不是等第一条连接。

**Tailscale DNS**：DNS 服务器地址写 `tailscale://<出站 tag>`，就由那个 `tailscale` 出站的节点来解析，
结果和装了 Tailscale 的设备上 100.100.100.100 给的一样：MagicDNS 名字、后台配置的 Split DNS
和 tailnet 下发的全局 DNS 都能查。

```json
{
  "dns": {
    "servers": [
      { "address": "tailscale://tailnet", "domains": ["domain:ts.net"], "skipFallback": true },
      "1.1.1.1"
    ]
  }
}
```

- **什么时候需要**：TUN 模式下系统 DNS 被 Xray 接管、又没用 fakedns 时，应用查 `nas.xxx.ts.net`
  会落到 Xray 的 DNS 模块；不配这一条，公网 DNS 会回答"不存在"，连接根本发不起来。
  路由用了 `IPIfNonMatch` 等需要 Xray 自己解析域名的策略时也一样。
  用 socks/http 入站，或 TUN + fakedns 时连接带着域名到达出站，由节点自己解析，不配也能用。
- `domains` 写 tailnet 的域名（`domain:ts.net`，自建 Headscale 写它的 base domain；
  Split DNS 的域名也加进来）。查不到的名字返回错误，按 Xray 的规则回退到下一个服务器；
  加 `skipFallback` 则这些域名只问 tailnet。
- 只解析 A / AAAA。结果不进 Xray 的 DNS 缓存，节点自己跟着 tailnet 的变化更新。
- tag 写错、或指向的不是 `tailscale` 出站，`xray run -test` 就会报错。
- 节点还没入网时，查询会等到它入网，最长到 DNS 服务器的超时（默认 4 秒）。

## 5. TUN（仅 Android 行为变化）

- 没设 `xray.tun.fd` 时**自己创建设备**（`/dev/tun`，退回 `/dev/net/tun`），
  并设置 MTU、地址、link up、路由、ip rule；关闭时反向清理。
  以前这种情况会把 fd=0（stdin）当 TUN 用，等于不可用。
- 设了 `xray.tun.fd` 时行为照旧，但启动时校验：设备必须是 `IFF_NO_PI` 且不带
  `IFF_VNET_HDR`，否则立即报错（以前是静默收不到包）。
- 出站接口绑定会在默认路由被系统切换后自动重绑（换网、切换 Wi-Fi/蜂窝），
  解析不到时每秒重查一次；TUN 关闭后不再拦截进程内其它出站拨号。
- Windows / Darwin / FreeBSD / Linux 的 TUN 实现无变化。

## 6. DNS

**新增 DNS over TLS**：

```json
{ "address": "tls://1.1.1.1" }          // 走当前出站/路由
{ "address": "tls+local://8.8.8.8" }    // 直连，绕过路由
```

默认端口 853，SNI 取 URL 主机名（IP 字面量不发 SNI，改验证 IP SAN）。这类服务器在
路由规则里算 `tls` 而不是 `dns`，写 `"protocol": ["dns"]` 不会误伤它。

**fakeDNS 修正**：

- 域名按大小写不敏感归一（RFC 4343），`Example.COM` 与 `example.com` 拿同一个假 IP。
- 不再分配池内前 4 个地址和最后一个地址（网络地址 / 广播地址），
  TUN 自身地址、TUN 的 DNS 地址通常正落在池首，以前会发出连不通的假 IP。
- 池太小（掩码位数剩余 < 3）、`poolSize` 大于池容量时直接启动报错，不再跑起来才死循环。
- fake DNS 池里包含 TUN 网关或 TUN 的 DNS 地址时启动报错，提示改池或改网关。
- TUN 没配 IPv6 网关时不发 AAAA 假 IP（发了也没路由）。
- 只启用了一个地址族却没给该族 pool 时，返回空答案而**不再回落到真实解析**——
  以前会静默绕过 fake IP 分流。

**抗污染/规范加固（无配置变化）**：DNS 应答必须匹配请求的 ID、问题名、类型、class、
opcode，否则丢弃；DoH 不跟随重定向（RFC 8484）；DoH 按 `Age` 头扣减 TTL；
DoQ 按声明的长度读取应答，解析失败不再把半截数据当结果。日志里 DNS 决策的
域名/IP 规则改成可直接粘回配置的格式（`domain:xxx`、`geoip:cn`、`!ip:...`）。

## 7. 嗅探

- 新增 **DNS**、**STUN** 识别。它们只用于路由匹配，不能写进 `destOverride`
  （`destOverride` 仍只接受 `http` / `tls` / `quic` / `fakedns`）。
  典型用法，拦掉内网 DNS 泄漏：
  ```json
  { "type": "field", "protocol": ["dns"], "outboundTag": "block" }
  ```
- HTTP 嗅探：支持 `PATCH` / `TRACE`；按 RFC 9112 从 absolute-form 目标或 `CONNECT`
  目标取 authority，且 scheme 必须是合法 URI scheme——路径里带
  `/r?u=http://other.com/` 不再能劫持目标；`\r\n\r\n` 结束头部时不再把手
  读进请求体。

## 8. 传输与性能

- VLESS / VMess 入站**先把响应头 flush 出去**，再等下行数据。客户端"等头再发 body"时
  不会互等。
- 同一批 UDP 帧合并进一个 buffer 再加密（VLESS 多长度帧、XUDP 各一处），
  少发一批 TLS record（每条 29 字节 + 一次系统调用）。不跨 WriteMultiBuffer 调用攒帧。
- XTLS Vision 的写路径加锁，mux 多会话并发写不再互相破坏 state；
  `IsCompleteRecord` 支持一条 TLS 记录跨多个 buffer（以前直接判 false，失去 splice）；
  寻找 TLS 记录头改用反向扫描，大 buffer 上快约 4 倍。
- ECH / DoH 的 `X-Padding` 自适应：对方 `SETTINGS_MAX_HEADER_LIST_SIZE` 太小时自动
  去掉 padding 重试一次；整次查询共用 30 秒总超时（不退化成两次 30 秒）。
- HTTPUpgrade 按 token 解析 `Connection` / `Upgrade`（`keep-alive, Upgrade` 现在能识别）。
- SOCKS5 客户端校验应答版本字节；SOCKS4 的 user id / 域名字符串上限显式化为
  `buf.Size-1`（行为不变，只是不再随缓冲区大小漂移）。
- TLS 客户端每次拨号不再重建根证书池和密码套件表：带自签 CA（`usage: verify`）的配置，
  每次拨号的准备开销从约 31 µs / 42 KB / 209 次分配降到约 0.5 µs / 0.7 KB / 8 次；
  证书文件热重载后照旧换上新池。
- `masterKeyLog` 每个文件只打开一次并共享（以前客户端每条连接泄漏一个文件句柄）；
  文件打不开时 REALITY 不再因为写入 nil 文件而握手失败，只打一条 error 日志。
- 证书签发（`usage: issue`）：同一域名的并发握手只签一张证书，已签发的直接读锁命中，
  不再等别的域名签发；不再使用已弃用的 `NameToCertificate`。OCSP 装订/热重载换证书时
  生成新对象再原子替换，不再改动握手中正在使用的证书（修复数据竞争）。
- 统计：已存在的用户流量计数器/在线表改为读锁查找，高并发建连不再排队在同一把互斥锁上。
- REALITY 入站启动后会把目标探测结果打进日志：探测中/失败/收集不到 post-handshake
  记录都会明确 warning，不再像上游那样静默退回普通 Go TLS 行为。

## 9. 构建与发布

- **把 Xray 当库嵌入的代码要跟着改**（配置与线路格式不受影响）：
  - `core.RequireFeatures` / `core.OptionalFeatures`（按回调参数类型反射注入、依赖没到就挂起等待）
    已删除。改用 `core.Feature[T](v)` / `core.RequireFeature[T](v)` 直接取，例如
    `core.RequireFeature[routing.Dispatcher](core.MustFromContext(ctx))`。
    `core.New` 现在是三步直线：先按配置建出全部 app，再对实现了 `core.Wirer` 的 feature
    逐个调用 `Wire(v)` 取依赖，最后加入站/出站。依赖缺失会在启动时直接报错并给出类型名，
    不再静默留下 nil（以前 observatory 在 dispatcher 之前创建就会拿到 nil）。
  - `v.GetFeature(policy.ManagerType()).(policy.Manager)` 这类写法统一换成
    `core.MustFeature[policy.Manager](v)`（必有的 feature，缺失时 panic 并给出类型名）或
    `core.Feature[T](v)`（可选的，多返回一个 bool）。实例的连接表用 `core.Connections(v)` 取。
    `reverse.NewPublicEndpoint` 的第二个参数从 `features.Feature` 改为 `extension.Observatory`。
  - `internet.InitSystemDialer` 已删除。拨号时按 `domainStrategy` 解析域名、走 `dialerProxy`，
    用的是连接所属实例的 DNS 和出站管理器（随 ctx 传递），不再是进程级全局变量。以前同一进程里
    有多个实例时（测试，或热重载时新实例创建失败）会用到别的实例的。`internet.LookupForIP` 和
    `freedom.NewPacketWriter` 因此多了一个 `ctx` 参数。
  - `transport/pipe` 移到 `common/pipe`。
  - XUDP 的过期清理不再在包加载时起定时器，改为有 XUDP 流时才启动、流清空后自行停止。
  - 传输层与 header 列表不再靠 `init()` 安装：`main/distro/all.Wire()` 会调用
    `transports.Install()` / `headers.Install()`；不走 `Wire()` 的测试或嵌入代码需要自己调用。
- CI 上传的构建产物名带 7 位短 commit（`Xray-linux-64-1f4c389`），目录里能直接区分
  是哪次提交构建的。
- `go.mod` 比上游多一个运行时依赖 `maragu.dev/gomponents`（内置面板的 HTML 渲染，纯 Go、
  无传递依赖）；新增的 `go.uber.org/goleak` 只在测试里用。
- `tailscale` 出站引入了 `tailscale.com`，连带把 `gvisor.dev/gvisor`、
  `golang.zx2c4.com/wireguard`、`golang.org/x/exp` 升到它要求的版本，`go` 指令升到 1.27.4。
  `-s -w` 构建的二进制大约多 16 MB。
- 现场排查可以设 `XRAY_PROFILE=1`（或规范化后的 `xray.profile`）启动，会在
  `127.0.0.1:6060` 上开 `/debug/pprof/`；不设只走普通启动路径，行为与上游一致。

## 10. 升级步骤

1. 按第 1 节把 `stats` / `metrics` / `observatory` / `fakeDns` 迁进 `api` 与 `dns`；
   有 `.pb` 配置的按第 2 节先导成 JSON。
2. `xray run -test -c config.json` 看有没有那几行 removal warning。
3. `xray lookup -c config.json <常用域名>` 对比迁移前后的出站是否符合预期。
4. 换二进制。
