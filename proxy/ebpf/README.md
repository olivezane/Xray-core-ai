# eBPF inbound

Takes the traffic of this host, and of the hosts it is the gateway of, without a TUN interface and without firewall
rules: small programs in the kernel pick the packets, and the kernel's own TCP and UDP deliver them to sockets of Xray.

| | TUN | TPROXY (`dokodemo-door`) | eBPF |
|---|---|---|---|
| TCP is handled by | Xray | the kernel | the kernel |
| Set up by | Xray | you, with iptables or nftables and ip rules | Xray |
| Traffic of this host | yes | with extra rules | yes |
| `splice` to the outbound | no | yes | yes |
| If Xray is killed | the interface goes, traffic is direct | traffic is lost | traffic is direct |

## Requirements

- Linux 5.9 or later, or Android with such a kernel. Other systems have no eBPF, or none that can do this: the inbound
  says so when the config is loaded.
- root, or `CAP_NET_ADMIN`, `CAP_BPF` and `CAP_NET_BIND_SERVICE`, the last to answer UDP from ports like 53 and 443.
  `/proc/sys/net/ipv4/conf/lo` has to be writable if `localInterfaces` is used, which it may not be in a container.
- One eBPF inbound per network namespace. A second one fails to start.

It has been run on Linux 7.3 (x86_64), with both ways to attach to an interface. Older kernels, other architectures and
Android are built but have not been run.

## Configuration

The inbound has no `listen` and `port`. `sniffing` works as with any other. `streamSettings` is not used.

```json
{
  "tag": "ebpf",
  "protocol": "ebpf",
  "settings": {
    "localInterfaces": ["auto"],
    "forwardInterfaces": ["br-lan"],
    "network": "tcp,udp",
    "excludeIP": ["10.0.0.0/8", "192.168.0.0/16", "geoip:cn"],
    "captureDNS": true
  },
  "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
}
```

- `localInterfaces`: takes what this host sends out through these interfaces. `"auto"` stands for the interfaces that
  have a default route, and follows them as they change. Default: `["auto"]`, or nothing if `forwardInterfaces` is set.
- `forwardInterfaces`: takes what other hosts send in through these interfaces to be forwarded: a LAN bridge, `docker0`,
  a WireGuard server. Set both for a gateway that proxies itself as well. The two may share an interface.
- `network`: `"tcp"`, `"udp"`, or both, which is the default.
- `includeIP`, `excludeIP`: the destinations to take and to leave alone, as in the `ip` field of a routing rule. What is
  in both is left alone. `includeIP` is everything by default. `excludeIP` is `10.0.0.0/8`, `100.64.0.0/10`,
  `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16` and `fd00::/8` by default; `[]` is none. What is left alone never
  reaches Xray, so it costs next to nothing, but no routing rule sees it.
- `captureDNS`: takes port 53 even if the address is in `excludeIP`, as when the DNS server is the router. Default: `false`.
- `userLevel`: the policy level. Default: `0`.

Interfaces that do not exist yet are taken once they appear. The addresses of this host, multicast and link-local
addresses are always left alone, so a DNS server on this host itself, such as `127.0.0.53`, is not captured: what
it asks others is.

## What to know

- **Firewall.** Captured packets go through `INPUT`. Those of this host come in on `lo`, which firewalls accept. Those of
  `forwardInterfaces` have to be accepted if the policy is to drop, by their mark:
  `nft add rule inet filter input meta mark 0x2b0e0b1f accept`
- **Servers go on working.** TCP is taken from the first packet of a connection on only. For UDP, who sent the first
  datagram counts: answers to clients elsewhere are not taken, until neither side sent anything for three minutes.
- **Connections from before the start** go on as they were.
- **ICMP** is not taken. `ping` shows the direct path.
- **Traffic of Xray itself is never taken**, whatever part of it sends it. This needs a cgroup v2 hierarchy. Without one,
  only the sockets of outbounds are recognized: do not use `localhost` as a DNS server then. The log warns about it.
- **Everything is undone** when Xray stops. If it is killed, an ip rule (priority 200, mark `0x2b0e0b1f`) and a route
  (table 3775) for packets that no longer exist stay behind until the next start. Two settings of `lo`, `accept_local`
  and `rp_filter`, stay changed as well.

## How it works

```
app on this host ─► tc egress of wan: capture_local ─► ingress of lo ─┐
                                                                      ├─► ip rule on the mark ─► sk_lookup: steer ─► Xray
other host ───────► tc ingress of lan: capture_forward ───────────────┘
```

1. `capture_local` or `capture_forward` decides about the packet and marks it. `capture_local` moves it to the ingress
   of `lo` too, as if it had just come in.
2. An ip rule sends what has the mark to a table where every address is of this host, so the kernel delivers it.
3. `steer` runs when the kernel looks for a socket and finds no connection. It hands what is for an address of another
   host to the listening sockets of Xray, which are transparent: they answer from any address.

No address is rewritten, so there is nothing to translate back, apps see the addresses they expect, and the process that
made a connection can be found for routing. Whether a TCP segment belongs to a captured connection is asked of the
socket table of the kernel, not of a table that could overflow. Fragments follow the first one.

Programs are attached with TCX, or on kernels before 6.6 as filters of a `clsact` qdisc.

## Development

The programs are in [bpf/capture.c](bpf/capture.c). The compiled objects are checked in, so that building Xray takes
nothing but Go. After a change run `go generate ./proxy/ebpf`, with clang and the headers of libbpf installed.

The tests set up network namespaces and need root:

```
go test -c -o ebpf.test ./proxy/ebpf && sudo ./ebpf.test -test.v
```
