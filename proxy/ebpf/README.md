# eBPF inbound

Takes the traffic of this host, and of the hosts it is the gateway of, without a TUN interface and without firewall
rules of yours: small programs in the kernel pick the packets, and the kernel's own TCP and UDP deliver them to sockets
of Xray.

| | TUN | TPROXY (`dokodemo-door`) | eBPF |
|---|---|---|---|
| TCP is handled by | Xray | the kernel | the kernel |
| Set up by | Xray | you, with iptables or nftables and ip rules | Xray |
| Traffic of this host | yes | with extra rules | yes |
| `splice` to the outbound | no | yes | yes |
| If Xray is killed | the interface goes, traffic is direct | traffic is lost | traffic is direct |

## Requirements

- Linux 4.14 or later, or Android with such a kernel. Other systems have no eBPF, or none that can do this: the inbound
  says so when the config is loaded. Newer kernels need less from elsewhere, see [Older kernels](#older-kernels).
- before Linux 5.9, `iptables` and its TPROXY target (kernel module `xt_TPROXY`, on OpenWrt `iptables-mod-tproxy`), and
  `ip6tables` for IPv6.
- root, or from Linux 5.9 on `CAP_NET_ADMIN`, `CAP_BPF` and `CAP_NET_BIND_SERVICE`, the last to answer UDP from ports like
  53 and 443. With `CAP_NET_RAW`, apps also learn [when their UDP is blocked](#what-to-know).
  `/proc/sys/net/ipv4/conf/lo` has to be writable if `localInterfaces` is used, which it may not be in a container.
- One eBPF inbound per network namespace. A second one fails to start.

The tests pass on x86_64 with Linux 7.4.0. An earlier state of the inbound, whose programs in the kernel differ a little,
passed them with 4.14.200, 4.19.316, 5.4.293, 5.8.18, 5.10.262 and 6.1.195. For Android, see [below](#android).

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
- `hotspot`: `true` takes what the devices send that this host shares its network with, without naming an interface. It
  follows as the hotspot is turned on and off. With `false`, the default, they are left alone, unless `forwardInterfaces`
  has their interface. It does not change the default of `localInterfaces`. What counts as a hotspot:
  - on Android, everything that it shares its network by: Wi-Fi, USB, Bluetooth and Ethernet, see [there](#android);
  - on Linux, Wi-Fi interfaces that are an access point, or the bridge that such a one is part of, with all that is
    connected to it. For others, as when the network is shared by cable, use `forwardInterfaces`.
- `network`: `"tcp"`, `"udp"`, or both, which is the default.
- `includeIP`, `excludeIP`: the destinations to take and to leave alone, as in the `ip` field of a routing rule. What is
  in both is left alone. `includeIP` is everything by default. `excludeIP` is `10.0.0.0/8`, `100.64.0.0/10`,
  `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16` and `fd00::/8` by default; `[]` is none. What is left alone never
  reaches Xray, so it costs next to nothing, but no routing rule sees it.
- `includePort`, `excludePort`: the same for destination ports, as in `"80,443,8000-9000"`. BitTorrent, say, can be left to
  the kernel altogether.
- `includeUser`, `excludeUser`: the apps on this host to take and to leave alone, by the user they run as: a name, an ID,
  or a range of IDs like `"1000-1999"`. What is in both is left alone. Default: everyone.
- `includePackage`, `excludePackage`, `androidUser`: the same by app on Android, see [there](#android).
- `includeSource`, `excludeSource`: the hosts behind `forwardInterfaces` or `hotspot` to take and to leave alone, by
  address, as in the `ip` field of a routing rule, or by MAC address. What is in both is left alone. Default: every host.
- `captureDNS`: takes port 53 even if `excludeIP` or `excludePort` has it, as when the DNS server is the router, or if the
  app is not in `includeUser` or `includePackage`, as a resolver asks on behalf of others. That takes the DNS of all apps
  then. What `excludeUser`, `excludePackage` and the sources leave alone stays so. Default: `false`.
- `userLevel`: the policy level. Default: `0`.

All of this is decided in the kernel when a flow begins. For example, a gateway that leaves a TV and a game console alone,
and proxies of its own traffic only what the user `alice` does on the web:

```json
{
  "localInterfaces": ["auto"],
  "includeUser": ["alice"],
  "includePort": "80,443",
  "forwardInterfaces": ["br-lan"],
  "excludeSource": ["192.168.1.20", "aa:bb:cc:dd:ee:ff"]
}
```

Interfaces that do not exist yet are taken once they appear. The addresses of this host, multicast and link-local
addresses are always left alone, so a DNS server on this host itself, such as `127.0.0.53`, is not captured: what
it asks others is.

## What to know

- **Firewall.** Captured packets go through `INPUT`. Those of this host come in on `lo`, which firewalls accept. Those of
  `forwardInterfaces` and `hotspot` have to be accepted if the firewall does not do so, by their mark. That may go for
  hotspots of NetworkManager with firewalld, whose zone `nm-shared` rejects most of what is for this host:
  `nft add rule inet filter input meta mark 0x2b0e0b1f accept`
- **Servers go on working.** TCP is taken from the first packet of a connection on only. For UDP, who sent the first
  datagram counts: answers to clients elsewhere are not taken, until neither side sent anything for three minutes.
- **Connections from before the start** go on as they were. Nobody saw who began a UDP flow then, so what an app sends is
  taken at first, but left alone once the other side is seen to send to it directly. That goes for the first three
  minutes, and keeps calls, games and the clients of a WireGuard server connected when Xray restarts.
- **Blocked UDP** is reported: if a flow ends without an answer, as with an outbound that blocks, and the app sent something
  in the last 5 seconds, it gets an ICMP port unreachable. A browser whose QUIC is blocked goes on with TCP at once. This
  needs `CAP_NET_RAW`.
- **Files.** Each address and port that UDP answers come from takes a socket, which all apps share. There are up to 4096, or a
  quarter of the files that Xray may have open if that is less, and unused ones are closed after half a minute or so.
- **Routing by `process`** costs little: the kernel side notes which process made the socket of each flow it takes, so Xray
  does not have to search the open files of every process. This needs Linux 5.9, a cgroup v2 hierarchy, and that Xray is
  not in a PID namespace of its own. Without, it works as with other inbounds.
- **ICMP** is not taken. `ping` shows the direct path.
- **Traffic of Xray itself is never taken**, whatever part of it sends it. This needs Linux 5.9 and a cgroup v2 hierarchy.
  Without them, only the sockets of the system dialer are recognized, which is what outbounds and DNS servers use, but
  not `tailscale`: do not use that then. The log warns about it.
- **Everything is undone** when Xray stops. If it is killed, or stopped before it has started, an ip rule (priority 200,
  mark `0x2b0e0b1f`) and a route (table 3775) for packets that no longer exist stay behind until the next start, and so
  do the filters and the iptables chain `XRAY_EBPF` of older kernels, which do nothing then. Two settings of `lo`,
  `accept_local` and `rp_filter`, stay changed as well.

## Android

It takes root, from Magisk, KernelSU or APatch: an app without it, such as one that uses `VpnService`, cannot load eBPF
programs. Everything above goes for Android too, and besides:

- `"auto"` is the network that Android uses by default, Wi-Fi or mobile data, and that of a VPN. It follows when that
  changes. Networks for calls and text messages (IMS) are left alone.
- **Hotspot.** `hotspot` decides about the devices that are connected to the phone, apart from its own apps:

  | | the phone | the devices |
  |---|---|---|
  | `{}` | proxied | direct |
  | `{ "hotspot": true }` | proxied | proxied |
  | `{ "hotspot": true, "localInterfaces": [] }` | direct | proxied |

  - The phone itself asks DNS servers for the devices. Those queries go where the traffic of the devices does, so that
    FakeDNS does not give them addresses they cannot reach. In the last case they are direct, as all of the phone is.
    `includePackage` and the like do not concern the devices; `excludeSource` leaves single ones alone.
  - The interface is found by the rule that Android adds for it, `iif wlan2 lookup …` in the output of `ip rule`. If
    a system does without, name the interface in `forwardInterfaces`, and set `localInterfaces` to `"auto"` as well.
  - The programs come before those with which Android forwards packets past the network stack. Offload to the hardware
    may still do so with IPv6, before any program sees a packet. If IPv6 of the devices is direct, turn off "Tethering
    hardware acceleration" in the developer options.
- `includePackage` and `excludePackage` choose apps by the names of their packages, for every Android user, or only those in
  `androidUser`: `0` is the owner, a work profile is often `10`. `androidUser` alone takes all apps of these. Apps that are
  installed or removed later are followed within seconds.

  ```json
  { "localInterfaces": ["auto"], "includePackage": ["com.android.chrome", "org.telegram.messenger"], "captureDNS": true }
  ```

  Android asks DNS servers in a system process for all apps, so `captureDNS` cannot tell them apart.
- Routing rules can have package names as `process`. A few apps share a user ID, and only the first name in alphabetical
  order counts then.
- **A proxy server given by its domain needs the DNS of Xray.** Android resolves domains in a system process, whose
  queries Xray would capture and send to the very proxy server that is looked for: everything times out. Give the server
  by its address, or have Xray ask a DNS server directly, with a `+local` one and `domainStrategy`:

  ```json
  {
    "dns": { "servers": ["https+local://223.5.5.5/dns-query"] },
    "outbounds": [
      {
        "protocol": "vless",
        "settings": { "address": "proxy.example.com", "port": 443 },
        "streamSettings": { "sockopt": { "domainStrategy": "UseIP" } }
      }
    ]
  }
  ```

- The system may have a program of its own where the sockets of Xray would be recognized. The warning about `tailscale` is
  in the log then.
- Kernels before 5.9 need TPROXY, which is taken from `/system/bin/iptables` if it is not in `PATH`.
- If Xray is killed, traffic is direct, as elsewhere.

The tests run on Linux with the routes, rules and filters of Android. On a device (arm64) it has been tried by hand.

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
   host to the listening sockets of Xray, which are transparent: they answer from any address. For UDP there are up to 16
   of them, by the number of CPUs, and what comes from one address and port always gets to the same one.

No address is rewritten, so there is nothing to translate back, apps see the addresses they expect, and the process that
made a connection can be found for routing. Whether a TCP segment belongs to a captured connection is asked of the
socket table of the kernel, not of a table that could overflow. Fragments follow the first one.

Programs are attached with TCX.

### Older kernels

The inbound loads the first set of programs that the kernel takes, so what counts is what the kernel has, not its
version. The log tells which it is.

| Before | there is no | so |
|---|---|---|
| 6.6 | TCX | the programs are filters of a `clsact` qdisc. Those stay when Xray is killed, but call the programs through an array that the kernel empties then, so traffic is direct all the same |
| 5.9 | `sk_lookup` | there is one socket for UDP, and a chain `XRAY_EBPF` in the `mangle` table of iptables hands packets with the mark to Xray with TPROXY. If somebody flushes it, it is back within 10 seconds |
| 5.9 | socket storage for `sock_create` | sockets of Xray are recognized one by one, see above, and processes are looked up by Xray |
| 5.9 | sure way to add a link layer header | packets that leave by an interface without one, like WireGuard, come back in on that interface instead of `lo`, where a firewall has to accept them by the mark. `accept_local` and `rp_filter` of it are changed while Xray runs |
| 5.2 | socket storage, socket lookup by connection | tables of 65536 sockets and connections are used, from which the longest unused go first |

Linux 4.9 has neither the kinds of table for that nor a way to tell sockets apart.

## Development

The programs are in [bpf/capture.c](bpf/capture.c), which is compiled twice, as `capture` and, for Linux before 5.2, as
`legacy`. The compiled objects are checked in, so that building Xray takes nothing but Go. After a change run
`go generate ./proxy/ebpf`, with clang and the headers of libbpf installed, and then `go run ./infra/vformat/main.go`.

The tests set up network namespaces and need root. They run in every way that the kernel has, so a new one covers what is
done on the older ones, but not what those would reject:

```
go test -c -o ebpf.test ./proxy/ebpf && sudo ./ebpf.test -test.v
```
