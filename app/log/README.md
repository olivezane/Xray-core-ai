# Log

The `log` section of the config.

```json
{
  "log": {
    "loglevel": "info",
    "error": "",
    "access": "none",
    "dnsLog": false,
    "maskAddress": "",
    "timestamp": true
  }
}
```

| | |
|---|---|
| `loglevel` | what the error log has: `"debug"`, `"info"`, `"warning"` (the default), `"error"`, or `"none"` for no log at all. Any other value is an error |
| `error`, `access` | the file of that log, `"none"`, or nothing for the console |
| `dnsLog` | whether the access log has DNS queries |
| `maskAddress` | how much of the IP addresses is left out: `"quarter"`, `"half"`, `"full"`, or the bits to keep, as in `"/16+/64"` |
| `timestamp` | whether lines start with the time, which they do by default. `false` is for what adds a time of its own, such as journald or Docker. It is for both logs, and for files too |

## Lines

```
2026/12/28 22:01:07.123703 [Info] [3224073436 0ms] proxy/socks: TCP Connect request to tcp:127.0.0.1:1
2026/12/28 22:01:07.123723 [3224073436] from 127.0.0.1:56586 accepted tcp:127.0.0.1:1 default
2026/12/28 22:01:08.128238 [Info] [3224073436 1.00s] app/proxyman/outbound: failed to process outbound traffic > ...
```

The time is that at which something happened, not that at which the line was written.

The number is the ID of the connection, the same in both logs. In the error log it comes with the age of the connection: how long before the line it came in. The access log does without the age, as programs read it.

On a terminal the level and the ID have colors, and lines of one connection have the same one. There are none in files and pipes, nor with `NO_COLOR` set in the environment.

## Coming from sing-box

| sing-box | here |
|---|---|
| `disabled` | `"loglevel": "none"` |
| `level` | `loglevel`: `trace` is `"debug"`, `fatal` and `panic` are `"error"` |
| `output` | `error` and `access` |
| `timestamp` | the same, but on by default |
