# mdns_sd

Blood port of [`keepsimple1/mdns-sd`](https://github.com/keepsimple1/mdns-sd) — a Multicast DNS Service Discovery (mDNS-SD) library implementing RFC 6762, RFC 6763, and RFC 1035.

## Layout

All modules live under `namespace mdns_sd` with sibling `*_tests.blood` test files:

- **`lib.blood`**: Package overview, `Error`, and the `MdnsHost` capability bundle.
- **`net/` (`types.blood`, `ffi.blood`, `c/mdns_net.c`)**: `IpAddr`, `ScopedIp`, `IfKind`, POSIX multicast UDP sockets with `IP_PKTINFO`/`IPV6_PKTINFO`, `getifaddrs`, and swappable `service MdnsNet`.
- **`dns/` (`record.blood`, `wire.blood`, `cache.blood`)**: RFC 1035/6762/6763 wire codec (`A`, `AAAA`, `PTR`, `CNAME`, `SRV`, `TXT`, `HINFO`, `NSEC`), RFC 6763 §4.3 label escaping, multi-packet `TC` splitting, RFC 6762 §17 oversized single-record support, and per-interface DNS cache with cache-flush, 80/85/90/95% refresh, known-answer suppression, proactive verification, live subtypes, and sleep-gap aging.
- **`service/` (`txt.blood`, `info.blood`, `registry.blood`)**: `TxtProperties`/`TxtProperty`, `ServiceInfo`/`ResolvedService`, RFC 6762 §8.1 probing, §8.2 simultaneous probe tiebreaking, §9 conflict renaming, and §6 per-family multicast rate limiting.
- **`daemon/` (`types.blood`, `responder.blood`, `api.blood`, `loop.blood`, `browse.blood`, `query.blood`, `interfaces.blood`, `publish.blood`)**: `ServiceDaemon` (scoped `with_daemon`/`with_port` and manual `DaemonRunner`), event loop over `std.sys.Poll`/`Waker`, QU and legacy unicast responder, NSEC synthesis, and interface lifecycle tracking.

## Usage

```blood
provide { mdns_sd.MdnsHost, std.tasks.PoolTasks } {
    let _ = mdns_sd.ServiceDaemon.with_daemon { daemon =>
        let info = mdns_sd.ServiceInfo.new(
            "_http._tcp.local.",
            "my-service",
            "my-host.local.",
            "",
            8080,
            mdns_sd.TxtProperties.from_pairs([("path", "/")]),
        )?.enable_addr_auto()
        daemon.register(move info)?

        let ch = daemon.browse("_http._tcp.local.")?
        defer std.sync.Channel.release(move ch)

        for _ in 0..20 {
            match ch.recv_timeout(5 * mdns_sd.NS_PER_SEC) {
                .Ok(.ServiceResolved(svc)) => {
                    // use svc.fullname, svc.host, svc.port, svc.addresses, svc.txt_properties
                    break
                }
                .Ok(_) => ()
                .Err(_) => break
            }
        }
    }?
}
```

## Testing

```sh
blood check
blood lint
blood test
```
