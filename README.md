# mdns_sd

Blood port of [`keepsimple1/mdns-sd`](https://github.com/keepsimple1/mdns-sd) — a Multicast DNS Service Discovery (mDNS-SD) library implementing RFC 6762, RFC 6763, and RFC 1035.

## Features

- **DNS Wire Codec (`dns_record.blood`, `dns_wire.blood`)**: Full encoding/decoding of `A`, `AAAA`, `PTR`, `CNAME`, `SRV`, `TXT`, `HINFO`, and `NSEC` records with RFC 1035 §4.1.4 name compression, backwards-only pointer loop defense, RFC 6763 §4.3 label escaping, multi-packet `TC` splitting, and RFC 6762 §17 oversized single-record support.
- **Service Info & Registry (`service_info.blood`, `responder.blood`)**: `ServiceInfo`, `ResolvedService`, `TxtProperties`, `TxtProperty`, RFC 6762 §8.1 probing, §8.2 simultaneous probe tiebreaking, §9 conflict resolution & renaming (`foo (2)`, `host-2.local.`), §6 per-family multicast rate limiting, §6.7 legacy unicast responses, and §6.1 NSEC negative responses.
- **Per-Interface DNS Cache (`dns_cache.blood`)**: Per-interface record tracking, RFC 6762 §10.2 cache-flush handling, §5.2 80/85/90/95% refresh schedule, §7.1 known-answer suppression, §10.4 proactive verification, live subtype tracking, and sleep-gap TTL aging.
- **Service Daemon (`daemon.blood`, `daemon_types.blood`, `net_ffi.blood`, `c/mdns_net.c`)**: Structured-concurrency `ServiceDaemon.with_daemon` / `ServiceDaemon.with_port` and manual `(ServiceDaemon, DaemonRunner)` APIs over POSIX multicast UDP sockets with `IP_PKTINFO`/`IPV6_PKTINFO`, `getifaddrs`, `std.sys.Poll`, and `std.sys.Waker`.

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

        match ch.recv_timeout(5 * mdns_sd.NS_PER_SEC) {
            .Ok(.ServiceResolved(svc)) => {
                // use svc.fullname, svc.host, svc.port, svc.addresses, svc.txt_properties
            }
            _ => ()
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
