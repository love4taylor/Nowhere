# Configuration

Configure listeners, transport selection and a fixed exit with service URLs.

## Contents

- [Role URLs](#role-urls)
- [Endpoints](#endpoints)
- [Share links](#share-links)
- [Portal URL](#portal-url)
  - [WireGuard](#wireguard)
- [Vector URL](#vector-url)
- [Egress URL](#egress-url)
- [Built-in DNS](#built-in-dns)
- [Startup logs](#startup-logs)
- [Parameter overview](#parameter-overview)
- [Rate limits](#rate-limits)
- [Runtime environment](#runtime-environment)

## Role URLs

| Role | URL | Purpose |
|---|---|---|
| Portal | `portal://KEY@ENDPOINT` | TLS/QUIC listeners and one fixed exit |
| Vector | `vector://KEY@ENDPOINT?in=HOST:PORT` | Local SOCKS5 ingress and one connection carrier to Portal |
| Egress | `egress://KEY@ENDPOINT` | TLS or QUIC registration and target access |

`KEY` is percent-decoded once and used as text bytes. All three roles require
exactly 32 lowercase hexadecimal characters. Generate a key with
`nowhere generate-key` and use the same value on the peers. Service URLs do not
accept a password component or display-name fragment.

`ENDPOINT` selects the host, port and transport. Query parameters follow `?`
and are separated by `&`.

## Endpoints

All roles use the same endpoint grammar, with different carrier limits:

| ENDPOINT form | Portal | Vector | Egress |
|---|---|---|---|
| `HOST:PORT` | TLS and QUIC on the same port | TLS | QUIC |
| `HOST/tcp:PORT` | TLS listener | TLS connection | TLS connection |
| `HOST/udp:PORT` | QUIC listener | QUIC connection | QUIC connection |
| `HOST/tcp:PORT/udp:PORT` | Separate TLS and QUIC listener ports | Unsupported | Unsupported |

Portal paths declare one or two carriers. Vector paths declare exactly one
carrier; Egress paths also declare exactly one carrier. Both TLS and QUIC carry
TCP and UDP business Flows.

Each carrier may specify an address family:

| Carrier | Transport | Address family |
|---|---|---|
| `tcp` | TLS | IPv4 or IPv6 |
| `tcp4` | TLS | IPv4 only |
| `tcp6` | TLS | IPv6 only |
| `udp` | QUIC | IPv4 or IPv6 |
| `udp4` | QUIC | IPv4 only |
| `udp6` | QUIC | IPv6 only |

Use a DNS name, IPv4 address or bracketed IPv6 address for `HOST`. Portal also
accepts `*` for wildcard listeners. Vector and Egress require a concrete host.
A concrete IP must match the carrier's address family.
Ports are decimal integers in `1..=65535`.

Do not combine an authority port with a carrier path. Paths do not accept empty
segments, dot segments or a trailing slash. Portal's two carriers may appear in
either order, but TCP and UDP may each be declared only once, including their
family-specific forms.

Examples:

```text
portal://KEY@*:2000
portal://KEY@*/tcp4:2000/udp6:2001
vector://KEY@relay.example/tcp:2000?in=127.0.0.1:1080
vector://KEY@relay.example/udp:2001?in=127.0.0.1:1080
egress://KEY@[2001:db8::1]/udp6:2001
```

Unrestricted wildcard Portal listeners may omit an unavailable family with a
diagnostic on stderr. Explicit families and concrete binds fail on errors. See
[network exposure](platforms.md#network-exposure) for socket and firewall rules.

## Share links

Share links use a compact host and port:

```text
nowhere://KEY@HOST:PORT
nowhere://KEY@HOST:PORT?net=udp#NAME
nowhere://KEY@HOST:PORT?grade=full&cipher=chacha#NAME
```

Share links do not accept carrier paths. Use a concrete DNS name, IPv4 address
or bracketed IPv6 address. A display name as `#NAME` is recommended.
Percent-encode spaces and reserved characters in names.

Omit parameters that use their defaults. Leave out the `?` when there are
no query parameters. With Morph disabled, share links need only `morph=0`
and the carrier if it differs from the default.

Optional parameters:

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `net` | `tcp` or `udp` | `tcp` | Client carrier: TLS or QUIC |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](grade.md#configuration) for enabled Morph |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](cipher.md) for enabled Morph |

The `fingerprint` command uses the defaults above and additionally accepts
`sni`. Match Portal's Morph switch and, when enabled, its Grade and Cipher.
Inspection uses TCP/TLS even when the link specifies `net=udp`.
With Morph enabled, inspection validates `NOW_MORPH_TCP_PRELUDE`. See
[Operations](operations.md#diagnose-target-setup). Client applications define
their own support for additional share-link parameters.

## Portal URL

```text
portal://KEY@ENDPOINT[?out=EXIT]
```

Portal listens on `ENDPOINT` and uses one fixed `out` for all Flows.

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `out` | `direct`, `egress`, `wireguard` or `[USER:PASS@]HOST:PORT` | `direct` | Direct target access, registered Egress, a WireGuard tunnel or a SOCKS5 upstream |
| `wg` | Repeatable path to a WireGuard configuration file or directory | Absent | Profiles for `out=wireguard` |
| `wg-strategy` | `fallback`, `random`, `leastPing` or `leastLoad` | `fallback` | Select a WireGuard profile for each new Flow |
| `wg-probe` | IP literal and TCP port | Automatic | Override the WireGuard health probe target |
| `prefer` | `ipv4` or `ipv6` | Omitted | Override the first address family for DNS-resolved Portal outbound connections |
| `tcp-concurrent` | `0` or `1` | `0` | Race eligible outbound TCP addresses within each address family |
| `tls` | `1` or `2` | `1` | Generated certificate (`1`) or supplied PEM files (`2`) for TLS and QUIC |
| `crt` | Certificate-chain PEM path | Absent | Required exactly when `tls=2` |
| `key` | Private-key PEM path | Absent | Required exactly when `tls=2` |
| `dial` | IP literal or `auto` | `auto` | Outbound source binding; an IP restricts connections to its address family |
| `dial4` | IPv4 literal or `auto` | `auto` | IPv4 outbound source binding |
| `dial6` | IPv6 literal or `auto` | `auto` | IPv6 outbound source binding; IPv4-mapped addresses are invalid |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](grade.md#configuration) for enabled Morph |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](cipher.md) for enabled Morph |
| `rate` | `0..=2147483647` Mbps | `0` | Vector-to-Target upload limit; `0` disables it |
| `etar` | `0..=2147483647` Mbps | `0` | Target-to-Vector download limit; `0` disables it |

`out=egress` accepts Egress on any enabled TLS or QUIC listener and conflicts
with explicit `dial`, `dial4`, `dial6`, `prefer` or `tcp-concurrent`, including their default values.
See [Egress](egress.md) for registration and offline behavior.

### WireGuard

Set `out=wireguard` and pass one or more standard WireGuard client configuration
files. Repeat `wg` to supply more paths, or supply a directory to load its
immediate `.conf` files in filename order. Portal uses each distinct file once,
in the order supplied. Percent-encode reserved characters in paths.

```sh
nowhere 'portal://KEY@*:2000?out=wireguard&wg=/etc/wireguard/primary.conf&wg=/etc/wireguard/backup.conf&wg-strategy=fallback'
nowhere 'portal://KEY@*:2000?out=wireguard&wg=/etc/wireguard/outlets&wg-strategy=leastLoad'
```

Each profile runs in userspace with BoringTun and has its own addresses, peers,
routes and DNS cache. It uses host UDP sockets without a TUN interface.
`dial`, `dial4` and `dial6` control the source binding of those sockets. Portal
resolves endpoint hostnames with the host resolver before establishing the
tunnel. It leaves host routes and resolver settings untouched and ignores
`Table`, `FwMark`, `SaveConfig` and wg-quick hooks.

| Section | Required settings | Optional settings |
|---|---|---|
| `[Interface]` | `PrivateKey`, `Address` | `DNS`, `MTU`, `ListenPort` |
| Each `[Peer]` | `PublicKey`, `Endpoint`, `AllowedIPs` | `PresharedKey`, `PersistentKeepalive` |

A profile requires at least one peer. Portal uses `AllowedIPs` for
longest-prefix routing and validates the source of incoming packets against
that route. Assign a distinct port to each profile that sets `ListenPort` to
a nonzero value.

#### Tunnel MTU

An explicit `MTU` takes precedence. The supported range is `576..=9000` for
IPv4-only profiles and `1280..=9000` for profiles with an IPv6 address.

On Linux with `MTU` omitted, Portal gives the initial endpoint hostname
lookups up to 500 ms, then queries the kernel for the route MTUs available
for the resolved addresses and IP literals. It selects the smallest available
route MTU minus 80 bytes, capped at 1420. For example, a route MTU of 1400
gives a tunnel MTU of 1320. If the result is below the supported minimum,
Portal logs a warning and uses the minimum. If no route MTU is available, or
on other platforms, the default is 1420.

The lookup sends no path-probe packets. Portal logs the automatic choice on
Linux and uses that MTU for the lifetime of the tunnel, including after
endpoint DNS refreshes. The tunnel MTU governs the inner IP packets. It is
independent of the Vector-to-Portal QUIC carrier's path MTU. Large outgoing
IPv4 UDP datagrams can be fragmented inside the tunnel. Outgoing IPv6 UDP
payloads are limited to the tunnel MTU minus 48 bytes for the IP and UDP
headers.

#### UDP receive offload

Linux enables UDP GRO on the WireGuard receive sockets by default. Set
`NOW_WIREGUARD_UDP_GRO=0` in the Portal process environment to disable it for
all of its profiles. The kernel and receive path determine whether packets
are actually coalesced. Portal falls back to its standard receiver when the
required socket support is unavailable.

#### Profile selection

| Strategy | Selection |
|---|---|
| `fallback` | Try profiles in configuration order, giving profiles with a failed health probe lower priority |
| `random` | Randomize eligible profiles, giving profiles with a failed health probe lower priority |
| `leastPing` | Prefer the lowest RTT from each profile's latest probe |
| `leastLoad` | Prefer lower RTT deviation, then lower mean RTT, fewer failures and more samples over the last eight probes |

Both RTT-based strategies rank profiles whose latest probe succeeded ahead of
unprobed profiles and profiles whose latest probe failed. `leastLoad` estimates
load from probe timing.

With multiple profiles or an explicit `wg-probe`, Portal probes at startup and
again 15 seconds after each attempt, with a 3-second budget per attempt.
`wg-probe` selects a TCP destination such as `wg-probe=192.0.2.10:443`.
Without an override, Portal probes that profile's tunnel DNS when available.
With no tunnel DNS resolver, it probes TCP port 443 at `1.1.1.1` or
`2606:4700:4700::1111` if routed, or measures an authenticated WireGuard
handshake if neither is routed. TCP setup tries the next profile on failure
within the dial deadline. The first valid UDP datagram that needs the tunnel
selects a profile that can carry its payload. The UDP Flow stays on that
profile to preserve its source.

#### DNS

Explicit Portal `dns=` settings take priority for target resolution and
port-53 interception and use the existing host-side DNS transport. Otherwise,
Portal uses the selected profile's `DNS` servers through that tunnel. A
profile DNS server needs a matching tunnel address family and an
`AllowedIPs` route. Single-label targets try the profile's search domains
before the bare name. `dns-fallback` requires an explicit Portal `dns=` list.
`dns-hijack=0` disables interception while preserving target resolution.
With neither a manual DNS upstream nor a routed profile DNS server, that
profile can forward IP literals and clients can query a DNS server directly
through the tunnel.

### Target source selection

`dial` is mutually exclusive with `dial4` and `dial6`. In the family-specific
form, an omitted family uses `auto`. An outbound socket with an explicit
source uses that address. A bind failure makes that source unavailable.
Direct UDP setup succeeds with at least one bound family. Portal applies the
dial policy to its outbound sockets, including connections to a SOCKS5 upstream.

TCP uses Happy Eyeballs for IPv4 and IPv6. With `prefer` omitted, the first
eligible resolver result selects the first family. `prefer=ipv4` or
`prefer=ipv6` overrides that choice. The other family starts after 250 ms
without a successful connection, or immediately if every attempt in the first
family fails. A short remaining dial budget can shorten the delay. When only
one family is eligible, it starts immediately. The first success wins and
closes any pending attempts.

With `tcp-concurrent=1`, all eligible TCP addresses in a family race as soon as
that family starts. With `tcp-concurrent=0`, each family tries its addresses
sequentially in resolver order. An attempt with another address queued in the
same family gets up to 2 seconds, or half the remaining dial budget if shorter.
The final attempt in each family gets the rest of the budget. For UDP, Portal
tries addresses sequentially in resolver order, with an explicitly preferred
family grouped first.

DNS resolution and all attempts share the TCP dial deadline. The dial deadline
or Flow cancellation closes any pending attempts. Source binding and family
restrictions apply to each attempt. A literal target IP for direct TCP uses a
single attempt.

For a SOCKS5 upstream, the race uses the proxy's resolved addresses and a
candidate succeeds after SOCKS authentication and CONNECT finish. Target domains
remain unchanged for remote resolution by the proxy. Business payload is sent
only through the winning connection.

```sh
nowhere "portal://KEY@*:2000?prefer=ipv6&tcp-concurrent=1"
```

A SOCKS5 upstream must support UDP ASSOCIATE to carry UDP Flows. Failure to
establish that association fails the affected Flow.

### SOCKS credentials

Portal's SOCKS5 `out` and Vector's `in` split credentials at raw delimiters
before decoding each component once. Percent-encode reserved credential
characters. For example:

```text
out=a%3Ab:p%40ss@127.0.0.1:1080
```

The decoded username is `a:b` and the password is `p@ss`. Both components must
contain between 1 and 255 UTF-8 bytes.

## Vector URL

```text
vector://KEY@ENDPOINT?in=[USER:PASS@]HOST:PORT
```

Vector connects to Portal over the carrier selected by `ENDPOINT`.

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `in` | `[USER:PASS@]HOST:PORT` | Required for a service; optional for probe | Local SOCKS5 listener, with optional authentication |
| `sni` | ASCII DNS name, empty or `none` | Endpoint host | Verified server name; empty or `none` uses the host |
| `pin` | 64 lowercase hexadecimal characters, empty or `none` | System CA and hostname verification | Exact certificate SHA-256; empty or `none` uses normal verification |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](grade.md#configuration) for enabled Morph |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](cipher.md) for enabled Morph |
| `rate` | `0..=2147483647` Mbps | `0` | Vector-to-Target upload limit; `0` disables it |
| `etar` | `0..=2147483647` Mbps | `0` | Target-to-Vector download limit; `0` disables it |

Obtain a fingerprint with `nowhere fingerprint` and compare it through a trusted
channel before setting `pin`. See [certificate trust](security.md#certificate-trust).
Upload and download follow the Vector-to-Target business direction, regardless
of which transport peer establishes the connection.

### SOCKS5 ingress

Vector supports SOCKS5 CONNECT and UDP ASSOCIATE. It drops SOCKS UDP packets
with a nonzero fragmentation field. Each association owns an ephemeral UDP
socket tied to its TCP control connection and carries up to one active NW3
UDP Flow. The requested UDP source address must be an unspecified IP or the
TCP peer's IP. An association with no requested port uses the source port of
its first accepted datagram.

Without `USER:PASS@`, the listener accepts unauthenticated SOCKS5 clients. SOCKS5
credentials and traffic on this application-to-Vector hop are not encrypted by
Nowhere. Bind to loopback or protect the listener and its UDP sockets with an
appropriate network boundary.

## Egress URL

```text
egress://KEY@ENDPOINT
```

Egress connects to Portal over its selected TLS or QUIC carrier and provides
target access. The `HOST:PORT` shorthand selects QUIC.

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `sni` | ASCII DNS name, empty or `none` | Endpoint host | Verified server name; empty or `none` uses the host |
| `pin` | 64 lowercase hexadecimal characters, empty or `none` | System CA and hostname verification | Exact certificate SHA-256; empty or `none` uses normal verification |
| `dial` | IP literal or `auto` | `auto` | Target source binding; an IP restricts target connections to its address family |
| `dial4` | IPv4 literal or `auto` | `auto` | IPv4 target source binding |
| `dial6` | IPv6 literal or `auto` | `auto` | IPv6 target source binding; IPv4-mapped addresses are invalid |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](grade.md#configuration) for enabled Morph |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](cipher.md) for enabled Morph |
| `rate` | `0..=2147483647` Mbps | `0` | Vector-to-Target upload limit; `0` disables it |
| `etar` | `0..=2147483647` Mbps | `0` | Target-to-Vector download limit; `0` disables it |

Egress's `dial`, `dial4` and `dial6` follow the same mutual-exclusion and
explicit-bind rules as Portal. They bind outbound target sockets and filter
resolved target addresses. DNS lookup uses the host resolver; these options
do not select the DNS query's source address. Egress-to-Portal connections
use automatic source selection.

## Startup logs

Startup logs show role URLs with explicit defaults. Shared Key, SOCKS
credentials, `crt`, `key`, WireGuard paths and unknown options are omitted.
WireGuard logs show the profile count and selection strategy. Portal with
`out=egress` also omits source-binding parameters. These redacted URLs are
diagnostic views. They show the effective `morph` and include `grade` and
`cipher` when Morph is enabled.

## Built-in DNS

Portal and Egress can run an embedded forwarding resolver. It uses explicit
`dns` upstreams or the selected [WireGuard profile](#wireguard)'s DNS servers.
When a resolver is available, `dns-hijack=1` is the default:
the resolver answers authenticated TCP requests and individual UDP datagrams
addressed to port 53, including IPv4, IPv6 and domain destinations. Intercepted
requests bypass the original destination. UDP replies carry the address from
the request. The same UDP flow can carry ordinary datagrams through the selected
outlet.

Explicit DNS interception takes precedence over outlet setup. With explicit UDP interception enabled, regular
outlet setup starts at the first ordinary datagram. The flow holds that packet
during setup and drops further ordinary datagrams until the outlet is ready.
The flow keeps answering DNS while setup is pending or if it fails. Configure
DNS on Portal to answer there, or configure it on Egress to answer at the exit.
When both enable interception, Portal answers first. Interception covers
both TLS and QUIC and applies to plain DNS sent through Nowhere.

| Parameter | Default | Meaning / bounds |
|---|---|---|
| `dns` | Selected WireGuard profile's DNS servers, if available | Comma-separated primary DNS upstream URLs |
| `dns-fallback` | Absent | Comma-separated fallback URLs; at most 8 upstreams total |
| `dns-hijack` | `1` | `1`: intercept TCP/UDP target port 53; `0`: retain normal forwarding |
| `dns-cache-size` | `4096` | Maximum cached entries, `1..=65536` |
| `dns-cache-bytes` | `8388608` | Maximum charged cache bytes, `1..=67108864` |
| `dns-stale` | `1h` | Maximum optimistic stale window after TTL expiry, `0s..=24h`; `0s` disables stale answers |
| `dns-timeout` | `2s` | Total per-query deadline shared by primary/fallback, `10ms..=30s` |
| `dns-fallback-delay` | `50ms` | Start the next candidate after this budget, `1ms..=2s`, less than `dns-timeout` |
| `dns-probe-interval` | `250ms` | Minimum delay after a health test before the next test, `10ms..=60s` |
| `dns-probe-target` | `.` | DNS health-test name: root uses NS; any other name uses A |
| `dns-http-pool-size` | `2` | HTTP/2 connections per upstream, `1..=4`; HTTP/3 uses one multiplexed QUIC connection |
| `dns-http-keepalive` | `30s` | HTTP/2 PING interval and HTTP/3 QUIC keepalive interval, `10ms..=600s` |
| `dns-http-ping-timeout` | `5s` | HTTP/2 PING ACK deadline, `10ms..=60s`; also contributes to HTTP/3 idle timeout |
| `dns-http-prewarm` | `1` | Establish HTTP/2 pool / HTTP/3 connection in the background at startup; `0` disables |

Upstreams use `https://HOST[:443]/dns-query` (DoH over HTTP/2),
`h3://HOST[:443]/dns-query` (DoH over HTTP/3),
`tls://HOST[:853]` (DoT), `quic://HOST[:853]` (DoQ, RFC 9250),
`udp://HOST[:53]` or `tcp://HOST[:53]` (traditional plaintext DNS).
Encrypted transports validate certificates against the system trust store and
match `HOST`. There is no insecure mode or implicit downgrade to plaintext.
Plaintext upstreams come from explicit `udp://` and `tcp://` entries or from a
WireGuard profile's DNS list. Explicit primary and fallback lists may contain
both encrypted and plaintext upstreams.
Explicit upstreams connect directly from the resolver host and obey its
`dial`/`dial4`/`dial6` and address preference. Their encrypted and TCP sessions
are reused, and their TCP sockets use TCP_NODELAY. Profile DNS uses the selected
WireGuard tunnel and retries a truncated UDP response over TCP at the same
server.

For host-side upstreams, traditional TCP DNS multiplexes up to 128 in-flight
questions on one connection, matches replies by transaction ID and reconnects
once if a reused connection fails within the original deadline. UDP uses a
fresh randomized transaction ID and source port per request, verifies the
reply source and question, and ignores mismatched replies. A UDP response
with TC set is retried over TCP at the same upstream IP and port, reusing
that TCP connection for later truncated replies.
UDP, TCP setup and the full reply share one `dns-timeout` budget. A TCP retry
failure continues the normal fallback race. Upstream UDP size is bounded by the
query's advertised EDNS payload size (512 bytes without EDNS); the client's
ingress transport and requested UDP size are handled separately.
Plaintext-only resolver configurations do not require system TLS trust roots.

HTTP/2 requests share a bounded, least-busy connection pool. Startup prewarming
only performs transport handshakes: it does not issue DNS queries, change health,
or populate the cache. Warmup failures do not block startup; queries reconnect
on demand. PING ACK timeouts expire the affected HTTP/2 connection. HTTP status
errors, malformed response bodies and stream resets fail the individual request
without evicting its otherwise usable connection or cancelling parallel streams.
GOAWAY, connection protocol errors and I/O failures evict only that pool slot.
A failed reused connection may reconnect once within the original query deadline;
request-level errors are not retried on the same upstream.

HTTP/3 uses POST with the same DNS message validation and HTTP Age handling as
HTTP/2. It uses QUIC keepalive (not HTTP/2 PING) and an idle timeout of
`dns-http-keepalive + dns-http-ping-timeout + 1s`. One multiplexed QUIC
connection is retained per upstream, following RFC 9114 section 3.3. Select
HTTP/3 explicitly using `h3://`; there is no automatic Alt-Svc upgrade or
protocol downgrade. Configure an `https://` entry in `dns-fallback` if UDP/443
can be blocked. These HTTP options do not change DoT or DoQ behavior.

An upstream URL may contain one `bootstrap=IP` parameter. It fixes the remote
IP while preserving the URL host for TLS identity verification. Otherwise,
hostname upstreams are bootstrapped using the host's system resolver. Use an IP
URL with a matching certificate or explicit bootstrap to avoid that plaintext
bootstrap lookup. No system-DNS retry occurs when encrypted resolution fails.
Percent-encode nested URL query delimiters inside a role URL:

```sh
nowhere 'portal://KEY@*:2000?prefer=ipv4&tcp-concurrent=1&dns=https://1.1.1.1/dns-query&dns-fallback=tls://1.0.0.1&dns-fallback-delay=50ms&dns-probe-interval=250ms'
nowhere 'portal://KEY@*:2000?dns=quic://dns.adguard-dns.com%3Fbootstrap%3D94.140.14.14&dns-fallback=https://1.1.1.1/dns-query'
nowhere 'portal://KEY@*:2000?dns=h3://1.1.1.1/dns-query&dns-fallback=https://1.1.1.1/dns-query&dns-http-pool-size=2&dns-http-keepalive=30s'
nowhere 'portal://KEY@*:2000?dns=udp://1.1.1.1&dns-fallback=tcp://1.1.1.1&dns-hijack=1'
```

Configured, healthy primary upstreams precede fallbacks. A transport failure,
SERVFAIL, REFUSED or invalid reply starts the next candidate immediately. A slow
candidate starts the next after `dns-fallback-delay`; the first valid answer wins
and pending attempts are cancelled. Degraded candidates follow healthy
alternatives and are retried only if those alternatives also stall or fail.
Health is primarily driven by real upstream attempts. Three consecutive
transport/protocol failures or full query timeouts mark an upstream degraded;
one failure does not. Auxiliary transport/protocol failures also count toward
this threshold. A real successful answer immediately clears the streak and
restores the upstream's priority, without waiting for a probe. NXDOMAIN and
NOERROR/NODATA are valid business answers and also restore health. Cache hits
are not new upstream evidence. Merely exceeding `dns-fallback-delay` launches
the next candidate and requests a probe, without counting a health failure.

Business DNS errors (including SERVFAIL, REFUSED, FORMERR and NOTIMP) trigger
fallback and request a probe, but do not count as transport failures. An upstream
that consistently returns such DNS errors can therefore remain reachable/healthy
while its individual queries fall back; health is not a guarantee that every
domain resolves successfully.

Health tests query `dns-probe-target` directly through the upstream, bypassing
the resolver cache. The default `.` requests NS records; e.g.
`dns-probe-target=example.com` requests A records. A successful test requires
NOERROR and an answer of the requested type. A successful test restores health.
A valid DNS response with NXDOMAIN, NODATA or another DNS error is a target-level
failure: it breaks the transport-failure streak but neither degrades a healthy
upstream nor recovers a degraded one. Invalid responses and network timeouts
count toward the three-failure threshold. Choose a stable name with the expected
records so target-level errors do not prevent recovery tests from succeeding.
Tests already in flight are ignored if a newer real success or accepted real
transport failure changes the health evidence. Late failures from requests
started before the latest real success are ignored for health as well; their
attempt/error counters still reflect what happened.
Concurrent suspicions are coalesced into a pending test. Healthy idle upstreams
are not continuously tested; a suspicion wakes their first test immediately,
then `dns-probe-interval` limits further tests. Suspect upstreams with an
incomplete failure streak and degraded upstreams continue testing until there
is a conclusive reply. Degraded upstreams keep testing until recovery, including
after target-level errors. Probe budgets are bounded by
`min(dns-timeout, max(dns-probe-interval, dns-fallback-delay))`. Millisecond
settings are scheduling budgets, not a guarantee on network RTT or TLS/QUIC
handshake completion. The first query initializes probe workers. Health changes
are visible in `nowhere status` immediately, while logs are debounced: continuous
degradation for one second produces an alert (checked every 250ms), followed by
at most one reminder per 60 seconds. Recovery logs appear only for a degradation
that was logged. Brief flaps produce no health logs. Notices contain upstream
indices and elapsed time, not client queries or the health-test name. Logging
does not delay fallback, health tests or recovery.

Fresh cached records age their TTLs, including the HTTP `Age` of DoH responses.
Expired positive answers return immediately
with TTL 1 and AD cleared while one deduplicated background refresh runs. Failed
refreshes never extend the stale window; refresh retries are throttled by
`dns-probe-interval`. Negative answers require an SOA, use the smaller SOA TTL and
MINIMUM, and are never served stale. TTL 0 and failed/truncated replies are not
cached. Cookies, ECS and other EDNS options bypass caching. The wire cache has
both count and byte limits and skips individual responses larger than 16 KiB.
At most 128 upstream query jobs and 64 DNS ingress operations run concurrently;
each UDP Flow retains at most 16 completed replies. These limits bound memory on
small servers.

UDP replies obey the client's advertised payload size (512 bytes without EDNS,
capped at 4096); larger answers set TC for a TCP retry. TCP supports length
framing and repeated/pipelined queries. Unsupported zone transfers and signed
TSIG requests return NOTIMP. This is a forwarding resolver, not a local DNSSEC
validator: fresh answers retain the upstream's AD result and stale answers clear
it. Client transaction IDs and question casing are restored on all answers.

When enabled, the same resolver also resolves direct domain targets and locally
resolved SOCKS5 proxy/UDP-relay names. It does not consult `/etc/hosts` for these
targets. A SOCKS5 target domain is still passed unchanged to the proxy for remote
resolution. Without `dns`, all prior resolution and port-53 forwarding behavior
is retained. Startup diagnostics show `dns=encrypted`, `dns=plaintext` or `dns=mixed`
and `dns-hijack`; actual upstream URLs are omitted.

`nowhere status` includes DNS counters, cache usage, per-upstream health, current
preferred upstream and the last upstream that actually supplied an answer. A
probe restoring the primary changes the preference without changing the last
winner. Cached replies leave the last winner unchanged. See
[DNS statistics](telemetry.md#dns-statistics) for counter definitions.

## Parameter overview

A dash means that the role does not recognize the parameter.

| Parameter | Accepted value | Default | Portal | Vector | Egress |
|---|---|---|:---:|:---:|:---:|
| `in` | `[USER:PASS@]HOST:PORT` | Required for Vector service | — | Yes | — |
| `out` | `direct`, `egress`, `wireguard`, `[USER:PASS@]HOST:PORT` | `direct` | Yes | — | — |
| `wg` | WireGuard configuration file or directory, repeatable | Absent | Yes | — | — |
| `wg-strategy` | `fallback`, `random`, `leastPing`, `leastLoad` | `fallback` | Yes | — | — |
| `wg-probe` | TCP probe IP and port | Automatic | Yes | — | — |
| `tls` | `1`, `2` | `1` | Yes | — | — |
| `crt` | Certificate-chain PEM path | Absent | Yes | — | — |
| `key` | Private-key PEM path | Absent | Yes | — | — |
| `sni` | ASCII DNS name, empty, `none` | Endpoint host | — | Yes | Yes |
| `pin` | 64 lowercase hex characters, empty, `none` | System CA and hostname verification | — | Yes | Yes |
| `dial` | IP literal, `auto` | `auto` | Yes | — | Yes |
| `dial4` | IPv4 literal, `auto` | `auto` | Yes | — | Yes |
| `dial6` | IPv6 literal, `auto` | `auto` | Yes | — | Yes |
| `prefer` | `ipv4`, `ipv6` | Omitted | Yes | — | — |
| `tcp-concurrent` | `0`, `1` | `0` | Yes | — | — |
| `morph` | `0`, `1` | `1` | Yes | Yes | Yes |
| `grade` | `full`, `core` | `core` | Yes | Yes | Yes |
| `cipher` | `chacha`, `aes` | `aes` | Yes | Yes | Yes |
| `rate` | `0..=2147483647` Mbps | `0` | Yes | Yes | Yes |
| `etar` | `0..=2147483647` Mbps | `0` | Yes | Yes | Yes |
| `dns`, `dns-fallback` | DNS upstream URL list | See [Built-in DNS](#built-in-dns) | Yes | — | Yes |
| `dns-hijack` | `0`, `1` | `1` with DNS upstreams | Yes | — | Yes |
| DNS cache, timeout and failover options | See [Built-in DNS](#built-in-dns) | See above | Yes | — | Yes |

## Rate limits

Each role applies `rate` and `etar` to the aggregate bytes it handles across
its Flows. TCP counts payload bytes. UDP counts the encoded address plus the
payload. Values are decimal megabits per second. A value of `0` disables the
corresponding limit. Each service applies its own limits. Carrier framing,
SOCKS relay prefixes, encryption overhead and retransmissions are excluded.

## Runtime environment

Set environment variables before starting the service. Byte sizes use integer
values; duration settings use values such as `5s` or `250ms`. Vector, Portal and
Egress validate all duration settings listed below at startup, including settings
not used by the selected role or carrier. Values must be positive, valid Unicode,
and fit the duration parser and timer implementation; UDP idle must also fit
QUIC's idle-timeout limit. Invalid values fail startup with the variable name.
Only unset variables use defaults.

`NOW_QUIC_UDP_QUEUE_BYTES` is also validated once at startup by all three roles,
including TLS-only configurations. It accepts positive integer byte counts up to
the smaller of `Semaphore::MAX_PERMITS` and `u32::MAX`. The saved value bounds each
QUIC connection's UDP queue and reassembly reservations, and Vector's separate
budget for local UDP packets. Both budgets account for the encoded address
and payload. Invalid values fail startup with the variable name.
`NOW_TCP_DATA_BUF_SIZE` is likewise validated at startup by all three roles and
must be in `1..=isize::MAX`. `NOW_PORTAL_TLS_IDLE_MAX` is validated by Portal
and Egress, including configurations that do not use TLS Egress registrations.

| Variable | Default | Purpose |
|---|---|---|
| `NOW_TCP_DATA_BUF_SIZE` | `32768` | TCP copy buffer bytes |
| `NOW_TCP_DIAL_TIMEOUT` | `15s` | TCP target dial limit |
| `NOW_UDP_DIAL_TIMEOUT` | `15s` | SOCKS UDP Association setup and per-datagram Direct send limit, including any DNS lookup |
| `NOW_HANDSHAKE_TIMEOUT` | Shared Key-derived `3s`–`30s` | Transport/authentication limit |
| `NOW_FLOW_SETUP_TIMEOUT` | `20s` | Complete Flow setup operation deadline |
| `NOW_TCP_READ_TIMEOUT` | `30s` | TCP half-close completion limit |
| `NOW_UDP_IDLE_TIMEOUT` | `120s` | UDP Flow/QUIC idle limit |
| `NOW_QUIC_UDP_QUEUE_BYTES` | `4194304` | Connection-wide queue/reassembly reservation |
| `NOW_SHUTDOWN_TIMEOUT` | `5s` | Bounded drain |
| `NOW_RELOAD_INTERVAL` | `1h` | Minimum interval between supplied-certificate reload attempts |
| `NOW_SERVICE_COOLDOWN` | `3s` | Egress reconnect and failed-seed backoff |
| `NOW_EGRESS_TLS_POOL_MAX` | `128` | Maximum TLS Egress pending connections per process |
| `NOW_PORTAL_TLS_IDLE_MAX` | `128` | Portal-wide TLS Egress pending capacity |
| `NOW_TRANSPORT_MEMORY_PROFILE` | `throughput` | QUIC window profile |
| `NOW_WIREGUARD_UDP_GRO` | `1` on Linux | [WireGuard UDP receive offload](#udp-receive-offload). Set `0` to disable GRO. |
| `NOW_MORPH_TCP_PRELUDE` | `fade` | [Morph TCP Prelude policy](#tcp-morph-prelude): `fade`, `full8` or `low7` |
| `NOW_MORPH_UDP_PRELUDE` | `fade` | [Morph UDP Prelude policy](#udp-morph-prelude): `fade`, `full8` or `low7` |

### Timeout semantics

When `NOW_HANDSHAKE_TIMEOUT` is unset, each instance derives its default once
from the URL-decoded, validated Shared Key bytes:

```text
digest = HMAC-SHA256(key = SharedKey, data = "nowhere/handshake-timeout")
value = BE64(digest[0..8])
timeout = (3000 + 100 * (value % 271)) ms
```

The key is used as ASCII bytes, without hexadecimal decoding. The label is the
exact ASCII string shown, with no suffix or NUL. The 271 possible values span
3.0–30.0 seconds in 100ms steps. For example, Shared Key
`0123456789abcdef0123456789abcdef` produces `9100ms`. The same key produces the
same default in Portal, Vector, Egress, Probe and certificate fingerprint queries,
regardless of TLS/QUIC or Morph. Instances with different keys are independent.

An explicit value takes precedence, must meet the duration validation above, and
may be outside the derived range. Services save the effective value at startup.
Connections, reconnects and Flows reuse that value. Vector's SOCKS5 handshake
and TLS UDP tunnel close also use the instance value. Flow setup has a separate
20s default deadline, which can expire before a longer handshake budget.

- **Operation Deadline:** one budget for an operation, without restarting it at
  each stage. Vector TCP and UDP setup share `NOW_FLOW_SETUP_TIMEOUT` from the
  start of setup through READY, including DNS, connection acquisition, initial
  TLS/QUIC handshakes, reuse/lock and Stream-credit waits, AuthFrame and request
  writes, and result reads. Handshake stage limits also apply within that budget.
  Portal-to-Egress setup keeps one budget for selection, claim, request and
  result. Probe uses the same Vector setup operation; cleanup has its own budget.
  QUIC Egress registration uses one `NOW_HANDSHAKE_TIMEOUT` after transport
  connection, covering `open_bi`, AuthFrame write/finish and the complete reply.
  `NOW_TCP_READ_TIMEOUT` is a completion deadline for the remaining TCP direction
  after the other direction finishes normally (Half-Close). Traffic does not
  restart it; it is not a timeout on every TCP read.
- **Idle Timeout:** `NOW_UDP_IDLE_TIMEOUT` controls UDP Flow activity and QUIC
  transport idle timeouts. It does not cap the total lifetime of an active
  Flow. Fully open TCP Flows have no read-idle timeout.
- **Fixed TTL:** unused TLS Egress standby connections expire after a fixed
  `120s`, independently at Portal and Egress. Activity does not renew this TTL;
  claimed connections leave standby and follow normal Flow lifetime rules.
  UDP fragment reassembly expires after `10s`.

Setup deadlines end at READY; they do not limit established Flow lifetimes.

### QUIC window profiles

| Profile | Stream receive | Connection receive | Send window |
|---|---:|---:|---:|
| `memory` | 4 MiB | 16 MiB | 8 MiB |
| `balanced` | 4 MiB | 16 MiB | 16 MiB |
| `throughput` | 4 MiB | 32 MiB | 32 MiB |

The 4 MiB per-stream window leaves connection credit for other streams when a
reader stalls and limits out-of-order buffering on that stream. It can limit
single-stream throughput on high-RTT paths.

Portal uses a 64 KiB connection receive window before authentication and raises
it after success. Transport windows are separate from UDP application budgets
and do not represent total process memory.

### TCP Morph prelude

Morph TCP emits an [Authenticated Prelude](prelude.md). After
generating the base prelude, it replaces the last 32 bytes' low seven bits with
masked authentication data; the first 32 bytes and all highest bits retain the
selected policy.

`NOW_MORPH_TCP_PRELUDE` selects the base Prelude generation policy. The receiver
consumes the 64-byte prelude independently of that policy; this setting is not
negotiated and need not match the peer's generation policy.

The [Morph TCP Prelude specification](prelude.md#morph-tcp-prelude) defines
the three base generation policies, authentication encoding and acceptance.
TCP Fade uses randomized ASCII/low7/full8 boundaries; authentication
encoding preserves the base prefix and all highest bits.

### UDP Morph prelude

`NOW_MORPH_UDP_PRELUDE` selects `fade` (default), `full8` or `low7` for the
independent 12-byte Prelude sent once by each new Morph QUIC client socket.
Vector and Egress share this behavior. UDP Fade uses fixed 2B ASCII + 8B low7 +
2B full8 boundaries. See [Morph UDP Prelude](prelude.md#morph-udp-prelude) for
exact distributions, nonblocking send semantics and receiver compatibility.

Each policy is configured locally for the corresponding Morph client carrier.
Certificate inspection uses the TCP Prelude policy.
