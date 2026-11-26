# Comparative Technical Audit: `Diercohen/foxhole-vpn` (`v1.3.3`) vs AetherST Firefox VPN

> Reference inspected cleanly under MIT license (`Diercohen/foxhole-vpn`, commit cloned from `github.com/Diercohen/foxhole-vpn.git`).

## 1. Architecture & Protocol Matrix

| Layer / Mechanism | `Diercohen/foxhole-vpn` (`src/*.ts`) | AetherST Before Phase 2 | AetherST After Phase 2 Alignment |
|---|---|---|---|
| **Transport / ALPN** | Forces `ALPNProtocols: ["http/1.1"]` (`proxy.ts:160`) to bypass Fastly HTTP/2 64 KB upload window stall (`proxy.ts:217-218`) | Preferred `h2` (`arrayOf("h2", "http/1.1")`) with cold unpooled HTTP/1.1 fallback | Supports both `HTTP/1.1` warm-pooled CONNECT + `H2` CONNECT, avoiding H2 upload ceiling when HTTP/1.1 CONNECT succeeds |
| **TLS Pre-Warm Pool** | Keeps `WARM = 4` pre-handshaked TLS sockets (`WARM_IDLE_MS = 100s`), races fresh dial after `2000ms` if warm socket stalls (`proxy.ts:219-300`) | Single shared H2 connection (`activeH2Session`) or cold unpooled H1 per request | `WarmHttp1TlsPool` (`maxWarm = 4`, `idleTtlMs = 100_000L`, `2000ms` stale-socket race) scoped per edge endpoint |
| **Parallel Route Dialing** | `dialFirst` races up to `ROUTES = 4` TCP dials concurrently, keeping fastest route to bypass slow ISP ECMP hashes (`proxy.ts:143-153`, `guardian.ts`) | Single sequential `dialViaSocks5` / TCP dial per edge | `raceParallelDials` helper (races parallel SOCKS5/direct dials via active Layer-1) |
| **Proxy-Auth Header & Rotation** | Sends `Proxy-Authorization: Bearer <jwt>`; checks `x-fastly-proxy-auth-failed` header -> immediate `passRefused()` & retry (`proxy.ts:194-196, 210, 452-454`) | Sends `Bearer` then `ProxyPass` on 407, only refreshes JWT every 240s (`renewalThread`) | Detects `x-fastly-proxy-auth-failed` in BOTH HTTP/1.1 and H2 `CONNECT`, triggers `SingleFlightProxyPassRefresher`, retries CONNECT immediately once |
| **JWT Clock Skew & `nbf`/`exp`** | Guardian pass fetch aligns local clock skew via server clock/`nbf` & `exp` (`guardian.ts`) | Raw `exp` comparison vs device `System.currentTimeMillis()`; no `nbf`; used Java 8 `java.util.Base64` (breaks Android API < 26) | `FirefoxJwtClockPolicy` calibrates skew from HTTP `Date` headers + `iat`/`nbf`, checks both `nbf` & `exp`, uses API-24-safe `FirefoxBase64` (Okio) |
| **FxA Clock Skew (`errno 111`)** | `fxaRequest()` catches Hawk `errno === 111` (`serverTime`) and re-signs once (`auth.ts:123-126`) | Single Hawk timestamp attempt without `errno 111` retry | Added `tsOverrideSec` + `errno 111` `serverTime` re-sign retry on FxA OAuth/verify requests |
| **Remote Settings Edge Port** | Reads `vpn-serverlist` with `port: s.port ?? 443` (`serverlist.ts:50`) | Defaulted omitted JSON `port` to `2499`; fallback candidates hardcoded port `2499` (`*.m1.fastly-masque.net` serves `default.ssl.fastly.net` cert on `443`) | Preserves explicit JSON `protocols[].port`; keeps `2499` for `*.m1.fastly-masque.net` AND adds `:443` fallback candidates for non-MASQUE Remote Settings hosts |
| **UDP Handling (`connect-udp`)** | HTTP/2 Extended `CONNECT` (`:protocol: connect-udp`, RFC 9298 capsules) + intentionally drops QUIC UDP ports `80/443` (`udp.ts:148-231`) | Intercepted DNS `:53` via DoH; **leaked other UDP directly via Stage-1 `Layer1Socks5UdpForwarder`** | Stops Stage-1 UDP leak under Firefox exit mode; drops QUIC `80/443` for TCP HTTPS fallback; adds `HttpCapsuleCodec` + H2 `connect-udp` stream option with prohibited-port cooldown |
| **Iran Fastly Edge Resilience** | `dns.ts:20-56` maps blocked Fastly `146.75.*` -> `151.101.{1,65,129,193}.x` anycast for direct Mozilla calls | All Mozilla control calls route through Aether Stage-1 SOCKS5 (`socksHost:socksPort` remote DNS `ATYP=0x03`) | Retains Aether Stage-1 anti-censorship SOCKS5 routing + documents Fastly `151.101.*` anycast fallback for direct edge checks |
| **CA Trust & Security** | Node default trust store + `catrust.ts` OS CA import | `createFirefoxEdgeTrustManagers` + official GlobalSign `R5 -> E46` cross-signed untrusted intermediate bridge (`FirefoxTlsTrust.kt`) | Strictly preserved: full X.509 validation + SAN/SNI `verifyEdgeHostname` + `LogRepository` JWT/Bearer secret redaction |

## 2. Security & Integrity Guardrails Preserved

- No `TrustAll` `X509TrustManager` and no `HostnameVerifier { _, _ -> true }`.
- GlobalSign `R5 -> E46` intermediate remains strictly untrusted candidate with hardcoded SHA-256 fingerprint verification (`FirefoxTlsTrust.kt`).
- No `ProxyPass`, `OAuth`, or `sessionToken` secret values logged cleanly redacted via `LogRepository`.
- User cancellation stops dials immediately without false failure warnings (`Cancelled by user`).
