# AetherST reviewed integration patch (based on Gemini ZIP + latest 2026-11-23 logs)

## What is included

This is a **source patch bundle**, not a complete project and not a built APK.

Included files are placed at their correct repository-relative paths:
- `composeApp/src/commonMain/.../AetherConfig.kt`
- `composeApp/src/commonMain/.../AetherConfigRepository.kt`
- `composeApp/src/commonMain/.../WireGuardConfigParser.kt`
- `composeApp/src/commonMain/.../WireGuardExitTunnel.kt`
- `composeApp/src/commonMain/.../FirefoxVpnExitTunnel.kt`
- `app/build.gradle.kts`

## Important findings and changes

1. Proton sing-box config JSON uses the v1.12+ typed DNS schema (`type: tcp`) and endpoint-based WireGuard format. The latest logs show the runtime executable rejects `dns.servers[0].type`, which means the executable actually being run is not schema-compatible with the JSON (most likely a stale/older binary). Do **not** remove `type` from the JSON to hide this error.
2. `app/build.gradle.kts` now uses a version marker so an existing >1 MiB old executable is no longer silently retained. It also extracts to a temporary file and accepts both `sing-box` and `.../sing-box` tar entry names.
3. `WireGuardExitTunnel` now runs `<binary> version`, only enables sing-box methods when the runtime reports exactly `1.14.4`, but preserves the raw binary path to locate the sibling `libaether.so` for Native Method 2.
4. Native Method 2's log proves that its Aether process successfully established the Proton peer and reported a US exit IP. The old Kotlin verifier then used plain HTTP to an IP literal on port 80 and silently returned `null`. The verifier now uses SOCKS5 domain CONNECT + HTTPS + SNI + normal platform certificate/hostname verification against `www.cloudflare.com/cdn-cgi/trace`, and logs the actual failure cause.
5. Firefox VPN TLS validation remains strict. The new wrapper logs the presented certificate chain when Android rejects it, but does not disable validation or trust an unknown CA. The latest log shows Guardian JWT issuance succeeds and all five Fastly Edge TLS handshakes fail with `Trust anchor for certification path not found`; the missing trust anchor must be identified from the logged chain before adding any CA.

## Files from Gemini ZIP intentionally NOT included

Do **not** copy these Gemini files into `composeApp/src/androidMain`:
- `composeApp/src/androidMain/kotlin/io/github/immaghzbad/aetherst/service/AetherVpnService.kt`
- `composeApp/src/androidMain/kotlin/io/github/immaghzbad/aetherst/shared/controller/ConnectionController.app.kt`

The original repository already defines these same fully-qualified classes in the `:app` module (`app/src/main/java/.../service/AetherVpnService.kt` and `app/src/main/java/.../core/ConnectionController.kt`). Copying the extra copies into `:composeApp` can create duplicate-class problems. Also, Gemini's lifecycle edits remove/alter synchronization and teardown sequencing; they are unrelated to the failures in the supplied logs and should not be merged without a separate lifecycle review.

## Apply

1. Make a Git branch or commit current work first.
2. Unzip this bundle at the repository root, preserving folders, and overwrite the included files.
3. Remove any previously copied duplicate Gemini files under `composeApp/src/androidMain/.../AetherVpnService.kt` and `.../ConnectionController.app.kt` (only those accidental duplicate copies; keep the original app-module files).
4. Delete any old `app/src/main/jniLibs/arm64-v8a/libsing-box.so` if it was committed/retained. The updated Gradle marker logic will download and replace it on the next Gradle configuration. Confirm the build log says it installed sing-box v1.14.4.
5. Build a fresh APK and reinstall it. Clear app data only if the old APK's private `files/bin/sing-box` fallback still remains and is being selected; do not delete `aether.toml` unless you have backed up and protected the credentials.

## Verification order

A. Test the base Layer-1 WG only.
B. Test Proton using Native Method 2. Expected log: `Runtime sing-box version=...`; if it is not 1.14.4, sing-box methods are skipped and native Aether is attempted. Expected successful verification: `HTTPS exit probe through SOCKS succeeded: <IP> (US)` followed by `Method 2 connected!`.
C. Test Proton sing-box Method 1A/1B/3 only after runtime sing-box version reports 1.14.4. The config should no longer fail with `unknown field "type"`; any subsequent error is a new schema/runtime/relay issue and must be diagnosed from its exact log.
D. Test Firefox VPN. The next log should include the certificate subject/issuer chain for each Fastly host. Keep strict TLS validation enabled. Do not add a CA unless its identity and fingerprint are verified from a trusted Mozilla/Fastly source.

## Limits

This patch has been statically reviewed against the supplied source and log. It has **not** been built with your Android SDK/NDK, run on your handset, or tested against your specific Proton and Mozilla accounts. A successful build and real device logs are still required. It cannot guarantee a zero-bug project without runtime testing.
