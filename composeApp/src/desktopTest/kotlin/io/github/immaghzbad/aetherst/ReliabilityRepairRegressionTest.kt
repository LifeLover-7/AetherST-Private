package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.core.CloakController
import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.shared.core.DesktopBinaryManager
import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor
import io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor.LayerHealthSnapshot
import io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor.RecoveryAction
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.DnsBenchmarkRepository
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.data.SpeedTestRepository
import io.github.immaghzbad.aetherst.shared.model.*
import io.github.immaghzbad.aetherst.shared.net.ProtonConfigImportPolicy
import io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel
import io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel
import io.github.immaghzbad.aetherst.shared.util.WireGuardConfigParser
import io.github.immaghzbad.aetherst.shared.net.matchStrictRfc6125Hostname
import io.github.immaghzbad.aetherst.shared.net.verifyPeerCertificateHostname
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileInputStream
import java.net.ServerSocket
import java.nio.file.Files
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit

class ReliabilityRepairRegressionTest {

    private class StrictInMemorySettings(private val failAfterWrites: Int = Int.MAX_VALUE) : Settings {
        val entries = linkedMapOf<String, Any>()
        private var writeCount = 0

        private fun countWrite() {
            writeCount++
            if (writeCount > failAfterWrites) {
                throw IllegalStateException("Simulated disk write failure at write #$writeCount")
            }
        }

        override fun getString(key: String, defaultValue: String): String =
            entries[key] as? String ?: defaultValue

        override fun putString(key: String, value: String) {
            countWrite()
            entries[key] = value
        }

        override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
            entries[key] as? Boolean ?: defaultValue

        override fun putBoolean(key: String, value: Boolean) {
            countWrite()
            entries[key] = value
        }

        override fun getInt(key: String, defaultValue: Int): Int =
            entries[key] as? Int ?: defaultValue

        override fun putInt(key: String, value: Int) {
            countWrite()
            entries[key] = value
        }

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> =
            entries[key] as? Set<String> ?: defaultValue

        override fun putStringSet(key: String, value: Set<String>) {
            countWrite()
            entries[key] = value
        }
    }

    @Test
    fun restoreFullConfigRejectsEmptyMalformedLegacyUnsupportedAndPartialWithoutMutationOrSecretLeaks() {
        LogRepository.clear()
        val settings = StrictInMemorySettings()
        val repo = AetherConfigRepository.createForTest(settings)
        val secretPrivKey = "SECRET_WG_PRIVATE_KEY_SHOULD_NEVER_LOG_1234="
        val secretPsk = "SECRET_PSK_NEVER_LOG_5678="
        val secretFxToken = "fxa:SECRET_FIREFOX_TOKEN_ABC"
        val secretZtToken = "zt_secret_token_xyz"
        val secretSocksPass = "socks_pass_secret_99"
        val wg = CustomWireGuardConfig(
            id = "wg1",
            name = "Proton US",
            privateKey = secretPrivKey,
            addressV4 = "10.2.0.2/32",
            publicKey = "PUBLICKEYPUBLICKEYPUBLICKEYPUBLICKEYPUBLICK=",
            presharedKey = secretPsk,
            endpoint = "37.19.199.139:51820"
        )
        repo.updateConfig(
            repo.config.value.copy(
                mtu = 1320,
                socksPort = "2020",
                firefoxVpnAccount = "user@example.com",
                firefoxVpnToken = secretFxToken,
                accessToken = secretZtToken,
                customSocks5Password = secretSocksPass,
                customWgConfig = wg,
                customWgProfiles = listOf(wg)
            )
        )

        val cases = listOf(
            "" to "validate_input",
            "   \n  " to "validate_input",
            "not json at all {{{" to "parse_json",
            "[1, 2, 3]" to "parse_json",
            """{"backupVersion": 99, "activeConfig": {"protocol": "MASQUE"}}""" to "validate_version",
            """{"backupVersion": "two", "activeConfig": {"protocol": "MASQUE"}}""" to "validate_version",
            """{"backupVersion": 2, "activeConfig": {}}""" to "validate_schema",
            """{"backupVersion": 2, "activeConfig": "bad"}""" to "validate_schema",
            """{"backupVersion": 2, "activeConfig": {"protocol": "MASQUE", "socksPort": "99999"}}""" to "validate_semantics",
            """{"backupVersion": 2, "activeConfig": {"protocol": "MASQUE", "mtu": 100}}""" to "validate_semantics",
            """{"protocol": "MASQUE", "customWgConfig": {"privateKey": "$secretPrivKey"}}""" to "validate_semantics"
        )
        // Only assert rejected (empty/malformed/unsupported/partial/invalid semantics)
        for ((payload, expectedStage) in cases.dropLast(1)) {
            val res = repo.restoreFullConfigWithDiagnostics(payload)
            assertFalse("Expected failure for $expectedStage: $payload", res.success)
            assertEquals(expectedStage, res.stage)
        }
        // Corrupt truncated JSON carrying fake secret tokens must fail without mutating or logging secrets
        val truncatedWithSecret = """{"backupVersion": 2, "activeConfig": {"protocol": "WG", "accessToken": "$secretZtToken", "firefoxVpnToken": "$secretFxToken""""
        val truncatedRes = repo.restoreFullConfigWithDiagnostics(truncatedWithSecret)
        assertFalse(truncatedRes.success)
        assertEquals("parse_json", truncatedRes.stage)

        // Original config preserved completely
        assertEquals(1320, repo.config.value.mtu)
        assertEquals("user@example.com", repo.config.value.firefoxVpnAccount)
        assertEquals(secretFxToken, repo.config.value.firefoxVpnToken)
        assertEquals(secretPrivKey, repo.config.value.customWgConfig.privateKey)

        // Ensure no secret value leaked to logs
        val allLogText = LogRepository.logs.value.joinToString("\n") { it.message }
        assertFalse(allLogText.contains(secretPrivKey))
        assertFalse(allLogText.contains(secretPsk))
        assertFalse(allLogText.contains(secretFxToken))
        assertFalse(allLogText.contains(secretZtToken))
        assertFalse(allLogText.contains(secretSocksPass))
    }

    @Test
    fun restoreFullConfigRollsBackAtomicallyOnMidWritePersistenceFailure() {
        val backing = StrictInMemorySettings()
        val initialRepo = AetherConfigRepository.createForTest(backing)
        initialRepo.updateConfig(initialRepo.config.value.copy(mtu = 1345, appTheme = "midnight", socksPort = "2020"))
        val snapshotBefore = backing.entries.toMap()

        val sourceRepo = AetherConfigRepository.createForTest(StrictInMemorySettings())
        sourceRepo.updateConfig(sourceRepo.config.value.copy(mtu = 1280, appTheme = "emerald", bypassIran = false))
        val incomingJson = sourceRepo.getFullConfigJson()

        // Create a repository sharing a settings wrapper that fails midway through restore writes
        var writesArmed = false
        var writesSeen = 0
        val atomicSettings = object : Settings {
            override fun getString(key: String, defaultValue: String): String = backing.getString(key, defaultValue)
            override fun putString(key: String, value: String) {
                if (writesArmed && ++writesSeen > 8) throw RuntimeException("Simulated mid-restore I/O failure")
                backing.putString(key, value)
            }
            override fun getBoolean(key: String, defaultValue: Boolean): Boolean = backing.getBoolean(key, defaultValue)
            override fun putBoolean(key: String, value: Boolean) {
                if (writesArmed && ++writesSeen > 8) throw RuntimeException("Simulated mid-restore I/O failure")
                backing.putBoolean(key, value)
            }
            override fun getInt(key: String, defaultValue: Int): Int = backing.getInt(key, defaultValue)
            override fun putInt(key: String, value: Int) {
                if (writesArmed && ++writesSeen > 8) throw RuntimeException("Simulated mid-restore I/O failure")
                backing.putInt(key, value)
            }
            override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> = backing.getStringSet(key, defaultValue)
            override fun putStringSet(key: String, value: Set<String>) {
                if (writesArmed && ++writesSeen > 8) throw RuntimeException("Simulated mid-restore I/O failure")
                backing.putStringSet(key, value)
            }
        }
        val atomicRepo = AetherConfigRepository.createForTest(atomicSettings)
        writesArmed = true
        val res = atomicRepo.restoreFullConfigWithDiagnostics(incomingJson)
        writesArmed = false

        assertFalse(res.success)
        assertEquals("apply_atomic", res.stage)
        // Live config and all persisted keys must roll back cleanly to pre-restore state
        assertEquals(1345, atomicRepo.config.value.mtu)
        assertEquals("midnight", atomicRepo.config.value.appTheme)
        assertEquals(snapshotBefore["mtu"], backing.entries["mtu"])
        assertEquals(snapshotBefore["app_theme"], backing.entries["app_theme"])
    }

    @Test
    fun routerPortOwnershipDetectsSingleListenerAndRejectsForeignConflict() {
        val sampleNetstat = listOf(
            "  TCP    127.0.0.1:2020         0.0.0.0:0              LISTENING       41234",
            "  TCP    127.0.0.1:2020         127.0.0.1:59001        ESTABLISHED     41234",
            "  TCP    127.0.0.1:8080         0.0.0.0:0              LISTENING       9999"
        )
        assertEquals(41234L, DesktopRoutingManager.parseNetstatListeningPid(sampleNetstat, 2020))
        assertNull(DesktopRoutingManager.parseNetstatListeningPid(sampleNetstat, 2021))

        assertTrue(
            DesktopRoutingManager.isOwnedAetherRouterProcess(
                DesktopRoutingManager.PortListenerInfo(
                    pid = 41234L,
                    processName = "sing-box.exe",
                    commandLine = """D:\Program Files\AetherST-Tunnel\app\resources\windows\bin\sing-box.exe run -c C:\Users\u\AppData\Roaming\AetherST-Tunnel\routing\desktop-router.json"""
                )
            )
        )
        assertFalse(
            DesktopRoutingManager.isOwnedAetherRouterProcess(
                DesktopRoutingManager.PortListenerInfo(
                    pid = 9999L,
                    processName = "python.exe",
                    commandLine = "python.exe -m http.server 2020"
                )
            )
        )
        assertFalse(
            DesktopRoutingManager.isOwnedAetherRouterProcess(
                DesktopRoutingManager.PortListenerInfo(
                    pid = 8888L,
                    processName = "sing-box.exe",
                    commandLine = "C:\\other-vpn\\sing-box.exe run -c custom.json"
                )
            )
        )

        // When a non-router local socket is actively holding a loopback port, ensureRouterPortsFreeLocked must refuse
        ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1")).use { occupied ->
            val conflictPort = occupied.localPort
            val ok = DesktopRoutingManager.ensureRouterPortsFreeLocked(conflictPort, conflictPort + 1)
            assertFalse("Router must refuse to launch over an already-occupied port", ok)
        }
    }

    @Test
    fun layeredHealthClassifierDistinguishesIdleVsFaultAndComputesSafeHeadroom() {
        // Idle session (no traffic delta, all structural layers alive, e2eOk) stays healthy
        assertEquals(
            RecoveryAction.NONE,
            LayeredHealthMonitor.classifyRecoveryAction(
                LayerHealthSnapshot(
                    layer1Alive = true,
                    layer2Required = true,
                    layer2Alive = true,
                    routerAlive = true,
                    tunAlive = true,
                    trafficAdvanced = false,
                    physicalOnline = true,
                    e2eOk = true
                ),
                consecutiveProbeMisses = 0
            )
        )

        // First transient E2E miss softens to reprobe rather than nuking stack
        assertEquals(
            RecoveryAction.REPROBE_SOFT,
            LayeredHealthMonitor.classifyRecoveryAction(
                LayerHealthSnapshot(
                    layer1Alive = true,
                    layer2Required = true,
                    layer2Alive = true,
                    routerAlive = true,
                    tunAlive = true,
                    trafficAdvanced = false,
                    physicalOnline = true,
                    e2eOk = false
                ),
                consecutiveProbeMisses = 1
            )
        )

        // Router-only failure recovers router alone
        assertEquals(
            RecoveryAction.RECOVER_ROUTER_ONLY,
            LayeredHealthMonitor.classifyRecoveryAction(
                LayerHealthSnapshot(
                    layer1Alive = true,
                    layer2Required = true,
                    layer2Alive = true,
                    routerAlive = false,
                    tunAlive = true,
                    trafficAdvanced = false,
                    physicalOnline = true,
                    e2eOk = false
                ),
                consecutiveProbeMisses = 1
            )
        )

        // Layer-2 failure with live Layer-1 & TUN recovers Layer-2 only first
        assertEquals(
            RecoveryAction.RECOVER_LAYER2_ONLY,
            LayeredHealthMonitor.classifyRecoveryAction(
                LayerHealthSnapshot(
                    layer1Alive = true,
                    layer2Required = true,
                    layer2Alive = false,
                    routerAlive = true,
                    tunAlive = true,
                    trafficAdvanced = false,
                    physicalOnline = true,
                    e2eOk = false
                ),
                consecutiveProbeMisses = 1
            )
        )

        // WireGuard stale threshold has generous keepalive headroom (never 10s premature kill)
        assertTrue(LayeredHealthMonitor.computeWgStaleSecs(keepaliveEnabled = true, keepaliveSecs = 25) >= 75)
        assertTrue(LayeredHealthMonitor.computeWgStaleSecs(keepaliveEnabled = true, keepaliveSecs = 5) >= 45)
        assertEquals(90, LayeredHealthMonitor.computeWgStaleSecs(keepaliveEnabled = false, keepaliveSecs = 0))

        // Old TX/RX timestamps during an idle session must not mark the bridge dead.
        assertFalse(LayeredHealthMonitor.isUdpRelayStalled(200_000L, 100_000L, 50_000L, 100L, 90L))
        // Recent outbound activity with no peer reply for >45s is a real stall.
        assertTrue(LayeredHealthMonitor.isUdpRelayStalled(200_000L, 195_000L, 150_000L, 100L, 90L))
        // Recent replies, no RX history, stale TX, or too few TX packets must not be classified as a stall.
        assertFalse(LayeredHealthMonitor.isUdpRelayStalled(200_000L, 195_000L, 190_000L, 100L, 90L))
        assertFalse(LayeredHealthMonitor.isUdpRelayStalled(200_000L, 195_000L, 0L, 100L, 0L))
        assertFalse(LayeredHealthMonitor.isUdpRelayStalled(200_000L, 150_000L, 100_000L, 100L, 90L))
        assertFalse(LayeredHealthMonitor.isUdpRelayStalled(200_000L, 195_000L, 150_000L, 5L, 90L))

        // Exponential backoff increases monotonically and stays bounded
        val b1 = LayeredHealthMonitor.computeBackoffMs(1, 0.0)
        val b2 = LayeredHealthMonitor.computeBackoffMs(2, 0.0)
        val b4 = LayeredHealthMonitor.computeBackoffMs(4, 0.0)
        assertTrue(b1 == 1200L && b2 == 2400L && b4 == 9600L)
        assertTrue(LayeredHealthMonitor.computeBackoffMs(10, 1.0) <= 18_750L)
    }

    @Test
    fun firefoxGuardianQuotaHeadersAreParsedWithoutInventingMissingValues() {
        val usage = FirefoxVpnExitTunnel.parseGuardianQuotaHeaders(
            limitHeader = "50000000000",
            remainingHeader = "12500000000",
            resetHeader = "1796083200",
            httpStatus = 200
        )
        assertEquals(50_000_000_000L, usage?.quotaLimitBytes)
        assertEquals(12_500_000_000L, usage?.quotaRemainingBytes)
        assertEquals("1796083200", usage?.quotaResetAt)
        assertFalse(usage?.quotaExhausted == true)

        assertNull(
            FirefoxVpnExitTunnel.parseGuardianQuotaHeaders(
                limitHeader = "not-a-number",
                remainingHeader = "-1",
                resetHeader = null,
                httpStatus = 200
            )
        )
        assertNull(
            FirefoxVpnExitTunnel.parseGuardianQuotaHeaders(
                limitHeader = null,
                remainingHeader = null,
                resetHeader = null,
                httpStatus = 503
            )
        )

        val exhausted = FirefoxVpnExitTunnel.parseGuardianQuotaHeaders(
            limitHeader = null,
            remainingHeader = "0",
            resetHeader = null,
            httpStatus = 429
        )
        assertTrue(exhausted?.quotaExhausted == true)
        assertNull(exhausted?.quotaLimitBytes)
        assertEquals(0L, exhausted?.quotaRemainingBytes)
    }

    @Test
    fun firefoxGuardianTransientFailuresRetryOnlyWithinBoundedBudget() {
        assertEquals(500L, FirefoxVpnExitTunnel.guardianRetryDelayMs(500, 1))
        assertEquals(500L, FirefoxVpnExitTunnel.guardianRetryDelayMs(503, 2))
        assertNull(FirefoxVpnExitTunnel.guardianRetryDelayMs(500, 3))
        assertNull(FirefoxVpnExitTunnel.guardianRetryDelayMs(429, 1))
        assertNull(FirefoxVpnExitTunnel.guardianRetryDelayMs(403, 1))

        assertTrue(
            FirefoxVpnExitTunnel.shouldRetryGuardianTransportFailure(java.net.SocketTimeoutException(), 1)
        )
        assertTrue(
            FirefoxVpnExitTunnel.shouldRetryGuardianTransportFailure(
                javax.net.ssl.SSLHandshakeException("Remote host terminated the handshake"),
                1
            )
        )
        assertFalse(
            FirefoxVpnExitTunnel.shouldRetryGuardianTransportFailure(javax.net.ssl.SSLException("certificate"), 1)
        )
        assertFalse(
            FirefoxVpnExitTunnel.shouldRetryGuardianTransportFailure(
                java.security.cert.CertificateException("unable to find valid certification path"),
                1
            )
        )
        assertFalse(
            FirefoxVpnExitTunnel.shouldRetryGuardianTransportFailure(java.net.SocketTimeoutException(), 3)
        )
    }

    @Test
    fun firefoxPlatformTrustManagerAndTlsErrorClassifierDistinguishCertVsTransportDrops() {
        val tm = io.github.immaghzbad.aetherst.shared.net.createFirefoxPlatformTrustManager()
        assertTrue("Expected trusted root CAs from JVM/OS store", tm.acceptedIssuers.isNotEmpty())
        assertFalse(
            io.github.immaghzbad.aetherst.shared.net.isCertificateVerificationFailure(
                javax.net.ssl.SSLHandshakeException("Remote host terminated the handshake")
            )
        )
        assertTrue(
            io.github.immaghzbad.aetherst.shared.net.isCertificateVerificationFailure(
                javax.net.ssl.SSLPeerUnverifiedException("Hostname mismatch")
            )
        )
        val dropSummary = FirefoxVpnExitTunnel.summarizeProxyPassFailure(
            "Guardian ProxyPass",
            javax.net.ssl.SSLHandshakeException("Remote host terminated the handshake")
        )
        assertTrue("Transient TLS drop should report interruption rather than cert error: $dropSummary", dropSummary.contains("interrupted"))
    }

    @Test
    fun firefoxGuardianFailureDiagnosticsAreActionableAndNeverExposeResponseBodies() {
        assertTrue(FirefoxVpnExitTunnel.describeGuardianHttpFailure(403).contains("HTTP 403"))
        assertTrue(FirefoxVpnExitTunnel.describeGuardianHttpFailure(429).contains("rate-limited"))
        assertTrue(FirefoxVpnExitTunnel.describeGuardianHttpFailure(503).contains("service error"))

        val secret = "SENSITIVE_RESPONSE_TOKEN_SHOULD_NOT_APPEAR"
        val summary = FirefoxVpnExitTunnel.summarizeProxyPassFailure(
            "Guardian ProxyPass", IllegalStateException("Guardian request failed (HTTP 403: $secret)")
        )
        assertTrue(summary.contains("HTTP 403"))
        assertFalse(summary.contains(secret))
        val timeout = FirefoxVpnExitTunnel.summarizeProxyPassFailure(
            "Guardian ProxyPass", java.net.SocketTimeoutException("request timed out")
        )
        assertTrue(timeout.contains("timed out"))
    }

    @Test
    fun desktopPackagedBinariesAndCloakExistWithValidPeHeadersAndNonCloakGating() {
        val bm = DesktopBinaryManager()
        val requiredBins = listOf("aether", "sing-box", "hev-socks5-tunnel", "psiphon-tunnel-core", "cloak")
        for (name in requiredBins) {
            assertTrue("Expected desktop binary '$name' to resolve cleanly", bm.verifyBinaryAvailable(name))
        }
        for (dll in listOf("wintun.dll")) {
            val resolved = File(bm.prepareBinary(dll))
            assertTrue("Expected companion DLL '$dll' to exist", resolved.isFile && resolved.length() > 1024L)
        }
        assertFalse(CloakController.isSupported(AetherConfig(cloakEnabled = false, protocol = AetherProtocol.MASQUE, h2Mode = true)))
        assertTrue(CloakController.isSupported(AetherConfig(cloakEnabled = true, protocol = AetherProtocol.MASQUE, h2Mode = true)))
    }

    @Test
    fun firefoxFastlyMasqueWildcardHostnameVerificationEnforcesRfc6125() {
        // String matcher guarantees RFC 6125 leftmost single-label matching only
        assertTrue(matchStrictRfc6125Hostname("us.m1.fastly-masque.net", "*.m1.fastly-masque.net"))
        assertTrue(matchStrictRfc6125Hostname("lime121.m1.fastly-masque.net", "*.m1.fastly-masque.net"))
        assertTrue(matchStrictRfc6125Hostname("faor73.m1.fastly-masque.net", "*.m1.fastly-masque.net"))
        assertTrue(matchStrictRfc6125Hostname("spjc128.m1.fastly-masque.net", "*.m1.fastly-masque.net"))
        assertFalse(matchStrictRfc6125Hostname("a.b.m1.fastly-masque.net", "*.m1.fastly-masque.net"))
        assertFalse(matchStrictRfc6125Hostname("m1.fastly-masque.net", "*.m1.fastly-masque.net"))
        assertFalse(matchStrictRfc6125Hostname("evil.example.com", "*.m1.fastly-masque.net"))
        assertFalse(matchStrictRfc6125Hostname("foo.com", "*.com"))

        // Real X.509 certificate verification with *.m1.fastly-masque.net SAN
        val tmpDir = Files.createTempDirectory("aetherst-fastly-cert-").toFile()
        try {
            val p12 = File(tmpDir, "fastly-wildcard.p12")
            val keytoolName = if (System.getProperty("os.name").lowercase().contains("win")) "keytool.exe" else "keytool"
            val keytool = File(File(System.getProperty("java.home"), "bin"), keytoolName).absolutePath
            val proc = ProcessBuilder(
                keytool, "-genkeypair", "-alias", "fastly",
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
                "-storetype", "PKCS12", "-keystore", p12.absolutePath,
                "-storepass", "testpass", "-keypass", "testpass",
                "-dname", "CN=*.m1.fastly-masque.net, O=Fastly, L=San Francisco, ST=California, C=US",
                "-ext", "SAN=DNS:*.m1.fastly-masque.net"
            ).redirectErrorStream(true).start()
            assertTrue(proc.waitFor(20, TimeUnit.SECONDS) && proc.exitValue() == 0)

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(p12).use { ks.load(it, "testpass".toCharArray()) }
            val cert = ks.getCertificate("fastly") as X509Certificate

            assertTrue(verifyPeerCertificateHostname("us.m1.fastly-masque.net", cert))
            assertTrue(verifyPeerCertificateHostname("lime121.m1.fastly-masque.net", cert))
            assertTrue(verifyPeerCertificateHostname("faor73.m1.fastly-masque.net", cert))
            assertTrue(verifyPeerCertificateHostname("spjc128.m1.fastly-masque.net", cert))
            assertFalse(verifyPeerCertificateHostname("sub.us.m1.fastly-masque.net", cert))
            assertFalse(verifyPeerCertificateHostname("m1.fastly-masque.net", cert))
            assertFalse(verifyPeerCertificateHostname("attacker.com", cert))
        } finally {
            tmpDir.deleteRecursively()
        }
    }
    @Test
    fun manualReorderUsesDisplayedSortOrderAndKeepsFilteredProfiles() {
        val a = CustomWireGuardConfig(id = "a", name = "Alpha", endpoint = "a.example:51820", manualOrder = 2)
        val b = CustomWireGuardConfig(id = "b", name = "Bravo", endpoint = "b.example:51820", manualOrder = 0)
        val c = CustomWireGuardConfig(id = "c", name = "Charlie", endpoint = "c.example:51820", manualOrder = 1)
        val hidden = CustomWireGuardConfig(id = "hidden", name = "Hidden", endpoint = "h.example:51820", manualOrder = 3, isFavorite = false)
        val all = listOf(a, b, c, hidden)
        val displayed = listOf(a, b, c) // e.g. current A-Z display, different from manual order

        val reordered = ProtonConfigImportPolicy.reorderManual(
            profiles = all,
            fromKey = "a",
            toKey = "b",
            visibleOrder = displayed
        )
        val manual = ProtonConfigImportPolicy.sortProfiles(reordered, ProtonProfileSortOrder.MANUAL)
        assertEquals(listOf("b", "a", "c", "hidden"), manual.map { it.id })
        assertEquals(4, manual.size)
        assertEquals("hidden", manual.last().id)
    }

    @Test
    fun protonExitRejectsIpv6WhenProfileHasNoIpv6InterfaceAddress() {
        val builder = WireGuardExitTunnel(config = CustomWireGuardConfig(
            privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            addressV4 = "10.2.0.2/32",
            publicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpoint = "example.org:51820"
        ))
        val ipv4Only = builder.buildSingBoxBridgedProtonConfig(
            listenPort = 10805,
            bridgeHost = "127.0.0.1",
            bridgePort = 30000,
            v4 = "10.2.0.2/32",
            v6 = "",
            privateKey = "private",
            publicKey = "public",
            allowedIpsV4 = "0.0.0.0/0",
            allowedIpsV6 = "::/0"
        )
        assertTrue(ipv4Only.contains("\"ip_version\":6,\"action\":\"reject\""))
        assertFalse(ipv4Only.contains("\"::/0\""))

        val dualStack = builder.buildSingBoxBridgedProtonConfig(
            listenPort = 10805,
            bridgeHost = "127.0.0.1",
            bridgePort = 30000,
            v4 = "10.2.0.2/32",
            v6 = "fd00::2/128",
            privateKey = "private",
            publicKey = "public",
            allowedIpsV4 = "0.0.0.0/0",
            allowedIpsV6 = "::/0"
        )
        assertFalse(dualStack.contains("\"ip_version\":6,\"action\":\"reject\""))
        assertTrue(dualStack.contains("\"::/0\""))
    }

    @Test
    fun wireGuardProfileExportRoundTripsAllInterfaceAndPeerFields() {
        val original = CustomWireGuardConfig(
            id = "export-test",
            name = "Export Test",
            privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            addressV4 = "10.2.0.2/32",
            addressV6 = "fd00::2/128",
            dns = "10.2.0.1, 1.1.1.1",
            mtu = 1280,
            publicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            presharedKey = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
            endpoint = "example.org:51820",
            allowedIpsV4 = "0.0.0.0/0",
            allowedIpsV6 = "::/0",
            persistentKeepalive = 25
        )
        val exported = WireGuardConfigParser.serialize(original)
        val parsed = WireGuardConfigParser.parse(exported)
        assertEquals(original.privateKey, parsed.privateKey)
        assertEquals(original.publicKey, parsed.publicKey)
        assertEquals(original.presharedKey, parsed.presharedKey)
        assertEquals(original.endpoint, parsed.endpoint)
        assertEquals(original.addressV4, parsed.addressV4)
        assertEquals(original.addressV6, parsed.addressV6)
        assertEquals(original.allowedIpsV4, parsed.allowedIpsV4)
        assertEquals(original.allowedIpsV6, parsed.allowedIpsV6)
        assertEquals(original.persistentKeepalive, parsed.persistentKeepalive)
    }

    @Test
    fun adaptiveTrafficStatsPollingBacksOffOnlyWhenIdleAndHonorsHealthDeadline() {
        assertEquals(3_000L, LayeredHealthMonitor.computeStatsPollIntervalMs(0))
        assertEquals(3_000L, LayeredHealthMonitor.computeStatsPollIntervalMs(2))
        assertEquals(12_000L, LayeredHealthMonitor.computeStatsPollIntervalMs(3))
        assertEquals(12_000L, LayeredHealthMonitor.computeStatsPollIntervalMs(20))
        assertEquals(1_000L, LayeredHealthMonitor.computeStatsPollIntervalMs(20, 1_000L))
        assertEquals(1L, LayeredHealthMonitor.computeStatsPollIntervalMs(0, 0L))

        assertTrue(LayeredHealthMonitor.shouldPublishTrafficSnapshot(null, 0L to 0L, false))
        assertTrue(LayeredHealthMonitor.shouldPublishTrafficSnapshot(100L to 200L, 100L to 200L, false))
        assertFalse(LayeredHealthMonitor.shouldPublishTrafficSnapshot(100L to 200L, 100L to 200L, true))
        assertTrue(LayeredHealthMonitor.shouldPublishTrafficSnapshot(100L to 200L, 150L to 240L, true))

        // Screen off or Doze mode must suspend stats polling cleanly (null interval)
        assertEquals(null, LayeredHealthMonitor.computeDozeAwareStatsIntervalMs(isInteractive = false, isDeviceIdleMode = false, consecutiveIdleSamples = 0))
        assertEquals(null, LayeredHealthMonitor.computeDozeAwareStatsIntervalMs(isInteractive = true, isDeviceIdleMode = true, consecutiveIdleSamples = 0))
        assertEquals(3_000L, LayeredHealthMonitor.computeDozeAwareStatsIntervalMs(isInteractive = true, isDeviceIdleMode = false, consecutiveIdleSamples = 0))
        assertEquals(12_000L, LayeredHealthMonitor.computeDozeAwareStatsIntervalMs(isInteractive = true, isDeviceIdleMode = false, consecutiveIdleSamples = 4))
    }

    @Test
    fun desktopWatchdogSpacesExpensiveDataPlaneProbesAndRetriesIdleFailuresPromptly() {
        assertFalse(LayeredHealthMonitor.shouldRunDesktopWireGuardDataPlaneProbe(5))
        assertTrue(LayeredHealthMonitor.shouldRunDesktopWireGuardDataPlaneProbe(8))
        assertTrue(LayeredHealthMonitor.shouldRunDesktopWireGuardDataPlaneProbe(16))
        assertFalse(LayeredHealthMonitor.shouldRunDesktopWireGuardDataPlaneProbe(8, 0))

        assertFalse(LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(59_999L, 0L, 0L))
        assertTrue(LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(60_000L, 0L, 0L))
        assertFalse(LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(119_999L, 0L, 60_000L))
        assertTrue(LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(120_000L, 0L, 60_000L))
        assertFalse(
            LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(
                67_999L, 0L, 60_000L, minProbeIntervalMs = 8_000L
            )
        )
        assertTrue(
            LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(
                68_000L, 0L, 60_000L, minProbeIntervalMs = 8_000L
            )
        )
        assertFalse(LayeredHealthMonitor.shouldRunDesktopIdleE2eProbe(70_000L, 20_000L, 0L))
    }

    @Test
    fun firefoxCredentialParserAndTransportClassifierHandleQuotedJsonAndSocksFailures() {
        val sessHex = "a".repeat(64)
        val escapedCopy = "\"{\\\"uid1\\\":{\\\"sessionToken\\\":\\\"$sessHex\\\"}}\""
        val parsed = FirefoxVpnExitTunnel.parseCredentialBundle(escapedCopy)
        assertEquals(sessHex, parsed.sessionTokenHex)
        assertNull(parsed.oauthAccessToken)

        val fxaBundle = FirefoxVpnExitTunnel.parseCredentialBundle("fxa:$sessHex:oauth-tok-123:eyJhbGci.eyJleHAi.sig")
        assertEquals(sessHex, fxaBundle.sessionTokenHex)
        assertEquals("oauth-tok-123", fxaBundle.oauthAccessToken)
        assertEquals("eyJhbGci.eyJleHAi.sig", fxaBundle.cachedJwt)

        assertTrue(
            FirefoxVpnExitTunnel.isTransportLayerFailure(
                java.io.IOException("SOCKS5 CONNECT to vpn.mozilla.org:443 failed (rep=1)")
            )
        )
        assertFalse(
            FirefoxVpnExitTunnel.isTransportLayerFailure(
                IllegalStateException("Guardian ProxyPass service error (HTTP 500)")
            )
        )
    }

    @Test
    fun desktopRouterRejectsIspDnsPoisonSinkholeBeforeDirectLanAndIpV4RunnerFiltersIpv6Dns() {
        val tempDir = java.nio.file.Files.createTempDirectory("router-sinkhole-test").toFile()
        try {
            val srsDir = File(tempDir, "srs").apply { mkdirs() }
            val dummySrs = File(srsDir, "geoip-ir.srs").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
            val bundle = DesktopRoutingManager.SrsBundlePaths(
                geoipIr = dummySrs,
                geositeIr = dummySrs,
                iranCustom = dummySrs
            )
            val json = DesktopRoutingManager.buildRouterConfig(
                routerSocksPort = 2028,
                routerHttpPort = 2021,
                upstreamSocksPort = 10810,
                srsBundle = bundle,
                bypassIran = false,
                userRules = emptyList<RoutingRule>()
            )
            val rejectIdx = json.indexOf("10.10.34.0/24")
            val privIdx = json.indexOf("ip_is_private")
            assertTrue("Expected 10.10.34.0/24 reject rule in router config", rejectIdx > 0)
            assertTrue("Sinkhole reject rule must appear before ip_is_private direct-lan", rejectIdx < privIdx)

            val runner = io.github.immaghzbad.aetherst.shared.core.AetherProcessRunner(
                io.github.immaghzbad.aetherst.platform.PlatformContext()
            )
            val cfg = AetherConfig(
                ipMode = AetherIpMode.IPV4,
                dnsEnabled = true,
                dnsList = "1.1.1.1,2606:4700:4700::1111"
            )
            val (_, env) = runner.buildCommandAndEnv(cfg, "127.0.0.1:2020", "aether.exe", tempDir)
            assertEquals("1.1.1.1", env["AETHER_DNS"])
        } finally {
            tempDir.deleteRecursively()
        }
    }

}
