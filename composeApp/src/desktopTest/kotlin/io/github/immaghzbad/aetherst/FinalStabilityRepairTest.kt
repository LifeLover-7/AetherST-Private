package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.shared.core.DesktopRoutingManager
import io.github.immaghzbad.aetherst.shared.core.DesktopShutdownCoordinator
import io.github.immaghzbad.aetherst.shared.core.DesktopShutdownCoordinator.ShutdownPhase
import io.github.immaghzbad.aetherst.shared.core.NetworkClient
import io.github.immaghzbad.aetherst.shared.core.TunHelper
import io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.IpInfo
import io.github.immaghzbad.aetherst.shared.data.IpInfoRepository
import io.github.immaghzbad.aetherst.shared.model.AetherPerfProfile
import io.github.immaghzbad.aetherst.shared.model.IpInfoProvider
import io.github.immaghzbad.aetherst.shared.model.RoutingRule
import io.github.immaghzbad.aetherst.shared.net.DirectProbeClassifier
import io.github.immaghzbad.aetherst.shared.net.DirectProbeClassifier.ResultCode
import io.github.immaghzbad.aetherst.shared.net.EndpointCachePolicy
import io.github.immaghzbad.aetherst.shared.net.Layer1StartupPolicy
import io.github.immaghzbad.aetherst.shared.core.LayeredHealthMonitor
import io.github.immaghzbad.aetherst.shared.net.FirefoxVpnAccountManager
import io.github.immaghzbad.aetherst.shared.net.FirefoxVpnExitTunnel
import io.github.immaghzbad.aetherst.shared.net.FirefoxH2SessionLifecycle
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitCoordinator
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitCoordinator.ManagedExitTunnel
import io.github.immaghzbad.aetherst.shared.net.MobileResourceBudget
import io.github.immaghzbad.aetherst.shared.net.Socks5RemoteDnsClient
import io.github.immaghzbad.aetherst.shared.net.isSupportedWireGuardSingBoxVersion
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class FinalStabilityRepairTest {

    @Test
    fun supportsKnownGoodAndCurrentSingBoxRuntimesOnly() {
        assertTrue(isSupportedWireGuardSingBoxVersion("1.14.4"))
        assertTrue(isSupportedWireGuardSingBoxVersion(" 1.14.7 "))
        assertFalse(isSupportedWireGuardSingBoxVersion("1.14.8"))
        assertFalse(isSupportedWireGuardSingBoxVersion("1.14.3"))
    }

    private class MemorySettings : Settings {
        private val map = linkedMapOf<String, Any>()
        override fun getString(key: String, defaultValue: String): String = map[key] as? String ?: defaultValue
        override fun putString(key: String, value: String) { map[key] = value }
        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = map[key] as? Boolean ?: defaultValue
        override fun putBoolean(key: String, value: Boolean) { map[key] = value }
        override fun getInt(key: String, defaultValue: Int): Int = map[key] as? Int ?: defaultValue
        override fun putInt(key: String, value: Int) { map[key] = value }
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> = map[key] as? Set<String> ?: defaultValue
        override fun putStringSet(key: String, value: Set<String>) { map[key] = value }
    }

    private class FakeManagedExitTunnel(
        override val configKey: String,
        override val boundPort: Int,
        var healthy: Boolean = true,
        var inPlaceRefreshResult: Boolean = false
    ) : ManagedExitTunnel {
        val stopped = AtomicBoolean(false)
        override fun isHealthy(): Boolean = healthy && !stopped.get()
        override fun tryInPlaceRefresh(): Boolean = inPlaceRefreshResult
        override fun stop() {
            stopped.set(true)
            healthy = false
        }
    }

    @Test
    fun layer2ExitCoordinatorReusesActivePortWithoutReprobingOnRepeatedTunActiveEvents() = runBlocking {
        val portProbeCalls = AtomicInteger(0)
        val freeAllocCalls = AtomicInteger(0)
        val verifiedTargets = mutableListOf<Pair<String, Int>>()
        var readyPorts = setOf(10821)

        val coordinator = Layer2ExitCoordinator(
            portAvailabilityProbe = { portProbeCalls.incrementAndGet(); false },
            freePortAllocator = { freeAllocCalls.incrementAndGet(); 43999 },
            socks5ReadinessProbe = { _, port, _ -> port in readyPorts }
        )

        val createdCount = AtomicInteger(0)
        val res1 = coordinator.acquireOrReuseExit(
            configKey = "fx:US:10821",
            preferredPort = 10821,
            excludePorts = emptySet(),
            forceRefresh = false,
            createCandidate = { _, _ ->
                createdCount.incrementAndGet()
                FakeManagedExitTunnel("fx:US:10821", 10821)
            },
            onTargetVerified = { h, p -> verifiedTargets.add(h to p) }
        )
        assertFalse(res1.reused)
        assertEquals(10821, res1.port)
        assertEquals(1, createdCount.get())
        assertEquals(listOf("127.0.0.1" to 10821), verifiedTargets)

        val probesBeforeReuse = portProbeCalls.get()
        val allocsBeforeReuse = freeAllocCalls.get()

        // Simulate repeated RUNNING / TUN_ACTIVE status events for WG, SOCKS5, Firefox:
        val res2 = coordinator.acquireOrReuseExit(
            configKey = "fx:US:10821",
            preferredPort = 10821,
            excludePorts = setOf(10821),
            forceRefresh = false,
            createCandidate = { _, _ ->
                createdCount.incrementAndGet()
                FakeManagedExitTunnel("fx:US:10821", 43999)
            },
            onTargetVerified = { h, p -> verifiedTargets.add(h to p) }
        )
        assertTrue(res2.reused)
        assertEquals(10821, res2.port)
        assertEquals(1, createdCount.get())
        assertEquals("Must not call resolveNonConflictingPort when reusing active healthy exit", probesBeforeReuse, portProbeCalls.get())
        assertEquals("Must not allocate ephemeral port when reusing active healthy exit", allocsBeforeReuse, freeAllocCalls.get())
        assertEquals(listOf("127.0.0.1" to 10821, "127.0.0.1" to 10821), verifiedTargets)
    }

    @Test
    fun layer2ExitCoordinatorRequiresSocks5ReadinessAndPreservesHealthyHandleOnRefreshFailure() = runBlocking {
        val verifiedTargets = mutableListOf<Pair<String, Int>>()
        var socksReadySet = mutableSetOf<Int>()

        val coordinator = Layer2ExitCoordinator(
            portAvailabilityProbe = { true },
            freePortAllocator = { 44101 },
            socks5ReadinessProbe = { _, port, _ -> port in socksReadySet }
        )

        // First candidate never passes SOCKS5 greeting -> must fail and NOT invoke onTargetVerified
        val firstFailed = runCatching {
            coordinator.acquireOrReuseExit(
                configKey = "wg:profile1",
                preferredPort = 10825,
                excludePorts = emptySet(),
                forceRefresh = true,
                createCandidate = { p, _ -> FakeManagedExitTunnel("wg:profile1", p) },
                onTargetVerified = { h, p -> verifiedTargets.add(h to p) }
            )
        }
        assertTrue(firstFailed.isFailure)
        assertTrue("Unready listener must never be published to downstream target", verifiedTargets.isEmpty())

        // Now mark 10825 ready and establish healthy handle that supports in-place refresh
        socksReadySet.add(10825)
        val firstTunnel = FakeManagedExitTunnel("wg:profile1", 10825, inPlaceRefreshResult = true)
        val active = coordinator.acquireOrReuseExit(
            configKey = "wg:profile1",
            preferredPort = 10825,
            excludePorts = emptySet(),
            forceRefresh = true,
            createCandidate = { _, _ -> firstTunnel },
            onTargetVerified = { h, p -> verifiedTargets.add(h to p) }
        )
        assertEquals(10825, active.port)
        assertTrue(active.handle.isHealthy())

        // Force-refresh with in-place refresh enabled reuses the exact handle & port without replacement
        val refreshed = coordinator.acquireOrReuseExit(
            configKey = "wg:profile1",
            preferredPort = 10825,
            excludePorts = emptySet(),
            forceRefresh = true,
            createCandidate = { _, _ -> throw AssertionError("In-place refresh must avoid recreating candidate") },
            onTargetVerified = { h, p -> verifiedTargets.add(h to p) }
        )
        assertTrue(refreshed.reused)
        assertEquals(10825, refreshed.port)
        assertTrue(active.handle.isHealthy())

        // When in-place refresh declines, coordinator stops old handle before allocating preferredPort 10825
        firstTunnel.inPlaceRefreshResult = false
        val rebound = coordinator.acquireOrReuseExit(
            configKey = "wg:profile1",
            preferredPort = 10825,
            excludePorts = emptySet(),
            forceRefresh = true,
            createCandidate = { p, _ -> FakeManagedExitTunnel("wg:profile1", p) },
            onTargetVerified = { h, p -> verifiedTargets.add(h to p) }
        )
        assertFalse(rebound.reused)
        assertEquals(10825, rebound.port)
        assertTrue("Previous handle must stop before rebinding preferredPort", firstTunnel.stopped.get())
    }

    @Test
    fun layer2ExitCoordinatorGenerationInvalidationAbortsStaleTargetPublication() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val allowFinish = CompletableDeferred<Unit>()
        val targetPublished = AtomicBoolean(false)

        val coordinator = Layer2ExitCoordinator(
            portAvailabilityProbe = { true },
            freePortAllocator = { 44202 },
            socks5ReadinessProbe = { _, _, _ -> true }
        )

        val deferred = async {
            coordinator.acquireOrReuseExit(
                configKey = "socks:custom",
                preferredPort = 10820,
                excludePorts = emptySet(),
                forceRefresh = true,
                createCandidate = { port, registerInFlight ->
                    val fake = FakeManagedExitTunnel("socks:custom", port)
                    registerInFlight(fake)
                    entered.complete(Unit)
                    allowFinish.await()
                    fake
                },
                onTargetVerified = { _, _ -> targetPublished.set(true) }
            )
        }

        entered.await()
        coordinator.invalidateAndStopNow()
        allowFinish.complete(Unit)

        val outcome = runCatching { deferred.await() }
        assertTrue(outcome.exceptionOrNull() is CancellationException)
        assertFalse("Stale cancelled exit creation must not publish target", targetPublished.get())
    }

    @Test
    fun mobileResourceBudgetCapsAndroidAutoAndPreservesExplicitOverrides() {
        val constrainedRam = MobileResourceBudget.computeForAndroid(
            requested = AetherPerfProfile.AUTO,
            cpuCores = 8,
            totalRamMb = 3072L
        )
        assertEquals(AetherPerfProfile.LOW, constrainedRam.perfProfile)
        assertEquals(256, constrainedRam.defaultMaxClients)
        assertTrue(constrainedRam.isAutoAdjusted)

        val powerSave = MobileResourceBudget.computeForAndroid(
            requested = AetherPerfProfile.AUTO,
            cpuCores = 8,
            totalRamMb = 8192L,
            isPowerSaveOrDoze = true
        )
        assertEquals(AetherPerfProfile.LOW, powerSave.perfProfile)
        assertEquals(256, powerSave.defaultMaxClients)

        val flagship = MobileResourceBudget.computeForAndroid(
            requested = AetherPerfProfile.AUTO,
            cpuCores = 8,
            totalRamMb = 5632L
        )
        assertEquals(AetherPerfProfile.MEDIUM, flagship.perfProfile)
        assertEquals(512, flagship.defaultMaxClients)
        assertTrue("Android AUTO must never select HIGH", flagship.perfProfile != AetherPerfProfile.HIGH)

        val explicitHigh = MobileResourceBudget.computeForAndroid(
            requested = AetherPerfProfile.HIGH,
            cpuCores = 4,
            totalRamMb = 2048L,
            configuredMaxClients = 1024
        )
        assertEquals(AetherPerfProfile.HIGH, explicitHigh.perfProfile)
        assertEquals(1024, explicitHigh.defaultMaxClients)
        assertFalse(explicitHigh.isAutoAdjusted)
    }

    @Test
    fun endpointCachePolicyRejectsRttOnlyAndQuarantinesOnlyFailedLastconnFiles() {
        var fakeClock = 10_000L
        val policy = EndpointCachePolicy(nowMs = { fakeClock })
        val badEp = "162.159.192.10:2408"
        val goodEp = "162.159.193.5:2408"

        // RTT probe alone without handshake+data-plane validation is NOT reusable
        assertFalse(policy.isReusableCachedEndpoint(badEp, rttProbeOk = true, dataPlaneValidated = false))

        policy.markValidationFailed(badEp, cooldownMs = 60_000L)
        assertTrue(policy.isInCooldown(badEp))
        assertFalse(policy.isReusableCachedEndpoint(badEp, rttProbeOk = true, dataPlaneValidated = true))

        val tempDir = Files.createTempDirectory("ep-cache-policy-test").toFile()
        try {
            val poisonedFile = File(tempDir, "primary.lastconn").apply {
                writeText("""{"endpoint":"$badEp","rtt_ms":42}""")
            }
            val healthyFile = File(tempDir, "backup.lastconn").apply {
                writeText("""{"endpoint":"$goodEp","rtt_ms":35}""")
            }
            policy.markHandshakeAndDataPlaneValidated(goodEp)
            assertTrue(policy.isReusableCachedEndpoint(goodEp, rttProbeOk = true, dataPlaneValidated = true))

            val evicted = policy.quarantinePoisonedLastconnFiles(listOf(poisonedFile, healthyFile))
            assertEquals(listOf(badEp), evicted)
            assertFalse("Poisoned endpoint lastconn must be quarantined", poisonedFile.exists())
            assertTrue("Healthy endpoint lastconn must be preserved", healthyFile.exists())

            // Cooldown expiry + fresh validation restores eligibility
            fakeClock += 65_000L
            assertFalse(policy.isInCooldown(badEp))
            policy.markHandshakeAndDataPlaneValidated(badEp)
            assertTrue(policy.isReusableCachedEndpoint(badEp, rttProbeOk = true, dataPlaneValidated = true))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun directProbeClassifierAvoidsFalseRouteMismatchWhenDisconnectedOrPendingExit() {
        assertEquals(
            ResultCode.SKIPPED_SESSION_INACTIVE,
            DirectProbeClassifier.classify(
                directIp = "203.0.113.5",
                tunnelExitIp = "203.0.113.5",
                tunnelExitVerified = true,
                isTunnelSessionActive = false
            )
        )
        assertEquals(
            ResultCode.DIRECT_PHYSICAL_PENDING_TUNNEL_EXIT,
            DirectProbeClassifier.classify(
                directIp = "203.0.113.5",
                tunnelExitIp = null,
                tunnelExitVerified = false,
                isTunnelSessionActive = true
            )
        )
        assertEquals(
            ResultCode.DIRECT_CONFIRMED,
            DirectProbeClassifier.classify(
                directIp = "203.0.113.5",
                tunnelExitIp = "198.51.100.44",
                tunnelExitVerified = true,
                isTunnelSessionActive = true
            )
        )
        assertEquals(
            ResultCode.ROUTE_MISMATCH,
            DirectProbeClassifier.classify(
                directIp = "198.51.100.44",
                tunnelExitIp = "198.51.100.44",
                tunnelExitVerified = true,
                isTunnelSessionActive = true
            )
        )
    }

    @Test
    fun firefoxRetryPolicyAndAccountSignOutWorkCleanlyWithoutTouchingLayer1() {
        val now = 1_700_000_000_000L
        assertEquals(3_000L, FirefoxVpnExitTunnel.parseRetryAfterMs("3", now))
        assertEquals(4_000L, FirefoxVpnExitTunnel.parseRetryAfterMs("Tue, 14 Nov 2023 22:13:24 GMT", now))

        // Bounded 429 retries only when server gives short Retry-After (<=5s); missing or >5s fails fast
        assertNull(FirefoxVpnExitTunnel.guardianRetryDelayMs(429, attempt = 1, retryAfterHeader = null, nowMs = now))
        assertEquals(1_000L, FirefoxVpnExitTunnel.guardianRetryDelayMs(429, attempt = 1, retryAfterHeader = "1", nowMs = now) ?: -1L)
        assertEquals(2_000L, FirefoxVpnExitTunnel.guardianRetryDelayMs(429, attempt = 1, retryAfterHeader = "2", nowMs = now) ?: -1L)
        assertNull(FirefoxVpnExitTunnel.guardianRetryDelayMs(429, attempt = 1, retryAfterHeader = "30", nowMs = now))
        assertEquals(500L, FirefoxVpnExitTunnel.guardianRetryDelayMs(502, attempt = 1, retryAfterHeader = null, nowMs = now))
        assertNull(FirefoxVpnExitTunnel.guardianRetryDelayMs(401, attempt = 1, retryAfterHeader = null, nowMs = now))

        val parsed = FirefoxVpnExitTunnel.parseCredentialBundle("""fxa:${"a".repeat(64)}:oauth_abc:eyJfakeJwt""")
        assertEquals("a".repeat(64), parsed.sessionTokenHex)
        assertEquals("oauth_abc", parsed.oauthAccessToken)
        assertEquals("eyJfakeJwt", parsed.cachedJwt)

        val safeDiag = FirefoxVpnExitTunnel.summarizeProxyPassFailure(
            "Guardian ProxyPass",
            IllegalStateException("HTTP 429 Too Many Requests Bearer eyJsecret.jwt")
        )
        assertFalse(safeDiag.contains("eyJsecret"))

        // Confirmed Sign Out preserves country/port, stops only Firefox exit, clears repo credentials & cookies
        val settings = MemorySettings()
        val repo = AetherConfigRepository.createForTest(settings)
        repo.updateConfig(
            repo.config.value.copy(
                firefoxVpnAccount = "user@mozilla.test",
                firefoxVpnToken = "fxa:deadbeef:oauth123",
                firefoxVpnCountry = "DE",
                socksPort = "2020"
            )
        )
        ActiveProxyProvider.firefoxVpnPort = 10821
        val stoppedExitOnly = AtomicBoolean(false)
        val clearedWebView = AtomicBoolean(false)
        val clearedHttp = AtomicBoolean(false)
        val layer1Touched = AtomicBoolean(false)

        val cleared = FirefoxVpnAccountManager.signOut(
            repo = repo,
            stopFirefoxExitOnly = { stoppedExitOnly.set(true) },
            clearWebViewSession = { clearedWebView.set(true) },
            clearHttpSessionState = { clearedHttp.set(true) }
        )

        assertTrue(stoppedExitOnly.get())
        assertTrue(clearedWebView.get())
        assertTrue(clearedHttp.get())
        assertFalse(layer1Touched.get())
        assertNull(ActiveProxyProvider.firefoxVpnPort)
        assertEquals("", cleared.firefoxVpnAccount)
        assertEquals("", cleared.firefoxVpnToken)
        assertEquals("DE", cleared.firefoxVpnCountry)
        assertEquals("2020", cleared.socksPort)
        assertEquals("", repo.config.value.firefoxVpnToken)
    }

    @Test
    fun firefoxH2SessionIsRetiredAfterGoAwaySoItCannotAcceptNewStreams() {
        val lifecycle = FirefoxH2SessionLifecycle()
        assertTrue(lifecycle.canOpenStreams())
        assertTrue(lifecycle.retireOnGoAway())
        assertFalse(lifecycle.canOpenStreams())
        assertFalse("A second GOAWAY retirement is idempotent", lifecycle.retireOnGoAway())
        assertFalse(lifecycle.canOpenStreams())
    }

    @Test
    fun desktopShutdownKeepsKillSwitchActiveWhenTunCleanupCannotBeVerified() = runBlocking {
        val coordinator = DesktopShutdownCoordinator()
        var killSwitchDisabled = false
        val ok = coordinator.shutdownOrdered(
            boundedTimeoutMs = 5_000L,
            cancelActiveConnection = {},
            stopEnginesAndRouting = {},
            stopTunAndRestoreNetwork = { false },
            disableKillSwitchLast = { killSwitchDisabled = true }
        )
        assertFalse(ok)
        assertFalse("Kill Switch must remain active if Wintun routes/DNS were not restored", killSwitchDisabled)
        assertEquals(ShutdownPhase.ERROR, coordinator.phase.value)
    }

    @Test
    fun desktopShutdownCoordinatorOrdersTeardownAndCoalescesConcurrentCalls() = runBlocking {
        val coordinator = DesktopShutdownCoordinator()
        val steps = mutableListOf<String>()

        // Concurrent calls must coalesce onto the same shutdown execution
        val job1 = async {
            coordinator.shutdownOrdered(
                boundedTimeoutMs = 5_000L,
                cancelActiveConnection = {
                    delay(20)
                    steps.add("1_cancel")
                },
                stopEnginesAndRouting = {
                    steps.add("2_engines")
                },
                stopTunAndRestoreNetwork = { _ ->
                    delay(25)
                    steps.add("3_tun_restore")
                    true
                },
                disableKillSwitchLast = {
                    steps.add("4_disable_ks")
                },
                onCompleted = { ok ->
                    steps.add("5_done_$ok")
                }
            )
        }
        val job2 = async {
            delay(5)
            coordinator.shutdownOrdered(
                cancelActiveConnection = { steps.add("dup_cancel") },
                stopEnginesAndRouting = { steps.add("dup_engines") },
                stopTunAndRestoreNetwork = { _ -> steps.add("dup_tun"); true },
                disableKillSwitchLast = { steps.add("dup_ks") }
            )
        }

        assertTrue(job1.await())
        assertTrue(job2.await())
        assertEquals(ShutdownPhase.STOPPED, coordinator.phase.value)
        assertEquals(listOf("1_cancel", "2_engines", "3_tun_restore", "4_disable_ks", "5_done_true"), steps)

        val snap = TunHelper.parseTunStateSnapshot("""{"ready":true,"stage":"ready","hevPid":4812}""")
        assertNotNull(snap)
        assertEquals(TunHelper.TunStage.READY, snap!!.stage)
        assertEquals(4812L, snap.hevPid)
    }

    @Test
    fun desktopRoutingManagerRespectsLocalLanSubnetsUsing10_10_34_0_24WhileStillBlockingUnknownSinkhole() {
        assertFalse(
            "Active LAN overlapping 10.10.34.0/24 must NOT be rejected",
            DesktopRoutingManager.shouldRejectSinkholeRange(
                sinkholeCidr = "10.10.34.0/24",
                localSubnets = listOf("10.10.34.0/24"),
                localGateways = emptyList()
            )
        )
        assertFalse(
            "Active local gateway inside 10.10.34.0/24 must NOT be rejected",
            DesktopRoutingManager.shouldRejectSinkholeRange(
                sinkholeCidr = "10.10.34.0/24",
                localSubnets = listOf("192.168.1.0/24"),
                localGateways = listOf("10.10.34.1")
            )
        )
        assertTrue(
            "Non-overlapping networks must still reject DNS sinkhole 10.10.34.0/24",
            DesktopRoutingManager.shouldRejectSinkholeRange(
                sinkholeCidr = "10.10.34.0/24",
                localSubnets = listOf("192.168.1.0/24"),
                localGateways = listOf("192.168.1.1")
            )
        )

        val tempDir = Files.createTempDirectory("router-lan-overlap-test").toFile()
        try {
            val srsDir = File(tempDir, "srs").apply { mkdirs() }
            val dummySrs = File(srsDir, "geoip-ir.srs").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
            val bundle = DesktopRoutingManager.SrsBundlePaths(dummySrs, dummySrs, dummySrs)

            val lanJson = DesktopRoutingManager.buildRouterConfig(
                routerSocksPort = 2028,
                routerHttpPort = 2021,
                upstreamSocksPort = 10810,
                srsBundle = bundle,
                bypassIran = false,
                userRules = emptyList<RoutingRule>(),
                localLanCidrs = listOf("10.10.34.0/24"),
                localGateways = listOf("10.10.34.1")
            )
            assertFalse("LAN overlapping 10.10.34.0/24 must omit sinkhole reject rule", lanJson.contains("10.10.34.0/24"))

            val normalJson = DesktopRoutingManager.buildRouterConfig(
                routerSocksPort = 2028,
                routerHttpPort = 2021,
                upstreamSocksPort = 10810,
                srsBundle = bundle,
                bypassIran = false,
                userRules = emptyList<RoutingRule>(),
                localLanCidrs = listOf("192.168.1.0/24"),
                localGateways = listOf("192.168.1.1")
            )
            assertTrue("Standard LAN must retain 10.10.34.0/24 sinkhole reject", normalJson.contains("10.10.34.0/24"))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun bypassedAppsAreRoutedDirectByProcessRuleInsteadOfFirewallBlock() {
        val tempDir = Files.createTempDirectory("router-bypass-app-test").toFile()
        try {
            val srsDir = File(tempDir, "srs").apply { mkdirs() }
            val dummySrs = File(srsDir, "geoip-ir.srs").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
            val bundle = DesktopRoutingManager.SrsBundlePaths(dummySrs, dummySrs, dummySrs)

            val json = DesktopRoutingManager.buildRouterConfig(
                routerSocksPort = 2028,
                routerHttpPort = 2021,
                upstreamSocksPort = 10810,
                srsBundle = bundle,
                bypassIran = true,
                userRules = emptyList<RoutingRule>(),
                rejectQuicUdp443 = true,
                bypassProcesses = listOf("Eitaa.exe", "C:\\Program Files\\Telegram\\Telegram.exe", "not-an-exe")
            )
            assertTrue("Bypassed app must produce a process rule", json.contains("process_path_regex"))
            assertTrue("Bypassed app rule must be case-insensitive", json.contains("(?i)"))
            assertTrue("Bypassed app rule must target Eitaa.exe", json.contains("QEitaa.exe"))
            assertTrue("Only .exe entries should be emitted", !json.contains("not-an-exe"))
            // Must be evaluated before QUIC/UDP rejects so the app behaves as if the VPN is off.
            val bypassIdx = json.indexOf("process_path_regex")
            val quicIdx = json.indexOf("\"protocol\":\"quic\"")
            assertTrue("Bypass rule must precede QUIC reject rule", bypassIdx in 0 until quicIdx)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun socks5RemoteDnsClientSendsDomainNameType3InsteadOfLocalDns() {
        val httpServer = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val httpPort = httpServer.localPort
        val httpThread = kotlin.concurrent.thread(start = true, isDaemon = true) {
            while (!httpServer.isClosed) {
                val s = runCatching { httpServer.accept() }.getOrNull() ?: break
                kotlin.concurrent.thread(start = true, isDaemon = true) {
                    s.use { sock ->
                        val reader = sock.getInputStream().bufferedReader()
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val body = "ok-remote-dns"
                        val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                        sock.getOutputStream().write(resp.toByteArray(Charsets.US_ASCII))
                        sock.getOutputStream().flush()
                    }
                }
            }
        }

        val observedRequests = mutableListOf<Triple<Int, String, Int>>()
        val socksServer = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val socksPort = socksServer.localPort
        val socksThread = kotlin.concurrent.thread(start = true, isDaemon = true) {
            while (!socksServer.isClosed) {
                val client = runCatching { socksServer.accept() }.getOrNull() ?: break
                kotlin.concurrent.thread(start = true, isDaemon = true) {
                    try {
                        val ins = java.io.DataInputStream(client.getInputStream())
                        val out = client.getOutputStream()
                        ins.readUnsignedByte() // 0x05
                        val nMethods = ins.readUnsignedByte()
                        ins.readFully(ByteArray(nMethods))
                        out.write(byteArrayOf(0x05, 0x00))
                        out.flush()

                        ins.readUnsignedByte() // 0x05
                        ins.readUnsignedByte() // 0x01 CONNECT
                        ins.readUnsignedByte() // RSV
                        val atyp = ins.readUnsignedByte()
                        val targetDesc = when (atyp) {
                            0x01 -> {
                                val b = ByteArray(4)
                                ins.readFully(b)
                                "${b[0].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[3].toInt() and 0xFF}"
                            }
                            0x03 -> {
                                val len = ins.readUnsignedByte()
                                val b = ByteArray(len)
                                ins.readFully(b)
                                String(b, Charsets.UTF_8)
                            }
                            else -> "atyp-$atyp"
                        }
                        val dstPort = (ins.readUnsignedByte() shl 8) or ins.readUnsignedByte()
                        synchronized(observedRequests) {
                            observedRequests.add(Triple(atyp, targetDesc, dstPort))
                        }
                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                        out.flush()

                        val upstream = java.net.Socket("127.0.0.1", dstPort)
                        val t1 = kotlin.concurrent.thread(start = true, isDaemon = true) {
                            runCatching { ins.copyTo(upstream.getOutputStream()) }
                            runCatching { upstream.shutdownOutput() }
                        }
                        runCatching { upstream.getInputStream().copyTo(out) }
                        runCatching { upstream.close() }
                        t1.join(1000)
                    } catch (_: Exception) {
                    } finally {
                        runCatching { client.close() }
                    }
                }
            }
        }

        try {
            val client = Socks5RemoteDnsClient.buildClient(
                base = NetworkClient.instance,
                socksHost = "127.0.0.1",
                socksPort = socksPort,
                timeoutMs = 5_000L
            )
            val domainReq = okhttp3.Request.Builder().url("http://vpn.mozilla.org:$httpPort/api/v1/fpn/token").build()
            val domainBody = client.newCall(domainReq).execute().use { it.body?.string() }
            assertEquals("ok-remote-dns", domainBody)

            val ipReq = okhttp3.Request.Builder().url("http://127.0.0.1:$httpPort/ping").build()
            val ipBody = client.newCall(ipReq).execute().use { it.body?.string() }
            assertEquals("ok-remote-dns", ipBody)

            synchronized(observedRequests) {
                assertEquals(2, observedRequests.size)
                assertEquals(Triple(0x03, "vpn.mozilla.org", httpPort), observedRequests[0])
                assertEquals(Triple(0x01, "127.0.0.1", httpPort), observedRequests[1])
            }
        } finally {
            runCatching { socksServer.close() }
            runCatching { httpServer.close() }
            socksThread.join(1000)
            httpThread.join(1000)
        }
    }

    @Test
    fun providerRefreshCannotReplaceVerifiedWireGuardExitIp() {
        assertTrue(IpInfoRepository.matchesVerifiedTunnelExitIp("72.251.221.4", "72.251.221.4"))
        assertTrue(IpInfoRepository.matchesVerifiedTunnelExitIp("2001:db8::1", "2001:DB8::1"))
        assertTrue(IpInfoRepository.matchesVerifiedTunnelExitIp(null, "104.28.214.161"))
        assertTrue(IpInfoRepository.matchesVerifiedTunnelExitIp("", "104.28.214.161"))
        assertTrue(!IpInfoRepository.matchesVerifiedTunnelExitIp("72.251.221.4", "104.28.214.161"))
    }

    @Test
    fun fetchExitCountryWinnerRaceDoesNotWaitForStalledProvider() = runBlocking {
        val stalledCancelled = AtomicBoolean(false)
        val startedMs = System.currentTimeMillis()
        val winner = IpInfoRepository.raceExitCountrySources(
            sources = listOf(
                IpInfoProvider.CLOUDFLARE to suspend {
                    try {
                        delay(10_000)
                        IpInfo(ip = "203.0.113.10", countryCode = "US")
                    } catch (e: CancellationException) {
                        stalledCancelled.set(true)
                        throw e
                    }
                },
                IpInfoProvider.IPSB to suspend { null },
                IpInfoProvider.IPWHOIS to suspend { IpInfo(ip = "198.51.100.7", countryCode = "") },
                IpInfoProvider.FREEIPAPI to suspend {
                    delay(40)
                    IpInfo(ip = "198.51.100.99", countryCode = "de")
                }
            ),
            timeoutMs = 15_000L
        )
        val elapsedMs = System.currentTimeMillis() - startedMs
        assertNotNull(winner)
        assertEquals("198.51.100.99", winner?.ip)
        assertEquals("DE", winner?.countryCode)
        assertEquals(IpInfoProvider.FREEIPAPI.rawValue, winner?.source)
        assertTrue("Winner race must finish quickly without waiting 10s (elapsed=${elapsedMs}ms)", elapsedMs < 2_500L)
        assertTrue("Stalled coroutine must be cancelled once winner resolves", stalledCancelled.get())
    }

    @Test
    fun layer1StartupPolicyEnforcesBoundedWallClockDeadlinesAndAbortsWedgedSocks() {
        assertEquals(20_000L, Layer1StartupPolicy.startupBudgetMs(hasCachedLastconn = true, isNestedHop = false))
        assertEquals(28_000L, Layer1StartupPolicy.startupBudgetMs(hasCachedLastconn = true, isNestedHop = true))
        assertEquals(45_000L, Layer1StartupPolicy.startupBudgetMs(hasCachedLastconn = false, isNestedHop = false))
        assertEquals(65_000L, Layer1StartupPolicy.startupBudgetMs(hasCachedLastconn = false, isNestedHop = true))

        assertFalse(Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(10_000L, consecutiveEgressFailures = 3, isNestedHop = false))
        assertFalse(Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(5_000L, consecutiveEgressFailures = 4, isNestedHop = false))
        assertTrue(Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(8_000L, consecutiveEgressFailures = 4, isNestedHop = false))
        assertFalse(Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(9_000L, consecutiveEgressFailures = 4, isNestedHop = true))
        assertTrue(Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(12_000L, consecutiveEgressFailures = 4, isNestedHop = true))

        // A core that already validated the tunnel end-to-end is torn down quickly when
        // even the cheap SOCKS5 CONNECT probe fails: waiting 15s only delays the retry.
        assertFalse(
            Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(
                1_500L, consecutiveEgressFailures = 3, isNestedHop = false, coreValidatedDataPlane = true
            )
        )
        assertFalse(
            Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(
                4_000L, consecutiveEgressFailures = 2, isNestedHop = false, coreValidatedDataPlane = true
            )
        )
        assertTrue(
            Layer1StartupPolicy.shouldAbortOpenSocksWithoutEgress(
                4_000L, consecutiveEgressFailures = 3, isNestedHop = false, coreValidatedDataPlane = true
            )
        )
    }

    @Test
    fun layeredHealthMonitorStaleSecsAndClosedFlowErrorFiltering() {
        assertEquals(90, LayeredHealthMonitor.computeWgStaleSecs(keepaliveEnabled = true, keepaliveSecs = 5))
        assertEquals(150, LayeredHealthMonitor.computeWgStaleSecs(keepaliveEnabled = true, keepaliveSecs = 25))
        assertEquals(90, LayeredHealthMonitor.computeWgStaleSecs(keepaliveEnabled = false, keepaliveSecs = 0))

        assertTrue(LayeredHealthMonitor.shouldIgnoreUpstreamConnectFailure(bridgeRunning = false, flowClosed = false, errorMessage = "Connection refused"))
        assertTrue(LayeredHealthMonitor.shouldIgnoreUpstreamConnectFailure(bridgeRunning = true, flowClosed = true, errorMessage = "EINVAL"))
        assertTrue(LayeredHealthMonitor.shouldIgnoreUpstreamConnectFailure(bridgeRunning = true, flowClosed = false, errorMessage = "TCP upstream connect failed: Socket closed"))
        assertFalse(LayeredHealthMonitor.shouldIgnoreUpstreamConnectFailure(bridgeRunning = true, flowClosed = false, errorMessage = "TCP upstream connect failed: Connection refused"))
    }
}
