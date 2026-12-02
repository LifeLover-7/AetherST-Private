package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.TunnelEngine
import io.github.immaghzbad.aetherst.shared.net.NetworkCategoryFilter
import io.github.immaghzbad.aetherst.shared.net.NetworkConsumerCategory
import io.github.immaghzbad.aetherst.shared.net.NetworkMeasurementAccuracy
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorAggregator
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorPolicies
import io.github.immaghzbad.aetherst.shared.net.NetworkMonitorSortBy
import io.github.immaghzbad.aetherst.shared.net.NetworkSampleInput
import io.github.immaghzbad.aetherst.shared.net.WindowsNetworkControl
import io.github.immaghzbad.aetherst.shared.net.WindowsWin32Net
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkMonitorTest {

    @Test
    fun `aggregator computes rates, separates VPN engine traffic, and avoids double counting`() {
        val agg = NetworkMonitorAggregator()

        val s1 = agg.ingest(
            samples = listOf(
                NetworkSampleInput(
                    id = "win:101:1000",
                    displayName = "Chrome",
                    pid = 101L,
                    processStartEpochMs = 1000L,
                    category = NetworkConsumerCategory.USER_APP,
                    cumulativeRxBytes = 1_000L,
                    cumulativeTxBytes = 500L,
                    isCumulativeSessionScoped = false,
                    accuracy = NetworkMeasurementAccuracy.EXACT_ETW
                ),
                NetworkSampleInput(
                    id = "win:202:1000",
                    displayName = "Aether Core",
                    executablePath = "C:\\Program Files\\AetherST\\aether.exe",
                    pid = 202L,
                    processStartEpochMs = 1000L,
                    category = NetworkConsumerCategory.VPN_ENGINE,
                    cumulativeRxBytes = 1_100L,
                    cumulativeTxBytes = 600L,
                    isCumulativeSessionScoped = false,
                    accuracy = NetworkMeasurementAccuracy.EXACT_ETW
                )
            ),
            nowMs = 10_000L
        )
        assertEquals(0L, s1.logicalAppDownloadBps)
        assertEquals(0L, s1.vpnEngineDownloadBps)

        val s2 = agg.ingest(
            samples = listOf(
                NetworkSampleInput(
                    id = "win:101:1000",
                    displayName = "Chrome",
                    pid = 101L,
                    processStartEpochMs = 1000L,
                    category = NetworkConsumerCategory.USER_APP,
                    cumulativeRxBytes = 11_000L,
                    cumulativeTxBytes = 2_500L,
                    isCumulativeSessionScoped = false,
                    accuracy = NetworkMeasurementAccuracy.EXACT_ETW
                ),
                NetworkSampleInput(
                    id = "win:202:1000",
                    displayName = "Aether Core",
                    executablePath = "C:\\Program Files\\AetherST\\aether.exe",
                    pid = 202L,
                    processStartEpochMs = 1000L,
                    category = NetworkConsumerCategory.VPN_ENGINE,
                    cumulativeRxBytes = 13_100L,
                    cumulativeTxBytes = 3_100L,
                    isCumulativeSessionScoped = false,
                    accuracy = NetworkMeasurementAccuracy.EXACT_ETW
                )
            ),
            nowMs = 12_000L
        )

        assertEquals(10_000L, s2.logicalAppSessionDownloadBytes)
        assertEquals(2_000L, s2.logicalAppSessionUploadBytes)
        assertEquals(5_000L, s2.logicalAppDownloadBps)
        assertEquals(1_000L, s2.logicalAppUploadBps)

        assertEquals(12_000L, s2.vpnEngineSessionDownloadBytes)
        assertEquals(2_500L, s2.vpnEngineSessionUploadBytes)
        assertEquals(6_000L, s2.vpnEngineDownloadBps)
        assertEquals(1_250L, s2.vpnEngineUploadBps)
    }

    @Test
    fun `aggregator handles PID reuse, exited zero-rate transition, and bounded exited retention`() {
        val agg = NetworkMonitorAggregator(maxRetainedExitedEntries = 2)

        agg.ingest(
            samples = listOf(
                NetworkSampleInput(id = "win:500", displayName = "WorkerA", pid = 500L, processStartEpochMs = 100L, cumulativeRxBytes = 5000L, cumulativeTxBytes = 1000L, isCumulativeSessionScoped = true),
                NetworkSampleInput(id = "win:501", displayName = "WorkerB", pid = 501L, processStartEpochMs = 100L, cumulativeRxBytes = 100L, cumulativeTxBytes = 100L, isCumulativeSessionScoped = true),
                NetworkSampleInput(id = "win:502", displayName = "WorkerC", pid = 502L, processStartEpochMs = 100L, cumulativeRxBytes = 200L, cumulativeTxBytes = 200L, isCumulativeSessionScoped = true)
            ),
            nowMs = 1_000L
        )

        // Reuse PID 500 with new processStartEpochMs -> lower counter must not produce negative rate; missing 501/502 mark exited and trim oldest
        val s2 = agg.ingest(
            samples = listOf(
                NetworkSampleInput(id = "win:500", displayName = "WorkerA-New", pid = 500L, processStartEpochMs = 2_000L, cumulativeRxBytes = 400L, cumulativeTxBytes = 50L, isCumulativeSessionScoped = true)
            ),
            nowMs = 2_000L
        )
        val newEntry = s2.entries.first { it.id == "win:500" }
        assertTrue(newEntry.downloadRateBps >= 0L)
        assertEquals(400L, newEntry.sessionDownloadBytes)
        assertEquals(3, s2.entries.size)
        assertTrue(s2.entries.none { it.isRunning && it.id != "win:500" })

        // Exited retention limit (max 2 exited entries)
        agg.ingest(
            samples = listOf(
                NetworkSampleInput(id = "win:503", displayName = "WorkerD", pid = 503L, processStartEpochMs = 3_000L, cumulativeRxBytes = 10L, cumulativeTxBytes = 10L, isCumulativeSessionScoped = true)
            ),
            nowMs = 3_000L
        )
        val s4 = agg.ingest(samples = emptyList(), nowMs = 4_000L)
        val exitedCount = s4.entries.count { !it.isRunning }
        assertTrue("Expected exited count <= 2, got $exitedCount", exitedCount <= 2)
    }

    @Test
    fun `filter and sort respects categories, query text, and speed ordering`() {
        val agg = NetworkMonitorAggregator()
        val snap = agg.ingest(
            samples = listOf(
                NetworkSampleInput(id = "a", displayName = "Firefox", category = NetworkConsumerCategory.USER_APP, cumulativeRxBytes = 1000, cumulativeTxBytes = 100, isCumulativeSessionScoped = true, isNetworkBlocked = true),
                NetworkSampleInput(id = "b", displayName = "Delivery Optimization", category = NetworkConsumerCategory.SYSTEM_SERVICE, cumulativeRxBytes = 5000, cumulativeTxBytes = 50, isCumulativeSessionScoped = true, isDeliveryOptimization = true),
                NetworkSampleInput(id = "c", displayName = "aether.exe", category = NetworkConsumerCategory.VPN_ENGINE, cumulativeRxBytes = 8000, cumulativeTxBytes = 200, isCumulativeSessionScoped = true)
            ),
            nowMs = 1_000L
        )

        val sys = NetworkMonitorAggregator.filterAndSort(snap.entries, "delivery", NetworkCategoryFilter.SYSTEM_SERVICE, NetworkMonitorSortBy.SESSION_TOTAL)
        assertEquals(1, sys.size)
        assertEquals("Delivery Optimization", sys.first().displayName)

        val blocked = NetworkMonitorAggregator.filterAndSort(snap.entries, "", NetworkCategoryFilter.BLOCKED_ONLY, NetworkMonitorSortBy.SESSION_TOTAL)
        assertEquals(1, blocked.size)
        assertEquals("Firefox", blocked.first().displayName)

        val allSorted = NetworkMonitorAggregator.filterAndSort(snap.entries, "", NetworkCategoryFilter.ALL, NetworkMonitorSortBy.SESSION_TOTAL)
        assertEquals(listOf("c", "b", "a"), allSorted.map { it.id })
    }

    @Test
    fun `protected process guard blocks killing system, svchost, current PID, and AetherST cores`() {
        assertTrue(NetworkMonitorPolicies.isProtectedFromProcessKill(4L, 9999L, "System", NetworkConsumerCategory.SYSTEM_SERVICE, false))
        assertTrue(NetworkMonitorPolicies.isProtectedFromProcessKill(9999L, 9999L, "C:\\AetherST\\AetherST.exe", NetworkConsumerCategory.USER_APP, false))
        assertTrue(NetworkMonitorPolicies.isProtectedFromProcessKill(1234L, 9999L, "C:\\Windows\\System32\\svchost.exe", NetworkConsumerCategory.SYSTEM_SERVICE, true))
        assertTrue(NetworkMonitorPolicies.isProtectedFromProcessKill(1235L, 9999L, "C:\\bin\\aether.exe", NetworkConsumerCategory.VPN_ENGINE, false))
        assertTrue(NetworkMonitorPolicies.isProtectedFromProcessKill(1236L, 9999L, "C:\\Windows\\System32\\lsass.exe", NetworkConsumerCategory.USER_APP, false))

        assertFalse(NetworkMonitorPolicies.isProtectedFromProcessKill(5555L, 9999L, "C:\\Program Files\\Mozilla Firefox\\firefox.exe", NetworkConsumerCategory.USER_APP, false))

        assertFalse(NetworkMonitorPolicies.canDropViaAndroidSocksBridge(AetherConfig(tunnelEngine = TunnelEngine.HEV_TUN2SOCKS), true))
        assertFalse(NetworkMonitorPolicies.canDropViaAndroidSocksBridge(AetherConfig(tunnelEngine = TunnelEngine.SOCKS_TUN_BRIDGE), false))
        assertTrue(NetworkMonitorPolicies.canDropViaAndroidSocksBridge(AetherConfig(tunnelEngine = TunnelEngine.SOCKS_TUN_BRIDGE), true))
    }

    @Test
    fun `firewall rule naming is deterministic and OS-path normalized`() {
        val r1 = WindowsNetworkControl.ruleBaseNameForExecutable("C:/Program Files/TestApp/app.exe")
        val r2 = WindowsNetworkControl.ruleBaseNameForExecutable("c:\\Program Files\\TestApp\\app.exe")
        assertEquals(r1, r2)
        assertTrue(r1.startsWith("AetherST_NetMon_Block_"))
    }

    @Test
    fun `win32 JNA socket, service, interface, and ETW GUID helpers operate safely on Windows`() {
        val guidMem = WindowsWin32Net.uuidToWin32GuidMemory("7dd42a49-5329-4832-8dfd-43d979153a88")
        // Little endian Data1 = 0x7dd42a49 -> bytes 49 2a d4 7d
        assertEquals(0x49.toByte(), guidMem.getByte(0))
        assertEquals(0x2a.toByte(), guidMem.getByte(1))
        assertEquals(0xd4.toByte(), guidMem.getByte(2))
        assertEquals(0x7d.toByte(), guidMem.getByte(3))

        if (System.getProperty("os.name").orEmpty().lowercase().contains("win")) {
            val pids = WindowsWin32Net.enumerateRunningPids()
            assertTrue("Expected active Windows PIDs", pids.isNotEmpty())
            val services = WindowsWin32Net.queryActiveServicesByPid()
            assertTrue("Expected active Windows services", services.isNotEmpty())
            // Active sockets & GetIfTable2 should return cleanly without crashing
            WindowsWin32Net.queryActiveSockets()
            val ifCounters = WindowsWin32Net.queryInterfaceOctets()
            assertTrue("Expected Win32 interface counters", ifCounters != null)
            // Lookup on unused ephemeral port should not crash
            WindowsWin32Net.findTcpListeningPid(1)
        }
    }

    @Test
    fun `connection termination guard rejects protected processes cleanly`() {
        val protectedEntry = io.github.immaghzbad.aetherst.shared.net.NetworkActivityEntry(
            id = "win:4:100",
            displayName = "System",
            pid = 4L,
            category = NetworkConsumerCategory.SYSTEM_SERVICE,
            isRunning = true,
            isProtectedFromKill = true
        )
        val res = WindowsNetworkControl.terminateProcessConnections(protectedEntry)
        assertTrue(res is io.github.immaghzbad.aetherst.shared.net.NetworkControlResult.DeniedOrProtected)
    }
}
