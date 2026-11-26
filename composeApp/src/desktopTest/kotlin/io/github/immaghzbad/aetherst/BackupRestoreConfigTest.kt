package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.DnsBenchmarkRepository
import io.github.immaghzbad.aetherst.shared.data.PsiphonEgressRegistry
import io.github.immaghzbad.aetherst.shared.data.SpeedTestRepository
import io.github.immaghzbad.aetherst.shared.model.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupRestoreConfigTest {

    private class StrictSettings : Settings {
        private val entries = mutableMapOf<String, Any>()

        override fun getString(key: String, defaultValue: String): String {
            val raw = entries[key] ?: return defaultValue
            return raw as? String
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to String for $key")
        }

        override fun putString(key: String, value: String) { entries[key] = value }

        override fun getBoolean(key: String, defaultValue: Boolean): Boolean {
            val raw = entries[key] ?: return defaultValue
            return raw as? Boolean
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to Boolean for $key")
        }

        override fun putBoolean(key: String, value: Boolean) { entries[key] = value }

        override fun getInt(key: String, defaultValue: Int): Int {
            val raw = entries[key] ?: return defaultValue
            return raw as? Int
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to Int for $key")
        }

        override fun putInt(key: String, value: Int) { entries[key] = value }

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> {
            val raw = entries[key] ?: return defaultValue
            return raw as? Set<String>
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to Set for $key")
        }

        override fun putStringSet(key: String, value: Set<String>) { entries[key] = value.toSet() }
    }

    private fun protonProfile(id: String, name: String, endpoint: String, privKey: String, pubKey: String): CustomWireGuardConfig {
        return CustomWireGuardConfig(
            id = id,
            name = name,
            rawConfig = "[Interface]\nPrivateKey = $privKey\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = $pubKey\nEndpoint = $endpoint\nAllowedIPs = 0.0.0.0/0",
            privateKey = privKey,
            addressV4 = "10.2.0.2/32",
            addressV6 = "",
            dns = "10.2.0.1",
            mtu = 1280,
            publicKey = pubKey,
            presharedKey = "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM=",
            endpoint = endpoint,
            allowedIpsV4 = "0.0.0.0/0",
            allowedIpsV6 = "::/0",
            persistentKeepalive = 25
        )
    }

    @Test
    fun fullBackupCapturesAllSectionsAndProtonWgProfilesWhileExcludingAccounts() {
        val sourceSettings = StrictSettings()
        val sourceRepo = AetherConfigRepository.createForTest(sourceSettings)
        SpeedTestRepository.initialize(sourceSettings)
        DnsBenchmarkRepository.initialize(sourceSettings)

        val wg1 = protonProfile(
            id = "wg_nl1",
            name = "NL-FREE#1",
            endpoint = "185.159.157.2:51820",
            privKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            pubKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
        )
        val wg2 = protonProfile(
            id = "wg_jp2",
            name = "JP-FREE#2",
            endpoint = "149.34.244.10:51820",
            privKey = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
            pubKey = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD="
        )

        // Customize MASQUE first, then switch to GOOL (matching UI protocol-switch flow) and customize GOOL fields
        sourceRepo.updateConfig(
            sourceRepo.config.value.copy(
                protocol = AetherProtocol.MASQUE,
                masqueSni = "custom-sni.example.com",
                fragmentSize = "20-40",
                mtu = 1260
            )
        )
        sourceRepo.updateConfig(sourceRepo.config.value.copy(protocol = AetherProtocol.GOOL))
        sourceRepo.updateConfig(
            sourceRepo.config.value.copy(
                goolNeighborEgress = false,
                mtu = 1240,
                connectionMode = ConnectionMode.TUNNEL,
                tunnelEngine = TunnelEngine.HEV_TUN2SOCKS,
                tunnelAllApps = false,
                tunneledPackages = setOf("org.mozilla.firefox"),
                blockedPackages = setOf("com.tracker.app"),
                excludedPackages = setOf("ir.bank.app"),
                routingRules = listOf(
                    RoutingRule("divar.ir", RoutingMode.DIRECT),
                    RoutingRule("ads.example", RoutingMode.BLOCK)
                ),
                bypassIran = true,
                teamName = "my-zt-team",
                accessEmail = "zt@example.com",
                killSwitch = true,
                strictKillSwitch = true,
                ipv6Leak = false,
                cloakEnabled = true,
                cloakSniList = "www.bing.com,www.microsoft.com",
                psiphonEnabled = true,
                psiphonEgressRegion = "NL",
                exitNodeMode = ExitNodeMode.CUSTOM_WG,
                customWgConfig = wg1,
                customWgProfiles = listOf(wg1, wg2),
                customWgAutoSelect = true,
                customSocks5Host = "10.0.0.5",
                customSocks5Port = 1088,
                firefoxVpnAccount = "secret.mozilla@example.com",
                firefoxVpnToken = "fxa:super-secret-oauth-proxypass-token-12345",
                firefoxVpnCountry = "ch",
                firefoxVpnPort = 10815,
                appLanguage = "fa",
                connectButtonStyle = "swipe_manual",
                appTheme = "glass"
            )
        )
        sourceSettings.putString("app_theme_pref", "glass")
        SpeedTestRepository.updateConfig(
            SpeedTestConfig(
                selectedServer = SpeedTestServer.OFAKIN,
                showBits = true,
                downloadSizeMb = 25,
                uploadSizeMb = 15,
                pingSamples = 30,
                customServerUrl = "https://speed.custom.example",
                downloadStreams = 5,
                pingWarmup = 2,
                autoUnit = false
            )
        )
        DnsBenchmarkRepository.restoreBackup(
            DnsBenchmarkBackup(
                includeIpv6 = false,
                customDns = "9.9.9.9, 1.1.1.1",
                enabledIds = (DnsBenchmarkRepository.allCatalog.map { it.id }.toSet() - "google-1")
            ),
            targetSettings = sourceSettings
        )
        sourceRepo.cacheEgressRegions(listOf("ZZ"))

        val backupJson = sourceRepo.getFullConfigJson()

        // 1. Account credentials MUST NOT appear anywhere in exported JSON
        assertFalse("Firefox email must be excluded", backupJson.contains("secret.mozilla@example.com"))
        assertFalse("Firefox token must be excluded", backupJson.contains("super-secret-oauth-proxypass-token-12345"))

        // 2. Imported Proton WG profiles & all sections MUST be present
        assertTrue(backupJson.contains("185.159.157.2:51820"))
        assertTrue(backupJson.contains("149.34.244.10:51820"))
        assertTrue(backupJson.contains("NL-FREE#1"))
        assertTrue(backupJson.contains("JP-FREE#2"))
        assertTrue(backupJson.contains("custom-sni.example.com"))
        assertTrue(backupJson.contains("divar.ir"))
        assertTrue(backupJson.contains("glass"))
        assertTrue(backupJson.contains("OFAKIN"))
        assertTrue(backupJson.contains("9.9.9.9"))

        // 3. Restore onto clean phone (verify no source credentials leaked)
        val cleanTargetSettings = StrictSettings()
        val cleanTargetRepo = AetherConfigRepository.createForTest(cleanTargetSettings)
        assertTrue(cleanTargetRepo.restoreFullConfig(backupJson))

        val restored = cleanTargetRepo.config.value
        assertEquals(AetherProtocol.GOOL, restored.protocol)
        assertFalse(restored.goolNeighborEgress)
        assertEquals(ExitNodeMode.CUSTOM_WG, restored.exitNodeMode)
        assertEquals(2, restored.customWgProfiles.size)
        assertEquals("185.159.157.2:51820", restored.customWgConfig.endpoint)
        assertTrue(restored.customWgAutoSelect)
        assertEquals("", restored.firefoxVpnAccount)
        assertEquals("", restored.firefoxVpnToken)
        assertEquals("ch", restored.firefoxVpnCountry)
        assertEquals(10815, restored.firefoxVpnPort)
        assertEquals("glass", restored.appTheme)
        assertEquals("glass", cleanTargetSettings.getString("app_theme_pref", ""))
        assertEquals("fa", restored.appLanguage)
        assertEquals("swipe_manual", restored.connectButtonStyle)
        assertTrue(restored.killSwitch)
        assertTrue(restored.strictKillSwitch)
        assertFalse(restored.ipv6Leak)
        assertEquals(2, restored.routingRules.size)
        assertFalse(restored.tunnelAllApps)
        assertTrue("org.mozilla.firefox" in restored.tunneledPackages)
        assertTrue("com.tracker.app" in restored.blockedPackages)
        assertTrue("ir.bank.app" in restored.excludedPackages)
        assertEquals("my-zt-team", restored.teamName)
        assertTrue(restored.cloakEnabled)
        assertTrue(restored.psiphonEnabled)
        assertEquals("NL", restored.psiphonEgressRegion)

        // Switching to MASQUE restores the backed-up MASQUE protocol settings too
        cleanTargetRepo.updateConfig(cleanTargetRepo.config.value.copy(protocol = AetherProtocol.MASQUE))
        assertEquals("custom-sni.example.com", cleanTargetRepo.config.value.masqueSni)
        assertEquals("20-40", cleanTargetRepo.config.value.fragmentSize)
        assertEquals(1260, cleanTargetRepo.config.value.mtu)

        // SpeedTest & DNS Benchmark restored cleanly
        val restoredSpeed = SpeedTestRepository.exportConfig(cleanTargetSettings)
        assertEquals(SpeedTestServer.OFAKIN, restoredSpeed.selectedServer)
        assertTrue(restoredSpeed.showBits)
        assertEquals(25, restoredSpeed.downloadSizeMb)
        assertEquals(5, restoredSpeed.downloadStreams)

        val restoredDns = DnsBenchmarkRepository.exportBackup(cleanTargetSettings)
        assertFalse(restoredDns.includeIpv6)
        assertEquals("9.9.9.9,1.1.1.1", restoredDns.customDns)
        assertFalse("google-1" in restoredDns.enabledIds)
        assertTrue("ZZ" in PsiphonEgressRegistry.availableRegions.value)
        assertTrue("ZZ" in cleanTargetSettings.getString("psiphon_egress_regions_cache", ""))

        // Simulating app restart reads back persisted values cleanly
        val relaunched = AetherConfigRepository.createForTest(cleanTargetSettings)
        assertEquals("glass", relaunched.config.value.appTheme)
        assertTrue(relaunched.config.value.killSwitch)
        assertTrue(relaunched.config.value.strictKillSwitch)
        assertFalse(relaunched.config.value.ipv6Leak)
        assertEquals(2, relaunched.config.value.customWgProfiles.size)

        // 4. Restore onto another device already logged into Firefox preserves local account/token
        val loggedInSettings = StrictSettings()
        val loggedInRepo = AetherConfigRepository.createForTest(loggedInSettings)
        loggedInRepo.updateConfig(
            loggedInRepo.config.value.copy(
                firefoxVpnAccount = "local.phone@mozilla.com",
                firefoxVpnToken = "fxa:local-device-token"
            )
        )
        assertTrue(loggedInRepo.restoreFullConfig(backupJson))
        assertEquals("local.phone@mozilla.com", loggedInRepo.config.value.firefoxVpnAccount)
        assertEquals("fxa:local-device-token", loggedInRepo.config.value.firefoxVpnToken)
        assertEquals("ch", loggedInRepo.config.value.firefoxVpnCountry)
        assertEquals(10815, loggedInRepo.config.value.firefoxVpnPort)
    }

    @Test
    fun legacyV1BackupRestoresSafelyAndIgnoresImportedFirefoxCredentials() {
        val wg = protonProfile(
            id = "wg_legacy",
            name = "Legacy Proton WG",
            endpoint = "198.51.100.4:51820",
            privKey = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=",
            pubKey = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF="
        )
        val legacyConfig = AetherConfig(
            presetId = "custom",
            protocol = AetherProtocol.WG,
            mtu = 1340,
            exitNodeMode = ExitNodeMode.CUSTOM_WG,
            customWgConfig = wg,
            customWgProfiles = listOf(wg),
            firefoxVpnAccount = "leaked-old@mozilla.com",
            firefoxVpnToken = "fxa:old-leaked-token",
            firefoxVpnCountry = "de",
            firefoxVpnPort = 10822,
            appTheme = "emerald"
        )
        val legacyJson = Json.encodeToString(legacyConfig)

        val targetSettings = StrictSettings()
        val targetRepo = AetherConfigRepository.createForTest(targetSettings)
        targetRepo.updateConfig(
            targetRepo.config.value.copy(
                firefoxVpnAccount = "current@mozilla.com",
                firefoxVpnToken = "fxa:keep-me"
            )
        )

        assertTrue(targetRepo.restoreFullConfig(legacyJson))
        val restored = targetRepo.config.value
        assertEquals(AetherProtocol.WG, restored.protocol)
        assertEquals(1340, restored.mtu)
        assertEquals("198.51.100.4:51820", restored.customWgConfig.endpoint)
        assertEquals(1, restored.customWgProfiles.size)
        assertEquals("emerald", restored.appTheme)
        assertEquals("de", restored.firefoxVpnCountry)
        assertEquals(10822, restored.firefoxVpnPort)
        assertEquals("current@mozilla.com", restored.firefoxVpnAccount)
        assertEquals("fxa:keep-me", restored.firefoxVpnToken)
    }

    @Test
    fun presetActiveStillPreservesCustomManualConfigAcrossBackupAndRestore() {
        val sourceSettings = StrictSettings()
        val sourceRepo = AetherConfigRepository.createForTest(sourceSettings)
        sourceRepo.applyPreset("turbo")
        // Simulate a distinct manual profile stored under manual_ alongside an active preset
        sourceSettings.putString("manual_protocol", AetherProtocol.WG.name)
        sourceSettings.putInt("manual_mtu", 1360)
        sourceSettings.putString("manual_wg_peer", "162.159.192.9:2408")
        assertEquals("turbo", sourceRepo.config.value.presetId)
        assertEquals(AetherProtocol.MASQUE, sourceRepo.config.value.protocol)

        val backupJson = sourceRepo.getFullConfigJson()

        val targetSettings = StrictSettings()
        val targetRepo = AetherConfigRepository.createForTest(targetSettings)
        assertTrue(targetRepo.restoreFullConfig(backupJson))
        assertEquals("turbo", targetRepo.config.value.presetId)
        assertEquals(AetherProtocol.MASQUE, targetRepo.config.value.protocol)

        // Switching to "custom" restores the backed-up manual WireGuard tuning cleanly
        targetRepo.applyPreset("custom")
        assertEquals(AetherProtocol.WG, targetRepo.config.value.protocol)
        assertEquals(1360, targetRepo.config.value.mtu)
        assertEquals("162.159.192.9:2408", targetRepo.config.value.wgPeer)
    }

    @Test
    fun invalidOrUnrecognizedBackupJsonReturnsFalseWithoutMutatingConfig() {
        val settings = StrictSettings()
        val repo = AetherConfigRepository.createForTest(settings)
        repo.updateConfig(repo.config.value.copy(mtu = 1310))

        assertFalse(repo.restoreFullConfig("{}"))
        assertFalse(repo.restoreFullConfig("""{"hello":"world"}"""))
        assertFalse(repo.restoreFullConfig("not valid json"))
        assertEquals(1310, repo.config.value.mtu)
    }
}
