package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PortAlignmentConfigTest {

    /**
     * Simulates Android SharedPreferencesImpl strict runtime type enforcement:
     * reading any key with a mismatched getter throws ClassCastException.
     */
    private class StrictSharedPreferencesSettings : Settings {
        private val entries = mutableMapOf<String, Any>()

        override fun getString(key: String, defaultValue: String): String {
            val raw = entries[key] ?: return defaultValue
            return raw as? String
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to java.lang.String for key=$key")
        }

        override fun putString(key: String, value: String) { entries[key] = value }

        override fun getBoolean(key: String, defaultValue: Boolean): Boolean {
            val raw = entries[key] ?: return defaultValue
            return raw as? Boolean
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to java.lang.Boolean for key=$key")
        }

        override fun putBoolean(key: String, value: Boolean) { entries[key] = value }

        override fun getInt(key: String, defaultValue: Int): Int {
            val raw = entries[key] ?: return defaultValue
            return raw as? Int
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to java.lang.Integer for key=$key")
        }

        override fun putInt(key: String, value: Int) { entries[key] = value }

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> {
            val raw = entries[key] ?: return defaultValue
            return raw as? Set<String>
                ?: throw ClassCastException("${raw::class.java.name} cannot be cast to java.util.Set for key=$key")
        }

        override fun putStringSet(key: String, value: Set<String>) { entries[key] = value.toSet() }
    }

    private class InMemorySettings(
        initialStrings: Map<String, String> = emptyMap()
    ) : Settings {
        val strings = initialStrings.toMutableMap()
        private val booleans = mutableMapOf<String, Boolean>()
        private val ints = mutableMapOf<String, Int>()
        private val stringSets = mutableMapOf<String, Set<String>>()

        override fun getString(key: String, defaultValue: String): String = strings[key] ?: defaultValue
        override fun putString(key: String, value: String) { strings[key] = value }
        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = booleans[key] ?: defaultValue
        override fun putBoolean(key: String, value: Boolean) { booleans[key] = value }
        override fun getInt(key: String, defaultValue: Int): Int = ints[key] ?: defaultValue
        override fun putInt(key: String, value: Int) { ints[key] = value }
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> = stringSets[key] ?: defaultValue
        override fun putStringSet(key: String, value: Set<String>) { stringSets[key] = value }
    }

    @Test
    fun freshConfigDefaultsToSocks2020AndHttp2021() {
        val modelDefault = AetherConfig()
        assertEquals("2020", modelDefault.socksPort)
        assertEquals("2021", modelDefault.httpPort)

        val repo = AetherConfigRepository.createForTest(InMemorySettings())
        assertEquals("2020", repo.config.value.socksPort)
        assertEquals("2021", repo.config.value.httpPort)
        assertTrue("Desktop fresh default should enable Iran direct bypass", repo.config.value.bypassIran)
    }

    @Test
    fun existingUserCustomPortsArePreservedWithoutSilentOverwrite() {
        val existingSettings = InMemorySettings(
            mapOf(
                "socks_port" to "10808",
                "http_port" to "10809"
            )
        )
        val repo = AetherConfigRepository.createForTest(existingSettings)
        assertEquals("10808", repo.config.value.socksPort)
        assertEquals("10809", repo.config.value.httpPort)

        // Legacy saved default pairs must also remain untouched if already stored by the user
        val legacySettings = InMemorySettings(
            mapOf(
                "socks_port" to "2021",
                "http_port" to "2020"
            )
        )
        val legacyRepo = AetherConfigRepository.createForTest(legacySettings)
        assertEquals("2021", legacyRepo.config.value.socksPort)
        assertEquals("2020", legacyRepo.config.value.httpPort)
    }

    @Test
    fun identicalSocksAndHttpPortsResolveCleanlyTo2020And2021() {
        val repo = AetherConfigRepository.createForTest(InMemorySettings())
        repo.updateConfig(repo.config.value.copy(socksPort = "2020", httpPort = "2020"))
        assertEquals("2020", repo.config.value.socksPort)
        assertEquals("2021", repo.config.value.httpPort)
    }

    @Test
    fun strictSharedPreferencesUpgradeAndRelaunchNeverThrowsClassCastException() {
        // Simulate upgrade from v2.4.4* where bypass_iran & manual_bypass_iran were Boolean
        val strictUpgrade = StrictSharedPreferencesSettings().apply {
            putBoolean("bypass_iran", false)
            putBoolean("manual_bypass_iran", false)
            putString("socks_port", "2021")
            putString("http_port", "2020")
        }
        val upgraded = AetherConfigRepository.createForTest(strictUpgrade)
        assertFalse(upgraded.config.value.bypassIran)

        // Mutate and save via updateConfig, then simulate second app launch reading back all keys
        upgraded.updateConfig(upgraded.config.value.copy(bypassIran = true))
        val relaunched = AetherConfigRepository.createForTest(strictUpgrade)
        assertTrue(relaunched.config.value.bypassIran)

        // Fresh install -> save -> relaunch cycle under strict SharedPreferences semantics
        val freshStrict = StrictSharedPreferencesSettings()
        val firstLaunch = AetherConfigRepository.createForTest(freshStrict)
        firstLaunch.updateConfig(firstLaunch.config.value.copy(bypassIran = false))
        val secondLaunch = AetherConfigRepository.createForTest(freshStrict)
        assertFalse(secondLaunch.config.value.bypassIran)
    }

    @Test
    fun migratesLegacy1819And1820DefaultsTo2020And2021WhilePreservingCustomPorts() {
        val legacyDefaultSettings = InMemorySettings(
            mapOf(
                "socks_port" to "1819",
                "http_port" to "1820",
                "manual_socks_port" to "1819",
                "manual_http_port" to "1820"
            )
        )
        val migratedRepo = AetherConfigRepository.createForTest(legacyDefaultSettings)
        assertEquals("2020", migratedRepo.config.value.socksPort)
        assertEquals("2021", migratedRepo.config.value.httpPort)
        assertEquals("2020", legacyDefaultSettings.getString("manual_socks_port", ""))
        assertEquals("2021", legacyDefaultSettings.getString("manual_http_port", ""))

        // Re-running if user subsequently sets a custom port 1819 after migration stays untouched
        migratedRepo.updateConfig(migratedRepo.config.value.copy(socksPort = "1819", httpPort = "1820"))
        val relaunched = AetherConfigRepository.createForTest(legacyDefaultSettings)
        assertEquals("1819", relaunched.config.value.socksPort)
        assertEquals("1820", relaunched.config.value.httpPort)

        // Custom user ports before migration must never be overwritten
        val customSettings = InMemorySettings(
            mapOf(
                "socks_port" to "9050",
                "http_port" to "9051"
            )
        )
        val customRepo = AetherConfigRepository.createForTest(customSettings)
        assertEquals("9050", customRepo.config.value.socksPort)
        assertEquals("9051", customRepo.config.value.httpPort)
    }
}
