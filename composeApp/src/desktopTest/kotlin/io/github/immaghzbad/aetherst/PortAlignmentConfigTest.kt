package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PortAlignmentConfigTest {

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
}
