package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.platform.Settings
import io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository
import io.github.immaghzbad.aetherst.shared.data.MockLocationRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MockLocationExitSyncTest {

    private class MemorySettings : Settings {
        private val entries = mutableMapOf<String, Any>()

        override fun getString(key: String, defaultValue: String): String = entries[key] as? String ?: defaultValue
        override fun putString(key: String, value: String) { entries[key] = value }
        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = entries[key] as? Boolean ?: defaultValue
        override fun putBoolean(key: String, value: Boolean) { entries[key] = value }
        override fun getInt(key: String, defaultValue: Int): Int = entries[key] as? Int ?: defaultValue
        override fun putInt(key: String, value: Int) { entries[key] = value }
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> =
            entries[key] as? Set<String> ?: defaultValue
        override fun putStringSet(key: String, value: Set<String>) { entries[key] = value.toSet() }
    }

    @Test
    fun coordinatesValidationRejectsInvalidValues() {
        val valid = MockLocationRepository.valid(35.6892, 51.3890)
        assertNotNull(valid)
        assertEquals(35.6892, valid!!.latitude, 1e-6)
        assertEquals(51.3890, valid.longitude, 1e-6)
        assertNull(MockLocationRepository.valid(null, 10.0))
        assertNull(MockLocationRepository.valid(91.0, 10.0))
        assertNull(MockLocationRepository.valid(10.0, -181.0))
        assertNull(MockLocationRepository.valid(0.0, 0.0))
        assertNull(MockLocationRepository.valid(Double.NaN, 10.0))
    }

    @Test
    fun mockLocationSettingsPersistAcrossRestart() {
        val settings = MemorySettings()
        val repo = AetherConfigRepository.createForTest(settings)
        repo.updateConfig(
            repo.config.value.copy(
                mockLocationEnabled = true,
                mockLocationLat = 48.8566,
                mockLocationLon = 2.3522,
                mockLocationAuto = false
            )
        )
        val reloaded = AetherConfigRepository.createForTest(settings)
        val cfg = reloaded.config.value
        assertTrue(cfg.mockLocationEnabled)
        assertEquals(48.8566, cfg.mockLocationLat, 1e-6)
        assertEquals(2.3522, cfg.mockLocationLon, 1e-6)
        assertFalse(cfg.mockLocationAuto)
    }

    @Test
    fun autoSyncOnlyUpdatesWhenEnabledAndAuto() {
        val settings = MemorySettings()
        val repo = AetherConfigRepository.createForTest(settings)
        // Disabled mock location ignores exit-IP sync.
        assertFalse(repo.updateMockLocationCoordinates(10.0, 20.0))

        repo.updateConfig(repo.config.value.copy(mockLocationEnabled = true, mockLocationAuto = true))
        assertTrue(repo.updateMockLocationCoordinates(10.0, 20.0))
        assertEquals(10.0, repo.config.value.mockLocationLat, 1e-6)
        assertEquals(20.0, repo.config.value.mockLocationLon, 1e-6)
        // Identical coordinates are a no-op.
        assertFalse(repo.updateMockLocationCoordinates(10.0, 20.0))
        // Invalid coordinates are rejected.
        assertFalse(repo.updateMockLocationCoordinates(91.0, 20.0))
        assertFalse(repo.updateMockLocationCoordinates(0.0, 0.0))

        // Manual mode keeps the user's coordinates and ignores exit-IP sync.
        repo.updateConfig(repo.config.value.copy(mockLocationAuto = false))
        assertFalse(repo.updateMockLocationCoordinates(30.0, 40.0))
        assertEquals(10.0, repo.config.value.mockLocationLat, 1e-6)
        assertEquals(20.0, repo.config.value.mockLocationLon, 1e-6)
    }
}
