package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.util.CountryNames
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ProfileFlagResolutionTest {

    @Test
    fun resolvesProtonStyleNames() {
        assertEquals("US", CountryNames.codeFromText("US-FREE#2"))
        assertEquals("US", CountryNames.codeFromText("US-BOM#9"))
        assertEquals("DE", CountryNames.codeFromText("ProtonVPN DE-1"))
        assertEquals("NL", CountryNames.codeFromText("nl_amsterdam"))
        assertEquals("GB", CountryNames.codeFromText("UK-1"))
        assertEquals("AE", CountryNames.codeFromText("UAE Dubai"))
    }

    @Test
    fun resolvesFullCountryNamesWithoutSubstringFalsePositives() {
        assertEquals("NL", CountryNames.codeFromText("ProtonVPN Netherlands"))
        assertEquals("US", CountryNames.codeFromText("United States #3"))
        // "Niger" must not win over "Nigeria", and "Oman" must not match inside "Romania".
        assertEquals("NG", CountryNames.codeFromText("Nigeria"))
        assertEquals("RO", CountryNames.codeFromText("Romania"))
    }

    @Test
    fun returnsNullWhenNothingMatches() {
        assertNull(CountryNames.codeFromText(""))
        assertNull(CountryNames.codeFromText("149.34.244.20:51820"))
        assertNull(CountryNames.codeFromText("Proton WireGuard"))
    }

    @Test
    fun profileDisplayNameFallsBackToEndpointAndDoesNotResolve() {
        val cfg = CustomWireGuardConfig(name = "", endpoint = "149.34.244.20:51820")
        assertNull(CountryNames.codeFromText(cfg.displayName))
    }

    @Test
    fun isValidCodeOnlyAcceptsKnownIsoCodes() {
        assertEquals(true, CountryNames.isValidCode("us"))
        assertEquals(true, CountryNames.isValidCode("NL"))
        assertEquals(false, CountryNames.isValidCode("WG"))
        assertEquals(false, CountryNames.isValidCode(""))
    }
}
