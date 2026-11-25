package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.i18n.StringsEn
import io.github.immaghzbad.aetherst.shared.i18n.StringsFa
import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.AetherProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ZeroTrustConfigTest {

    @Test
    fun sanitizeTeamNameExtractsSlugFromCloudflareAccessUrls() {
        assertEquals("my-org", AetherConfig.sanitizeTeamName("my-org"))
        assertEquals("my-org", AetherConfig.sanitizeTeamName("  https://my-org.cloudflareaccess.com/warp "))
        assertEquals("my-org", AetherConfig.sanitizeTeamName("http://my-org.cloudflareaccess.com"))
        assertEquals("team-aether", AetherConfig.sanitizeTeamName("team-aether.cloudflareaccess.com/cdn-cgi"))
    }

    @Test
    fun zeroTrustValidationRequiresTeamAndSingleAuthMethodLocalized() {
        val noTeam = AetherConfig(protocol = AetherProtocol.ZERO_TRUST, teamName = "   ", accessEmail = "a@b.com")
        assertEquals(StringsFa.TOAST_ZT_TEAM_REQUIRED, noTeam.zeroTrustErrorLocalized(StringsFa))

        val noAuth = AetherConfig(protocol = AetherProtocol.ZERO_TRUST, teamName = "org-free")
        assertEquals(StringsEn.TOAST_ZT_PROVIDE_ONE_AUTH, noAuth.zeroTrustErrorLocalized(StringsEn))

        val multiAuth = AetherConfig(
            protocol = AetherProtocol.ZERO_TRUST,
            teamName = "org-free",
            accessEmail = "a@b.com",
            accessToken = "tok"
        )
        assertEquals(StringsEn.TOAST_ZT_ONLY_ONE_AUTH, multiAuth.zeroTrustErrorLocalized(StringsEn))

        val partialServiceToken = AetherConfig(
            protocol = AetherProtocol.ZERO_TRUST,
            teamName = "org-free",
            accessId = "client-id"
        )
        assertNotNull(partialServiceToken.zeroTrustErrorLocalized(StringsEn))

        val validEmailOtp = AetherConfig(
            protocol = AetherProtocol.ZERO_TRUST,
            teamName = "https://org-free.cloudflareaccess.com/warp",
            accessEmail = "user@example.com"
        )
        assertNull(validEmailOtp.zeroTrustErrorLocalized(StringsEn))
        assertEquals("org-free", validEmailOtp.normalizedTeamName())
    }

    @Test
    fun effectiveZeroTrustConfigHandlesStaySignedInAndJwtExpiry() {
        val futureEpoch = (System.currentTimeMillis() / 1000L) + 3600L
        val pastEpoch = (System.currentTimeMillis() / 1000L) - 3600L
        val header = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"alg":"RS256"}""".toByteArray())
        val pastPayload = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"exp":$pastEpoch}""".toByteArray())
        val expiredJwt = "$header.$pastPayload.sig"

        val baseCfg = AetherConfig(
            protocol = AetherProtocol.ZERO_TRUST,
            teamName = "https://acme.cloudflareaccess.com/warp",
            accessToken = expiredJwt,
            ztTokenExpiry = AetherConfig().parseJwtExpiry(expiredJwt),
            ztStaySignedIn = true
        )
        assertTrue(baseCfg.ztTokenExpiry > 0L)
        val afterExpiry = baseCfg.effectiveZeroTrustConfig()
        assertEquals("acme", afterExpiry.teamName)
        assertEquals("", afterExpiry.accessToken)

        val validPayload = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"exp":$futureEpoch}""".toByteArray())
        val validJwt = "$header.$validPayload.sig"
        val ephemeralCfg = baseCfg.copy(
            accessToken = validJwt,
            ztTokenExpiry = baseCfg.parseJwtExpiry(validJwt),
            ztStaySignedIn = false
        )
        assertEquals("", ephemeralCfg.effectiveZeroTrustConfig().accessToken)

        val retainedCfg = ephemeralCfg.copy(ztStaySignedIn = true).effectiveZeroTrustConfig()
        assertEquals(validJwt, retainedCfg.accessToken)
    }
}
