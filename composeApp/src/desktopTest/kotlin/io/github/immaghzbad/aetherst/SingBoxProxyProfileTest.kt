package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.model.AetherConfig
import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
import io.github.immaghzbad.aetherst.shared.net.Layer2ExitResolver
import io.github.immaghzbad.aetherst.shared.net.SingBoxProfileExitTunnel
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyLinks
import io.github.immaghzbad.aetherst.shared.model.SingBoxProxyProfile
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class SingBoxProxyProfileTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun b64(value: String): String = Base64.getEncoder().encodeToString(value.toByteArray(Charsets.UTF_8))

    @Test
    fun parsesVlessRealityOverTcpAndChainsThroughLayer1() {
        val link = "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443" +
            "?security=reality&sni=www.cloudflare.com&fp=chrome&pbk=PUBKEY123&sid=ab12&flow=xtls-rprx-vision&type=tcp#DE-Reality"
        val profile = SingBoxProxyLinks.parse(link)
        assertNotNull(profile)
        profile!!
        assertEquals("vless", profile.protocol)
        assertEquals("cdn.example.com", profile.host)
        assertEquals(443, profile.port)
        assertEquals("DE-Reality", profile.name)
        assertTrue(profile.isValid())
        assertTrue(profile.supportsLayer1Detour())

        val outbound = profile.outboundObject()!!
        assertEquals("11111111-2222-3333-4444-555555555555", outbound["uuid"]!!.jsonPrimitive.content)
        assertEquals("xtls-rprx-vision", outbound["flow"]!!.jsonPrimitive.content)
        val tls = outbound["tls"]!!.jsonObject
        assertEquals("www.cloudflare.com", tls["server_name"]!!.jsonPrimitive.content)
        assertEquals("chrome", tls["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)
        assertEquals("PUBKEY123", tls["reality"]!!.jsonObject["public_key"]!!.jsonPrimitive.content)
        assertEquals("ab12", tls["reality"]!!.jsonObject["short_id"]!!.jsonPrimitive.content)

        val config = Json.parseToJsonElement(SingBoxProxyLinks.buildSingBoxConfig(10807, "127.0.0.1", 2020, profile)!!).jsonObject
        val outbounds = config["outbounds"]!!.jsonArray
        val proxy = outbounds[0].jsonObject
        assertEquals("proxy", proxy["tag"]!!.jsonPrimitive.content)
        assertEquals("layer1", proxy["detour"]!!.jsonPrimitive.content)
        val layer1 = outbounds[1].jsonObject
        assertEquals("socks", layer1["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", layer1["server"]!!.jsonPrimitive.content)
        assertEquals(2020, layer1["server_port"]!!.jsonPrimitive.content.toInt())
        assertEquals("proxy", config["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        val inbounds = config["inbounds"]!!.jsonArray
        assertEquals(1, inbounds.size)
        assertEquals("socks", inbounds[0].jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals(10807, inbounds[0].jsonObject["listen_port"]!!.jsonPrimitive.content.toInt())
    }

    @Test
    fun parsesVlessWebSocketAndGrpcTransport() {
        val ws = SingBoxProxyLinks.parse(
            "vless://11111111-2222-3333-4444-555555555555@ws.example.com:8443?security=tls&type=ws&path=%2Fchat&host=cdn.example.com&sni=cdn.example.com#WS"
        )!!
        val wsOut = ws.outboundObject()!!
        assertEquals("ws", wsOut["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("/chat", wsOut["transport"]!!.jsonObject["path"]!!.jsonPrimitive.content)
        assertEquals("cdn.example.com", wsOut["transport"]!!.jsonObject["headers"]!!.jsonObject["Host"]!!.jsonPrimitive.content)

        val grpc = SingBoxProxyLinks.parse(
            "vless://11111111-2222-3333-4444-555555555555@grpc.example.com:443?security=tls&type=grpc&serviceName=svc&sni=grpc.example.com#gRPC"
        )!!
        val grpcOut = grpc.outboundObject()!!
        assertEquals("grpc", grpcOut["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("svc", grpcOut["transport"]!!.jsonObject["service_name"]!!.jsonPrimitive.content)
    }

    @Test
    fun parsesVmessBase64Json() {
        val payload = b64(
            """{"v":"2","ps":"VMess DE","add":"vm.example.com","port":"8080","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/vm","tls":"tls","sni":"vm.example.com"}"""
        )
        val profile = SingBoxProxyLinks.parse("vmess://$payload")
        assertNotNull(profile)
        profile!!
        assertEquals("vmess", profile.protocol)
        assertEquals("VMess DE", profile.name)
        assertEquals("vm.example.com", profile.host)
        assertEquals(8080, profile.port)
        assertTrue(profile.supportsLayer1Detour())
        val out = profile.outboundObject()!!
        assertEquals("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", out["uuid"]!!.jsonPrimitive.content)
        assertEquals(true, out["tls"]!!.jsonObject["enabled"]!!.jsonPrimitive.content.toBoolean())
        assertEquals("ws", out["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun parsesTrojan() {
        val profile = SingBoxProxyLinks.parse(
            "trojan://s3cret%40pass@trojan.example.com:443?sni=trojan.example.com&type=ws&path=%2Ftr&allowInsecure=1#Trojan"
        )!!
        assertEquals("trojan", profile.protocol)
        assertEquals("s3cret@pass", profile.outboundObject()!!["password"]!!.jsonPrimitive.content)
        assertEquals(true, profile.outboundObject()!!["tls"]!!.jsonObject["insecure"]!!.jsonPrimitive.content.toBoolean())
        assertEquals("ws", profile.outboundObject()!!["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun parsesShadowsocksBothLinkFormats() {
        val sip002 = "ss://${b64("aes-256-gcm:pa ss+word")}@ss.example.com:8388#SS-SIP002"
        val p1 = SingBoxProxyLinks.parse(sip002)!!
        assertEquals("shadowsocks", p1.protocol)
        assertEquals("aes-256-gcm", p1.outboundObject()!!["method"]!!.jsonPrimitive.content)
        assertEquals("pa ss+word", p1.outboundObject()!!["password"]!!.jsonPrimitive.content)
        assertEquals(8388, p1.port)

        val legacy = "ss://${b64("chacha20-ietf-poly1305:pw123@ss2.example.com:8389")}#SS-Legacy"
        val p2 = SingBoxProxyLinks.parse(legacy)!!
        assertEquals("chacha20-ietf-poly1305", p2.outboundObject()!!["method"]!!.jsonPrimitive.content)
        assertEquals("ss2.example.com", p2.host)
        assertEquals(8389, p2.port)
    }

    @Test
    fun parsesHysteria2AndTuicWithoutLayer1Detour() {
        val hy2 = SingBoxProxyLinks.parse(
            "hy2://hypass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw#HY2"
        )!!
        assertEquals("hysteria2", hy2.protocol)
        assertFalse(hy2.supportsLayer1Detour())
        val hy2Out = hy2.outboundObject()!!
        assertEquals("hypass", hy2Out["password"]!!.jsonPrimitive.content)
        assertEquals("salamander", hy2Out["obfs"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("obfspw", hy2Out["obfs"]!!.jsonObject["password"]!!.jsonPrimitive.content)
        val hy2Config = Json.parseToJsonElement(SingBoxProxyLinks.buildSingBoxConfig(10807, "127.0.0.1", 2020, hy2)!!).jsonObject
        val hy2Proxy = hy2Config["outbounds"]!!.jsonArray[0].jsonObject
        assertNull(hy2Proxy["detour"])

        val tuic = SingBoxProxyLinks.parse(
            "tuic://11111111-2222-3333-4444-555555555555:tuicpass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&alpn=h3#TUIC"
        )!!
        assertEquals("tuic", tuic.protocol)
        assertFalse(tuic.supportsLayer1Detour())
        val tuicOut = tuic.outboundObject()!!
        assertEquals("bbr", tuicOut["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("h3", tuicOut["tls"]!!.jsonObject["alpn"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun parsesBatchAndRejectsInvalidLinks() {
        val text = """
            vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#A
            not a link
            trojan://pw@b.example.com:443#B
            vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#A
            vmess://!!!notbase64!!!
            hysteria2://
        """.trimIndent()
        val parsed = SingBoxProxyLinks.parseBatch(text)
        assertEquals(2, parsed.size)
        assertEquals(listOf("vless", "trojan"), parsed.map { it.protocol })
        assertEquals(2, parsed.map { it.id }.distinct().size)
        assertNull(SingBoxProxyLinks.parse(""))
        assertNull(SingBoxProxyLinks.parse("http://example.com"))
    }

    @Test
    fun exitModeAndProfilesSurviveJsonRoundTrip() {
        val profile = SingBoxProxyLinks.parse("trojan://pw@b.example.com:443#B")!!
        val modeJson = json.encodeToString(ExitNodeMode.CUSTOM_PROXY)
        assertEquals(ExitNodeMode.CUSTOM_PROXY, json.decodeFromString<ExitNodeMode>(modeJson))
        val profileJson = json.encodeToString(profile)
        val decoded = json.decodeFromString<SingBoxProxyProfile>(profileJson)
        assertEquals(profile, decoded)
        assertTrue(decoded.isValid())
    }

    @Test
    fun decodesBase64AndPlainSubscriptionBodies() {
        val links = "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#A\ntrojan://pw@b.example.com:443#B"
        val encoded = Base64.getEncoder().encodeToString(links.toByteArray(Charsets.UTF_8))
        assertEquals(links, SingBoxProxyLinks.decodeSubscriptionBody(encoded))
        assertEquals(links, SingBoxProxyLinks.decodeSubscriptionBody(links))
        // URL-safe base64 without padding should also decode
        val urlSafe = Base64.getUrlEncoder().withoutPadding().encodeToString(links.toByteArray(Charsets.UTF_8))
        assertEquals(links, SingBoxProxyLinks.decodeSubscriptionBody(urlSafe))
        assertEquals("", SingBoxProxyLinks.decodeSubscriptionBody("   "))
        // Garbage that contains no link stays unchanged and parseBatch drops it
        assertTrue(SingBoxProxyLinks.parseBatch(SingBoxProxyLinks.decodeSubscriptionBody("not-a-sub")).isEmpty())
    }

    @Test
    fun proxyFailoverOrderHonorsSelectedLastGoodAndAutoSelect() {
        val p1 = SingBoxProxyLinks.parse("trojan://pw@a.example.com:443#A")!!
        val p2 = SingBoxProxyLinks.parse("trojan://pw@b.example.com:443#B")!!
        val p3 = SingBoxProxyLinks.parse("trojan://pw@c.example.com:443#C")!!
        val base = AetherConfig(
            exitNodeMode = ExitNodeMode.CUSTOM_PROXY,
            singBoxProfiles = listOf(p1, p2, p3),
            singBoxProfileId = p2.id
        )
        try {
            io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider.lastGoodProxyProfileId = null
            assertEquals(listOf(p2.id, p1.id, p3.id), Layer2ExitResolver.orderedProxyProfiles(base).map { it.id })

            io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider.lastGoodProxyProfileId = p3.id
            assertEquals(listOf(p2.id, p3.id, p1.id), Layer2ExitResolver.orderedProxyProfiles(base).map { it.id })

            val auto = base.copy(
                singBoxAutoSelect = true,
                singBoxProfiles = listOf(
                    p1.copy(lastPingMs = -1L),
                    p2.copy(lastPingMs = 420L),
                    p3.copy(lastPingMs = 120L)
                )
            )
            assertEquals(listOf(p3.id, p2.id, p1.id), Layer2ExitResolver.orderedProxyProfiles(auto).map { it.id })
        } finally {
            io.github.immaghzbad.aetherst.shared.data.ActiveProxyProvider.lastGoodProxyProfileId = null
        }
    }

    @Test
    fun mockLocationAndAutoSelectFieldsRoundTripInConfig() {
        val cfg = AetherConfig(
            exitNodeMode = ExitNodeMode.CUSTOM_PROXY,
            singBoxAutoSelect = true,
            mockLocationEnabled = true,
            mockLocationLat = 51.5074,
            mockLocationLon = -0.1278
        )
        val restored = json.decodeFromString<AetherConfig>(json.encodeToString(cfg))
        assertTrue(restored.singBoxAutoSelect)
        assertTrue(restored.mockLocationEnabled)
        assertEquals(51.5074, restored.mockLocationLat, 1e-6)
        assertEquals(-0.1278, restored.mockLocationLon, 1e-6)
        assertEquals(ExitNodeMode.CUSTOM_PROXY, restored.exitNodeMode)
        // Old configs without the new fields still decode with defaults
        val legacy = json.decodeFromString<AetherConfig>("{\"exitNodeMode\":\"CUSTOM_PROXY\"}")
        assertFalse(legacy.singBoxAutoSelect)
        assertFalse(legacy.mockLocationEnabled)
    }

    @Test
    fun directConfigDropsLayer1DetourAndSocksOutbound() {
        val profile = SingBoxProxyLinks.parse(
            "vless://11111111-2222-3333-4444-555555555555@31.76.119.17:443?security=tls&type=ws&host=cdn.example.com&path=%2Fx#UK"
        )!!
        // Without an explicit `sni` the TLS server name stays the server address (the way the link
        // worked before); `host` is only tried as an alternate SNI variant on a retry.
        val tls = profile.outboundObject()!!["tls"]!!.jsonObject
        assertEquals("31.76.119.17", tls["server_name"]!!.jsonPrimitive.content)
        val altSni = SingBoxProxyLinks.suggestedAltSni(profile.outboundObject()!!)
        assertEquals("cdn.example.com", altSni)
        val variants = SingBoxProfileExitTunnel.sniVariantsFor(altSni)
        assertEquals(listOf("default", "host"), variants.map { it.label })
        val hostVariant = Json.parseToJsonElement(
            SingBoxProxyLinks.buildSingBoxConfig(
                10807, "127.0.0.1", 2028, profile, chainViaLayer1 = false, sniOverride = "cdn.example.com"
            )!!
        ).jsonObject
        val variantTls = hostVariant["outbounds"]!!.jsonArray[0].jsonObject["tls"]!!.jsonObject
        assertEquals("cdn.example.com", variantTls["server_name"]!!.jsonPrimitive.content)
        // The original outbound keeps its SNI (withServerName works on a copy).
        assertEquals("31.76.119.17", profile.outboundObject()!!["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content)
        assertEquals(listOf("default"), SingBoxProfileExitTunnel.sniVariantsFor(null).map { it.label })

        val chained = Json.parseToJsonElement(
            SingBoxProxyLinks.buildSingBoxConfig(10807, "127.0.0.1", 2028, profile, chainViaLayer1 = true)!!
        ).jsonObject
        val chainedOutbounds = chained["outbounds"]!!.jsonArray
        assertEquals(3, chainedOutbounds.size)
        assertEquals("layer1", chainedOutbounds[0].jsonObject["detour"]!!.jsonPrimitive.content)
        assertEquals("info", chained["log"]!!.jsonObject["level"]!!.jsonPrimitive.content)

        val direct = Json.parseToJsonElement(
            SingBoxProxyLinks.buildSingBoxConfig(10807, "127.0.0.1", 2028, profile, chainViaLayer1 = false)!!
        ).jsonObject
        val directOutbounds = direct["outbounds"]!!.jsonArray
        assertEquals(2, directOutbounds.size)
        assertNull(directOutbounds[0].jsonObject["detour"])
        assertEquals("proxy", directOutbounds[0].jsonObject["tag"]!!.jsonPrimitive.content)
        assertEquals("direct", directOutbounds[1].jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("proxy", direct["route"]!!.jsonObject["final"]!!.jsonPrimitive.content)
    }

    @Test
    fun outboundLogDescriptionMasksCredentials() {
        val profile = SingBoxProxyLinks.parse(
            "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&sni=www.example.com&pbk=PUBLICKEYVALUE&sid=abcd&fp=chrome&flow=xtls-rprx-vision#R"
        )!!
        val outbound = profile.outboundObject()!!
        val description = SingBoxProxyLinks.describeOutboundForLog(outbound)
        assertFalse(description.contains("11111111-2222-3333"))
        assertFalse(description.contains("PUBLICKEYVALUE"))
        assertFalse(description.contains("abcd"))
        assertTrue(description.contains("www.example.com"))
        assertTrue(description.contains("xtls-rprx-vision"))
    }

    @Test
    fun transportPlanFallsBackToDirectOnlyForTcpProtocols() {
        val vless = SingBoxProxyLinks.parse("vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls#A")!!
        val hy2 = SingBoxProxyLinks.parse("hy2://pw@hy.example.com:443?sni=hy.example.com#HY2")!!
        assertEquals(listOf(true, false), SingBoxProfileExitTunnel.transportPlan(vless, layer1Ready = true))
        assertEquals(listOf(false), SingBoxProfileExitTunnel.transportPlan(vless, layer1Ready = false))
        assertEquals(listOf(false), SingBoxProfileExitTunnel.transportPlan(hy2, layer1Ready = true))
    }

    private class MapSettings : io.github.immaghzbad.aetherst.platform.Settings {
        val strings = mutableMapOf<String, String>()
        val booleans = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()
        val sets = mutableMapOf<String, Set<String>>()
        override fun getString(key: String, defaultValue: String): String = strings[key] ?: defaultValue
        override fun putString(key: String, value: String) { strings[key] = value }
        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = booleans[key] ?: defaultValue
        override fun putBoolean(key: String, value: Boolean) { booleans[key] = value }
        override fun getInt(key: String, defaultValue: Int): Int = ints[key] ?: defaultValue
        override fun putInt(key: String, value: Int) { ints[key] = value }
        override fun getStringSet(key: String, defaultValue: Set<String>): Set<String> = sets[key] ?: defaultValue
        override fun putStringSet(key: String, value: Set<String>) { sets[key] = value }
    }

    @Test
    fun singBoxProfilesSurviveRestart() {
        val settings = MapSettings()
        val link = "vless://11111111-2222-3333-4444-555555555555@31.76.119.17:443?security=tls&type=ws&path=%2Fx#UK"
        val profile = SingBoxProxyLinks.parse(link)!!
        val first = io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository.createForTest(settings)
        first.updateConfig(
            first.config.value.copy(
                exitNodeMode = ExitNodeMode.CUSTOM_PROXY,
                singBoxProfiles = listOf(profile),
                singBoxProfileId = profile.id,
                singBoxAutoSelect = true
            )
        )
        // A fresh repository reading the same settings simulates an app restart.
        val second = io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository.createForTest(settings)
        val restored = second.config.value
        assertEquals(1, restored.singBoxProfiles.size)
        assertEquals(profile.id, restored.singBoxProfiles.first().id)
        assertEquals(profile.rawLink, restored.singBoxProfiles.first().rawLink)
        assertEquals(profile.outboundJson, restored.singBoxProfiles.first().outboundJson)
        assertEquals(profile.id, restored.singBoxProfileId)
        assertTrue(restored.singBoxAutoSelect)
        assertEquals(ExitNodeMode.CUSTOM_PROXY, restored.exitNodeMode)
    }

    @Test
    fun damagedSavedProfileEntryDoesNotDropTheRest() {
        val settings = MapSettings()
        val link = "vless://11111111-2222-3333-4444-555555555555@31.76.119.17:443?security=tls#UK"
        val profile = SingBoxProxyLinks.parse(link)!!
        val encoded = Json.encodeToString(profile)
        // Simulate a hand-edited/corrupt settings value: one good object, one broken object.
        settings.strings["sing_box_profiles_json"] = "[$encoded,{\"id\":\"broken\"}]"
        val repo = io.github.immaghzbad.aetherst.shared.data.AetherConfigRepository.createForTest(settings)
        assertEquals(1, repo.config.value.singBoxProfiles.size)
        assertEquals(profile.id, repo.config.value.singBoxProfiles.first().id)
    }
}
