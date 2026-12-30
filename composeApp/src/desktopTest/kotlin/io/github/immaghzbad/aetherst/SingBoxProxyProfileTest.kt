package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.model.ExitNodeMode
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
        assertEquals(10807, inbounds[0].jsonObject["listen_port"]!!.jsonPrimitive.content.toInt())
        assertEquals(10806, inbounds[1].jsonObject["listen_port"]!!.jsonPrimitive.content.toInt())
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
}
