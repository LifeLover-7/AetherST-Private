package io.github.immaghzbad.aetherst

import io.github.immaghzbad.aetherst.shared.core.DesktopBinaryManager
import io.github.immaghzbad.aetherst.shared.core.PlatformProcess
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import io.github.immaghzbad.aetherst.shared.model.CustomWireGuardConfig
import io.github.immaghzbad.aetherst.shared.net.WireGuardExitTunnel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.FileNotFoundException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.TimeUnit

class DesktopCoreExecutionTest {

    private lateinit var tempDir: File
    private val spawnedProcesses = mutableListOf<PlatformProcess>()

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("aetherst-stage1-test-").toFile()
        LogRepository.clear()
    }

    @After
    fun tearDown() {
        spawnedProcesses.forEach { proc ->
            runCatching { proc.destroy() }
        }
        spawnedProcesses.clear()
        tempDir.deleteRecursively()
    }

    private fun reserveEphemeralPort(): Int = ServerSocket(0).use { it.localPort }

    @Test
    fun `binary manager maps distinct desktop executables and tracks resolution tier`() {
        val bm = DesktopBinaryManager()

        val aetherPath = bm.prepareBinary("aether")
        val singBoxPath = bm.prepareBinary("sing-box")
        val hevPath = bm.prepareBinary("hev-socks5-tunnel")
        val psiphonPath = bm.prepareBinary("psiphon-tunnel-core")

        assertTrue("aether must resolve to aether.exe, not $aetherPath", File(aetherPath).name.equals("aether.exe", ignoreCase = true))
        assertTrue("sing-box must resolve to sing-box.exe, not $singBoxPath", File(singBoxPath).name.equals("sing-box.exe", ignoreCase = true))
        assertTrue("hev must resolve to hev-socks5-tunnel.exe, not $hevPath", File(hevPath).name.equals("hev-socks5-tunnel.exe", ignoreCase = true))
        assertTrue("psiphon must resolve to psiphon-tunnel-core.exe, not $psiphonPath", File(psiphonPath).name.equals("psiphon-tunnel-core.exe", ignoreCase = true))

        val hevDir = File(hevPath).parentFile
        assertTrue("wintun.dll missing beside hev-socks5-tunnel.exe", File(hevDir, "wintun.dll").isFile)

        val diag = DesktopBinaryManager.getDiagnosticReport(singBoxPath)
        assertTrue("Diagnostic report missing bin=sing-box.exe: $diag", diag.contains("sing-box.exe"))
        assertTrue("Diagnostic report missing resolution tier: $diag", diag.contains("tier="))
    }

    @Test
    fun `binary manager prefers packaged resources directory when compose property is set`() {
        val fakePkgRes = File(tempDir, "pkgRes")
        val fakeBinDir = File(fakePkgRes, "bin").apply { mkdirs() }
        val fakeExe = File(fakeBinDir, "aether.exe").apply {
            writeBytes(ByteArray(128).also { it[0] = 'M'.code.toByte(); it[1] = 'Z'.code.toByte() })
        }
        val prevProp = System.getProperty("compose.application.resources.dir")
        try {
            System.setProperty("compose.application.resources.dir", fakePkgRes.absolutePath)
            val resolved = DesktopBinaryManager().prepareBinary("aether")
            assertEquals(fakeExe.absolutePath, resolved)
            val diag = DesktopBinaryManager.getDiagnosticReport(resolved)
            assertTrue("Expected packaged_dir tier in diagnostic report: $diag", diag.contains("tier=packaged_dir"))
        } finally {
            if (prevProp == null) {
                System.clearProperty("compose.application.resources.dir")
            } else {
                System.setProperty("compose.application.resources.dir", prevProp)
            }
        }
    }

    @Test(expected = FileNotFoundException::class)
    fun `binary manager throws clear FileNotFoundException when binary does not exist`() {
        DesktopBinaryManager().prepareBinary("definitely_missing_binary_xyz")
    }

    @Test
    fun `process launch logs rich failure diagnostics and redacts sensitive CLI flags`() = runBlocking {
        PlatformProcess.lastFailureSummary = null
        val proc = PlatformProcess()
        spawnedProcesses.add(proc)

        val missingExe = File(tempDir, "missing-core.exe").absolutePath
        val started = proc.start(
            command = listOf(missingExe, "--access-token", "super-secret-jwt-value", "--access-secret", "sec-123"),
            directory = tempDir.absolutePath,
            env = emptyMap()
        )
        assertFalse(started)

        val logs = LogRepository.logs.value.joinToString("\n") { it.message }
        assertTrue("Expected [ProcessFailure] header in logs:\n$logs", logs.contains("[ProcessFailure]"))
        assertTrue("Expected exceptionClass in logs:\n$logs", logs.contains("exceptionClass:"))
        assertTrue("Expected resourceExtractionStatus in logs:\n$logs", logs.contains("resourceExtractionStatus:"))
        assertTrue("Expected [REDACTED] in sanitized command:\n$logs", logs.contains("[REDACTED]"))
        assertFalse("Secret leaked into process diagnostics logs!", logs.contains("super-secret-jwt-value"))
        assertFalse("Secret leaked into process diagnostics logs!", logs.contains("sec-123"))
        assertNotNull(PlatformProcess.lastFailureSummary)
    }

    @Test
    fun `sing-box failure logs version probe exitCode and stderr`() = runBlocking {
        val singBoxPath = DesktopBinaryManager().prepareBinary("sing-box")
        val badConfig = File(tempDir, "bad-singbox.json").apply {
            writeText("{ this is not valid json }")
        }

        val proc = PlatformProcess()
        spawnedProcesses.add(proc)
        val started = proc.start(
            command = listOf(singBoxPath, "check", "-c", badConfig.absolutePath),
            directory = tempDir.absolutePath,
            env = emptyMap()
        )
        // check -c may exit within 120ms (returning false from start) or shortly after in waitFor()
        val exitCode = if (started) proc.waitFor() else -1
        assertFalse("Invalid sing-box config unexpectedly exited with 0", started && exitCode == 0)

        val logs = LogRepository.logs.value.joinToString("\n") { it.message }
        assertTrue("Expected singBoxVersionProbe in failure logs:\n$logs", logs.contains("singBoxVersionProbe:"))
        assertTrue("Expected sing-box 1.14.10 version in probe:\n$logs", logs.contains("1.14.10"))
        assertTrue("Expected exitCode in logs:\n$logs", logs.contains("exitCode:"))
    }

    @Test
    fun `aether and sing-box binaries execute cleanly and generated WireGuard configs pass sing-box check`() {
        val bm = DesktopBinaryManager()
        val aetherPath = bm.prepareBinary("aether")
        val singBoxPath = bm.prepareBinary("sing-box")

        val aetherProc = ProcessBuilder(aetherPath, "--version")
            .redirectErrorStream(true)
            .start()
        assertTrue("aether --version timed out", aetherProc.waitFor(5, TimeUnit.SECONDS))
        assertEquals("aether --version non-zero exit", 0, aetherProc.exitValue())
        val aetherVersionOut = aetherProc.inputStream.bufferedReader().readText()
        assertTrue("Expected Aether Core 2.5.0, got:\n$aetherVersionOut", aetherVersionOut.contains("2.5.0"))

        val singVerProc = ProcessBuilder(singBoxPath, "version")
            .redirectErrorStream(true)
            .start()
        assertTrue("sing-box version timed out", singVerProc.waitFor(5, TimeUnit.SECONDS))
        assertEquals("sing-box version non-zero exit", 0, singVerProc.exitValue())
        val singVerOut = singVerProc.inputStream.bufferedReader().readText()
        assertTrue("Expected sing-box version 1.14.10, got:\n$singVerOut", singVerOut.contains("1.14.10"))

        val dummyCfg = CustomWireGuardConfig(
            privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            publicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            addressV4 = "10.2.0.2/32",
            endpoint = "198.51.100.1:51820",
            mtu = 1120
        )
        val tunnelHelper = WireGuardExitTunnel(
            config = dummyCfg,
            binaryPath = singBoxPath,
            workingDir = tempDir.absolutePath,
            primarySocksPort = reserveEphemeralPort(),
            localListenPort = reserveEphemeralPort()
        )

        val m1aJson = tunnelHelper.buildSingBoxBridgedProtonConfig(
            listenPort = reserveEphemeralPort(),
            bridgeHost = "127.0.0.1",
            bridgePort = 18999,
            v4 = "10.2.0.2/32",
            v6 = "",
            privateKey = dummyCfg.privateKey,
            publicKey = dummyCfg.publicKey,
            mtu = 1120
        )
        val m1bJson = tunnelHelper.buildSingBoxSocksDetourConfig(
            listenPort = reserveEphemeralPort(),
            primarySocksHost = "127.0.0.1",
            primarySocksPort = 18998,
            endpointHost = "198.51.100.1",
            endpointPort = 51820,
            v4 = "10.2.0.2/32",
            v6 = "",
            privateKey = dummyCfg.privateKey,
            publicKey = dummyCfg.publicKey,
            mtu = 1120
        )

        listOf("m1a.json" to m1aJson, "m1b.json" to m1bJson).forEach { (name, content) ->
            val cfgFile = File(tempDir, name).apply { writeText(content) }
            val checkProc = ProcessBuilder(singBoxPath, "check", "-c", cfgFile.absolutePath)
                .directory(tempDir)
                .redirectErrorStream(true)
                .start()
            assertTrue("sing-box check $name timed out", checkProc.waitFor(5, TimeUnit.SECONDS))
            val checkOut = checkProc.inputStream.bufferedReader().readText()
            assertEquals("sing-box check failed for $name:\n$checkOut", 0, checkProc.exitValue())
        }
    }

    @Test
    fun `sing-box process starts real SOCKS5 inbound stays alive and stops without leaving open sockets`() = runBlocking {
        val singBoxPath = DesktopBinaryManager().prepareBinary("sing-box")
        val socksPort = reserveEphemeralPort()
        val cfgFile = File(tempDir, "runtime-socks-only.json").apply {
            writeText(
                """
                {
                  "log": { "level": "info" },
                  "inbounds": [
                    {
                      "type": "socks",
                      "tag": "socks-in",
                      "listen": "127.0.0.1",
                      "listen_port": $socksPort
                    }
                  ],
                  "outbounds": [
                    { "type": "direct", "tag": "direct" }
                  ],
                  "route": {
                    "final": "direct"
                  }
                }
                """.trimIndent()
            )
        }

        val proc = PlatformProcess()
        spawnedProcesses.add(proc)
        val started = proc.start(
            command = listOf(singBoxPath, "run", "-c", cfgFile.absolutePath),
            directory = tempDir.absolutePath,
            env = emptyMap()
        )
        assertTrue("sing-box runtime failed to start", started)
        assertTrue("sing-box process should remain alive", proc.isProcessAlive())

        var handshakeOk = false
        for (attempt in 1..80) {
            assertTrue("sing-box process died before opening SOCKS5 port $socksPort", proc.isProcessAlive())
            val ok = runCatching {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress("127.0.0.1", socksPort), 500)
                    sock.soTimeout = 1000
                    sock.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                    sock.getOutputStream().flush()
                    val reply = ByteArray(2)
                    val read = sock.getInputStream().read(reply)
                    read == 2 && reply[0] == 0x05.toByte() && reply[1] == 0x00.toByte()
                }
            }.getOrDefault(false)
            if (ok) {
                handshakeOk = true
                break
            }
            Thread.sleep(100)
        }
        assertTrue("sing-box SOCKS5 inbound on port $socksPort did not respond to SOCKS5 greeting within 8s", handshakeOk)
        assertTrue("sing-box process died unexpectedly after listening", proc.isProcessAlive())

        proc.destroy()
        Thread.sleep(250)
        assertFalse("sing-box process must not remain alive after destroy()", proc.isProcessAlive())

        val stillListening = runCatching {
            Socket().use { it.connect(InetSocketAddress("127.0.0.1", socksPort), 250); true }
        }.getOrDefault(false)
        assertFalse("Port $socksPort still open after destroy()", stillListening)
    }
}
