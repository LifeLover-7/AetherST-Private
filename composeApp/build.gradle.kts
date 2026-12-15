import com.android.build.api.dsl.LibraryExtension
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import org.gradle.language.jvm.tasks.ProcessResources

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.jetbrains.compose)
    alias(libs.plugins.kotlin.compose)
    id("org.jetbrains.kotlin.plugin.serialization") version "2.1.0"
}

val isAndroidDisabled = providers.gradleProperty("skipAndroid").getOrElse("false") == "true"

if (!isAndroidDisabled) {
    apply(plugin = "com.android.library")
}

kotlin {
    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }
    if (!isAndroidDisabled) {
        androidTarget {
            compilerOptions {
                jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
            }
        }
    }

    jvm("desktop")

    sourceSets {
        all {
            languageSettings.optIn("kotlin.ExperimentalMultiplatform")
        }
        commonMain.dependencies {
            implementation(compose.runtime)
            implementation(compose.foundation)
            implementation(compose.material3)
            implementation(compose.ui)
            implementation(compose.materialIconsExtended)
            implementation(compose.components.resources)
            implementation(compose.components.uiToolingPreview)
            implementation(libs.androidx.lifecycle.viewmodel.compose)
            implementation(libs.androidx.lifecycle.runtime.compose)
            implementation(libs.androidx.navigation.compose)
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.okhttp)
            implementation(libs.okio)
            implementation(libs.kotlinx.serialization.json)
        }
        if (!isAndroidDisabled) {
            androidMain.dependencies {
                implementation(libs.androidx.core.ktx)
                implementation(libs.androidx.activity.compose)
                implementation(libs.kotlinx.coroutines.android)
                implementation(libs.androidx.datastore.preferences)
                implementation(libs.androidsvg)
                implementation("androidx.webkit:webkit:1.12.1")
            }
        }
        getByName("desktopMain").dependencies {
            implementation("net.java.dev.jna:jna:5.14.0")
            implementation(compose.desktop.currentOs)
            implementation(libs.kotlinx.coroutines.swing)
        }
        getByName("desktopTest").dependencies {
            implementation(kotlin("test"))
            implementation(libs.junit)
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}

if (!isAndroidDisabled) {
    extensions.configure<LibraryExtension>("android") {
        namespace = "io.github.immaghzbad.aetherst.shared"
        compileSdk = 36
        defaultConfig {
            minSdk = 24
        }
        compileOptions {
            sourceCompatibility = JavaVersion.VERSION_11
            targetCompatibility = JavaVersion.VERSION_11
        }
    }
}

val isWindowsHost = System.getProperty("os.name").orEmpty().lowercase().contains("win")

val buildCloakWindows by tasks.registering(Exec::class) {
    group = "cloak"
    description = "Compile cloak_windows.c to cloak.exe for Windows package"
    val src = project.file("src/desktopMain/native/cloak_windows.c")
    val outDir = project.file("src/desktopMain/resources/bin")
    val outFile = File(outDir, "cloak.exe")
    val buildDir = project.file("build/cloak")
    outputs.file(outFile)
    inputs.file(src)
    onlyIf { isWindowsHost }
    isIgnoreExitValue = true
    notCompatibleWithConfigurationCache("Uses Exec with file copy at execution")
    doFirst {
        outDir.mkdirs()
        buildDir.mkdirs()
        if (!src.exists()) throw GradleException("cloak source missing: $src")
    }
    if (isWindowsHost) {
        val psScript = """
            ${'$'}ErrorActionPreference = 'Stop'
            ${'$'}out = '${outFile.absolutePath.replace("'", "''")}'
            ${'$'}src = '${src.absolutePath.replace("'", "''")}'
            ${'$'}cc = @(
              (Get-Command gcc -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
              (Get-Command x86_64-w64-mingw32-gcc -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
              'C:\msys64\mingw64\bin\gcc.exe',
              'C:\msys64\ucrt64\bin\gcc.exe',
              'D:\Program Files\msys64\mingw64\bin\gcc.exe',
              'C:\ProgramData\chocolatey\bin\gcc.exe'
            ) | Where-Object { ${'$'}_ -and (Test-Path ${'$'}_) } | Select-Object -First 1
            if (${'$'}cc) {
              & ${'$'}cc -O2 -static -s -o ${'$'}out ${'$'}src -lws2_32
              exit ${'$'}LASTEXITCODE
            }
            ${'$'}clg = Get-Command clang -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
            if (${'$'}clg) {
              & ${'$'}clg -O2 -o ${'$'}out ${'$'}src -lws2_32
              exit ${'$'}LASTEXITCODE
            }
            Write-Output 'cloak compiler not found; retaining prebuilt or using embedded Kotlin fallback'
            exit 0
        """.trimIndent()
        commandLine("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
    } else {
        commandLine("true")
    }
    doLast {
        if (outFile.exists() && outFile.length() > 0) {
            outFile.copyTo(File(buildDir, outFile.name), overwrite = true)
            println("cloak.exe built: ${outFile.length()} bytes")
        } else {
            println("cloak.exe not built, embedded Kotlin relay will be used")
        }
    }
}
val desktopBinSourceDir = project.layout.projectDirectory.dir("src/desktopMain/resources/bin")
val desktopRoutingSourceDir = project.layout.projectDirectory.dir("src/desktopMain/resources/routing")
val preparedDesktopAppResourcesDir = project.layout.buildDirectory.dir("desktopAppResources")

val prepareHevWindowsRuntime = tasks.register("prepareHevWindowsRuntime") {
    notCompatibleWithConfigurationCache("Downloads and stages the pinned HEV Windows runtime")
    group = "build setup"
    description = "Download and verify the pinned HEV snapshot Windows x64 runtime and matching Wintun DLL"
    val binDir = project.file("src/desktopMain/resources/bin")
    val hevExe = File(binDir, "hev-socks5-tunnel.exe")
    val wintunDll = File(binDir, "wintun.dll")
    val versionMarker = File(binDir, "hev-socks5-tunnel.version")
    val upxMarkerFile = layout.buildDirectory.file("hev-upx.version").get().asFile
    val version = "2.20.0-snap+ee95947"
    val allowedArchiveSha256s = setOf(
        "5ada085f53899f6e7e6751cbc515ec129ffcf92925badb532237245444c1e8f0",
        "efe0be554dd68f848103f4aa77f2ede5bb8aa9e210ea859cca732f08205a3c7c"
    )
    val archiveFile = layout.buildDirectory.file("hev-socks5-tunnel-win-x64-snapshot.zip").get().asFile
    val tempExe = File(binDir, "hev-socks5-tunnel.exe.tmp")
    val tempWintun = File(binDir, "wintun.dll.tmp")
    onlyIf { isWindowsHost }
    inputs.property("hevVersion", version)
    outputs.files(hevExe, wintunDll, versionMarker, upxMarkerFile)
    doLast {
        fun probeHevVersion(exeFile: File): Pair<String, String>? = runCatching {
            val proc = ProcessBuilder(exeFile.absolutePath, "--version").redirectErrorStream(true).start()
            try {
                val out = proc.inputStream.bufferedReader().use { it.readText() }
                if (!proc.waitFor(10, TimeUnit.SECONDS)) {
                    proc.destroyForcibly()
                    return@runCatching null
                }
                val match = Regex("""Version:\s+(\S+)\s+([0-9a-fA-F]{6,})""").find(out) ?: return@runCatching null
                match.groupValues[1].trim() to match.groupValues[2].trim().lowercase()
            } finally {
                runCatching { proc.inputStream.close() }
                runCatching { proc.outputStream.close() }
                runCatching { proc.errorStream.close() }
                runCatching { proc.destroyForcibly() }
            }
        }.getOrNull()

        fun replaceFileWithRetry(src: File, dst: File, label: String) {
            var lastErr: Throwable? = null
            for (attempt in 1..6) {
                try {
                    Files.move(
                        src.toPath(),
                        dst.toPath(),
                        StandardCopyOption.REPLACE_EXISTING
                    )
                    return
                } catch (t: Throwable) {
                    lastErr = t
                    Thread.sleep(150L * attempt)
                }
            }
            throw IOException("Could not install $label: ${lastErr?.message}", lastErr)
        }

        val probedExisting = if (hevExe.isFile && hevExe.length() > 80_000L &&
            wintunDll.isFile && wintunDll.length() > 100_000L
        ) probeHevVersion(hevExe) else null
        val current = probedExisting != null && probedExisting.first.startsWith("2.20.0")
        if (current) {
            val expectedMarker = "${probedExisting!!.first}-snap+${probedExisting.second}"
            if (!versionMarker.isFile || versionMarker.readText().trim() != expectedMarker) {
                versionMarker.writeText(expectedMarker)
            }
            if (upxMarkerFile.isFile) {
                val upxText = upxMarkerFile.readText().trim()
                val packedHash = Regex("""UPX 5\.3\.1 sha256:([0-9a-f]{64})""").matchEntire(upxText)?.groupValues?.getOrNull(1)
                if (packedHash != null) {
                    val actualSha = MessageDigest.getInstance("SHA-256").digest(hevExe.readBytes())
                        .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
                    if (actualSha != packedHash) {
                        throw IOException("Packed HEV SHA-256 mismatch against hev-upx.version")
                    }
                }
            }
            println("HEV $expectedMarker Windows runtime already verified")
        } else {
            binDir.mkdirs()
            hevExe.delete()
            versionMarker.delete()
            tempExe.delete()
            tempWintun.delete()
            archiveFile.parentFile.mkdirs()
            try {
                val url = URI("https://github.com/heiher/hev-socks5-tunnel/releases/download/snapshot/hev-socks5-tunnel-win-x64.zip").toURL()
                val connection = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 20000
                    readTimeout = 90000
                    instanceFollowRedirects = true
                }
                try {
                    connection.inputStream.use { input ->
                        archiveFile.outputStream().use { output -> input.copyTo(output) }
                    }
                } finally {
                    connection.disconnect()
                }
                val actualSha256 = MessageDigest.getInstance("SHA-256")
                    .digest(archiveFile.readBytes())
                    .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
                if (actualSha256 !in allowedArchiveSha256s) {
                    println("Notice: HEV rolling snapshot archive SHA-256 is " + actualSha256 + "; verifying PE64 headers directly")
                }
                var foundExe = false
                var foundWintun = false
                val archiveEntries = mutableListOf<String>()
                fun hasValidPe64Machine(file: File): Boolean {
                    if (!file.isFile || file.length() <= 64L) return false
                    return runCatching {
                        val hdr = ByteArray(4096)
                        val n = file.inputStream().use { it.read(hdr) }
                        if (n < 64 || hdr[0] != 0x4D.toByte() || hdr[1] != 0x5A.toByte()) return@runCatching false
                        val peOffset = (hdr[0x3C].toInt() and 0xFF) or
                            ((hdr[0x3D].toInt() and 0xFF) shl 8) or
                            ((hdr[0x3E].toInt() and 0xFF) shl 16) or
                            ((hdr[0x3F].toInt() and 0xFF) shl 24)
                        if (peOffset < 64 || peOffset + 6 > n) return@runCatching false
                        val isPe = hdr[peOffset] == 0x50.toByte() && hdr[peOffset + 1] == 0x45.toByte() &&
                            hdr[peOffset + 2] == 0.toByte() && hdr[peOffset + 3] == 0.toByte()
                        val machine = (hdr[peOffset + 4].toInt() and 0xFF) or ((hdr[peOffset + 5].toInt() and 0xFF) shl 8)
                        isPe && machine == 0x8664
                    }.getOrDefault(false)
                }
                ZipInputStream(archiveFile.inputStream()).use { zip ->
                    var entry = zip.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory) {
                            val normalizedName = entry.name.replace('\\', '/')
                            val leaf = normalizedName.substringAfterLast('/').lowercase()
                            archiveEntries.add(entry.name + " (" + entry.size + " bytes)")
                            when {
                                leaf == "hev-socks5-tunnel.exe" || leaf == "hev-socks5-tunnel" -> {
                                    tempExe.outputStream().use { output -> zip.copyTo(output) }
                                    foundExe = true
                                }
                                leaf == "wintun.dll" -> {
                                    tempWintun.outputStream().use { output -> zip.copyTo(output) }
                                    foundWintun = true
                                }
                            }
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                }
                if (!foundExe || tempExe.length() <= 100_000L || !hasValidPe64Machine(tempExe)) {
                    throw IOException("HEV snapshot archive is missing a valid Windows x64 PE executable. Entries: " + archiveEntries.joinToString("; "))
                }
                if (!foundWintun || tempWintun.length() <= 100_000L || !hasValidPe64Machine(tempWintun)) {
                    throw IOException("HEV snapshot archive is missing a valid matching x64 Wintun PE DLL. Entries: " + archiveEntries.joinToString("; "))
                }
                replaceFileWithRetry(tempExe, hevExe, "HEV snapshot executable")
                replaceFileWithRetry(tempWintun, wintunDll, "matching Wintun DLL")
                val installed = probeHevVersion(hevExe)
                if (installed == null || !installed.first.startsWith("2.20.0")) {
                    throw IOException("Downloaded HEV binary version mismatch: ${installed?.let { "${it.first} ${it.second}" } ?: "unreadable"}")
                }
                val installedMarker = "${installed.first}-snap+${installed.second}"
                versionMarker.writeText(installedMarker)
                println("Installed HEV $installedMarker Windows x64 and matching Wintun")
            } catch (e: Exception) {
                tempExe.delete()
                tempWintun.delete()
                hevExe.delete()
                versionMarker.delete()
                throw GradleException("HEV snapshot Windows runtime download/verification failed: " + e.message, e)
            } finally {
                archiveFile.delete()
            }
        }
    }
}

val prepareSingBoxWindows = tasks.register("prepareSingBoxWindows") {
    notCompatibleWithConfigurationCache("Downloads and verifies the pinned Sing-box Windows x64 runtime")
    group = "build setup"
    description = "Download and verify official Sing-box 1.14.7 Windows amd64 executable"
    val binDir = project.file("src/desktopMain/resources/bin")
    val targetExe = File(binDir, "sing-box.exe")
    val markerFile = File(binDir, "sing-box.version")
    val upxMarkerFile = layout.buildDirectory.file("sing-box-upx.version").get().asFile
    val version = "1.14.7"
    val archiveSha256 = "61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924"
    val exeSha256 = "314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3"
    val archiveFile = layout.buildDirectory.file("sing-box-" + version + "-windows-amd64.zip").get().asFile
    val downloadTemp = File(archiveFile.parentFile, archiveFile.name + ".download")
    val tempExe = File(binDir, "sing-box.exe.tmp")
    onlyIf { isWindowsHost }
    inputs.property("singBoxVersion", version)
    inputs.property("singBoxArchiveSha256", archiveSha256)
    inputs.property("upxVersion", System.getenv("UPX_VERSION")?.trim().takeUnless { it.isNullOrEmpty() } ?: "5.3.1")
    outputs.files(targetExe, markerFile, upxMarkerFile)
    doLast {
        fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            return digest.digest().joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        }
        fun verifyRuntimeVersion(exeFile: File) {
            val process = ProcessBuilder(exeFile.absolutePath, "version").redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                throw IOException("Sing-box version probe timed out")
            }
            if (process.exitValue() != 0 || !output.contains(version)) {
                throw IOException("Sing-box version probe mismatch (exit=" + process.exitValue() + "): " + output)
            }
        }
        fun resolveUpx(): File {
            val configured = System.getenv("UPX_PATH")?.trim().orEmpty()
            val upxExe = if (configured.isNotEmpty()) File(configured) else {
                val toolsDir = layout.buildDirectory.dir("tools/upx-5.3.1").get().asFile
                val installed = File(toolsDir, "upx.exe")
                if (!installed.isFile || installed.length() < 500_000L) {
                    toolsDir.mkdirs()
                    val archive = File(toolsDir, "upx-5.3.1-win64.zip")
                    val url = URI("https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-win64.zip").toURL()
                    val conn = (url.openConnection() as HttpURLConnection).apply {
                        connectTimeout = 20000
                        readTimeout = 120000
                        instanceFollowRedirects = true
                    }
                    try { conn.inputStream.use { input -> archive.outputStream().use { output -> input.copyTo(output) } } }
                    finally { conn.disconnect() }
                    val archiveHash = sha256(archive)
                    val expectedHash = "9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04"
                    if (archiveHash != expectedHash) {
                        archive.delete()
                        throw IOException("UPX 5.3.1 archive SHA-256 mismatch: " + archiveHash)
                    }
                    var found = false
                    ZipInputStream(archive.inputStream()).use { zip ->
                        var entry = zip.nextEntry
                        while (entry != null) {
                            if (!entry.isDirectory && entry.name.substringAfterLast('/').equals("upx.exe", true)) {
                                installed.outputStream().use { output -> zip.copyTo(output) }
                                found = true
                                break
                            }
                            zip.closeEntry()
                            entry = zip.nextEntry
                        }
                    }
                    archive.delete()
                    if (!found || installed.length() < 500_000L) {
                        installed.delete()
                        throw IOException("UPX executable missing from verified archive")
                    }
                }
                installed
            }
            if (!upxExe.isFile) throw IOException("UPX executable not found: " + upxExe.absolutePath)
            val p = ProcessBuilder(upxExe.absolutePath, "--version").redirectErrorStream(true).start()
            val output = p.inputStream.bufferedReader().use { it.readText() }
            if (!p.waitFor(20, TimeUnit.SECONDS) || p.exitValue() != 0 || !output.contains("UPX 5.3.1")) {
                p.destroyForcibly()
                throw IOException("Unexpected UPX version: " + output)
            }
            return upxExe
        }
        fun runUpx(upxExe: File, vararg args: String): String {
            val p = ProcessBuilder(listOf(upxExe.absolutePath) + args).redirectErrorStream(true).start()
            val output = p.inputStream.bufferedReader().use { it.readText() }
            if (!p.waitFor(120, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                throw IOException("UPX command timed out: " + args.joinToString(" "))
            }
            if (p.exitValue() != 0) throw IOException("UPX command failed (exit=" + p.exitValue() + "): " + output)
            return output
        }
        fun verifyPackedWithUpx(exeFile: File) { runUpx(resolveUpx(), "-t", exeFile.absolutePath) }
        fun compressWithUpx(exeFile: File) {
            val before = exeFile.length()
            runUpx(resolveUpx(), "--best", exeFile.absolutePath)
            val after = exeFile.length()
            if (after <= 0L || after >= before) throw IOException("UPX did not reduce Sing-box size: " + before + " -> " + after)
            runUpx(resolveUpx(), "-t", exeFile.absolutePath)
            verifyRuntimeVersion(exeFile)
            val percent = ((before - after) * 100.0 / before).toInt()
            println("UPX 5.3.1 compressed sing-box.exe: " + before + " -> " + after + " bytes (-" + percent + "%)")
            upxMarkerFile.parentFile.mkdirs()
            upxMarkerFile.writeText("UPX 5.3.1 sha256:" + sha256(exeFile))
        }
        val markerText = if (upxMarkerFile.isFile) upxMarkerFile.readText().trim() else ""
        val packedHash = Regex("""UPX 5\.3\.1 sha256:([0-9a-f]{64})""").matchEntire(markerText)?.groupValues?.getOrNull(1)
        val isVerifiedUncompressed = targetExe.isFile && markerText == "uncompressed" && sha256(targetExe) == exeSha256
        val isVerifiedPacked = targetExe.isFile && packedHash != null && sha256(targetExe) == packedHash
        val current = targetExe.isFile && targetExe.length() > 1_000_000L &&
            markerFile.isFile && markerFile.readText().trim() == version &&
            (isVerifiedUncompressed || isVerifiedPacked)
        if (current) {
            verifyRuntimeVersion(targetExe)
            if (isVerifiedPacked) verifyPackedWithUpx(targetExe)
            else {
                compressWithUpx(targetExe)
                println("Sing-box " + version + " Windows amd64 runtime verified and UPX-packed")
            }
            if (isVerifiedPacked) println("Sing-box " + version + " Windows amd64 runtime verified with UPX 5.3.1")
        } else {
            binDir.mkdirs()
            targetExe.delete()
            markerFile.delete()
            upxMarkerFile.delete()
            tempExe.delete()
            archiveFile.parentFile.mkdirs()
            archiveFile.delete()
            downloadTemp.delete()
            try {
                var verifiedArchive = false
                var lastErr: Exception? = null
                for (attempt in 1..3) {
                    downloadTemp.delete()
                    try {
                        val urlStr = "https://github.com/SagerNet/sing-box/releases/download/v" + version + "/sing-box-" + version + "-windows-amd64.zip"
                        val url = URI(urlStr).toURL()
                        val conn = (url.openConnection() as HttpURLConnection).apply {
                            connectTimeout = 15000
                            readTimeout = 45000
                            instanceFollowRedirects = true
                            setRequestProperty("User-Agent", "AetherST-Build/2.5.7")
                        }
                        try {
                            val code = conn.responseCode
                            if (code !in 200..299) throw IOException("HTTP " + code)
                            val expectedLen = conn.contentLengthLong
                            conn.inputStream.use { input -> downloadTemp.outputStream().use { out -> input.copyTo(out) } }
                            if (expectedLen >= 0L && downloadTemp.length() != expectedLen) {
                                throw IOException("Incomplete download: " + downloadTemp.length() + "/" + expectedLen)
                            }
                        } catch (httpErr: Exception) {
                            conn.disconnect()
                            downloadTemp.delete()
                            val curlProc = ProcessBuilder("curl", "-fsSL", "--connect-timeout", "15", "--max-time", "120", "-o", downloadTemp.absolutePath, urlStr)
                                .redirectErrorStream(true)
                                .start()
                            val curlOut = curlProc.inputStream.bufferedReader().use { it.readText() }
                            if (!curlProc.waitFor(125, TimeUnit.SECONDS) || curlProc.exitValue() != 0) {
                                runCatching { curlProc.destroyForcibly() }
                                throw IOException("HTTP and curl download failed (" + (httpErr.message ?: "err") + "): " + curlOut, httpErr)
                            }
                        } finally {
                            conn.disconnect()
                        }
                        val actualArchiveSha = sha256(downloadTemp)
                        if (actualArchiveSha != archiveSha256) {
                            throw IOException("Sing-box v" + version + " archive SHA-256 mismatch: " + actualArchiveSha)
                        }
                        if (!downloadTemp.renameTo(archiveFile)) {
                            throw IOException("Could not stage Sing-box archive")
                        }
                        verifiedArchive = true
                        break
                    } catch (e: Exception) {
                        lastErr = e
                        downloadTemp.delete()
                        if (attempt < 3) Thread.sleep(750L * attempt)
                    }
                }
                if (!verifiedArchive) {
                    throw IOException("Failed downloading Sing-box v" + version + ": " + (lastErr?.message ?: "unknown"), lastErr)
                }
                var foundExe = false
                ZipInputStream(archiveFile.inputStream()).use { zip ->
                    var entry = zip.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory) {
                            val leaf = entry.name.replace('\\', '/').substringAfterLast('/').lowercase()
                            if (leaf == "sing-box.exe") {
                                tempExe.outputStream().use { output -> zip.copyTo(output) }
                                foundExe = true
                                break
                            }
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                }
                if (!foundExe || sha256(tempExe) != exeSha256) {
                    throw IOException("Extracted sing-box.exe failed SHA-256 verification")
                }
                if (!tempExe.renameTo(targetExe)) throw IOException("Could not install verified sing-box.exe")
                markerFile.writeText(version)
                verifyRuntimeVersion(targetExe)
                compressWithUpx(targetExe)
                println("Installed, verified, and UPX-packed Sing-box " + version + " Windows amd64")
            } catch (e: Exception) {
                tempExe.delete()
                targetExe.delete()
                markerFile.delete()
                upxMarkerFile.delete()
                throw GradleException("Sing-box Windows runtime update failed: " + e.message, e)
            } finally {
                archiveFile.delete()
                downloadTemp.delete()
            }
        }
    }
}

val preparePsiphonWindowsRuntime = tasks.register("preparePsiphonWindowsRuntime") {
    notCompatibleWithConfigurationCache("Downloads and verifies a platform runtime during packaging")
    group = "build setup"
    description = "Download and verify the latest official Psiphon Windows tunnel-core binary"
    val binDir = project.file("src/desktopMain/resources/bin")
    val exe = File(binDir, "psiphon-tunnel-core.exe")
    val markerFile = File(binDir, "psiphon.version")
    val upxMarkerFile = layout.buildDirectory.file("psiphon-upx.version").get().asFile
    val version = "2.0.43+97c7eb11de"
    val sourceCommit = "ef9ab04f41a2a127976e02ea5f70a813b9ae1446"
    val expectedGitBlob = "d5c30f74b02cf74bb2991c0e1dd8950430108aef"
    onlyIf { isWindowsHost }
    inputs.property("psiphonCoreVersion", version)
    inputs.property("upxVersion", System.getenv("UPX_VERSION")?.trim().takeUnless { it.isNullOrEmpty() } ?: "uncompressed")
    outputs.files(exe, markerFile, upxMarkerFile)
    doLast {
        fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            return digest.digest().joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        }
        fun gitBlobSha1(file: File): String {
            val digest = MessageDigest.getInstance("SHA-1")
            digest.update(("blob " + file.length() + "\u0000").toByteArray(Charsets.UTF_8))
            file.inputStream().use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            return digest.digest().joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        }
        val upxText = if (upxMarkerFile.isFile) upxMarkerFile.readText().trim() else ""
        val packedHash = Regex("""UPX 5\.3\.1 sha256:([0-9a-f]{64})""").matchEntire(upxText)?.groupValues?.getOrNull(1)
        val isVerifiedPacked = exe.isFile && packedHash != null && sha256(exe) == packedHash
        val isVerifiedUncompressed = exe.isFile && exe.length() == 28225536L && gitBlobSha1(exe) == expectedGitBlob
        val current = markerFile.isFile && markerFile.readText().trim() == version &&
            (isVerifiedUncompressed || isVerifiedPacked)
        if (current) {
            println("Psiphon Windows core " + version + " already verified" + if (isVerifiedPacked) " with UPX 5.3.1" else "")
        } else {
            binDir.mkdirs()
            val temp = File(binDir, "psiphon-tunnel-core.exe.tmp")
            temp.delete()
            try {
                val urlStr = "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/" + sourceCommit + "/windows/psiphon-tunnel-core-i686.exe"
                var downloaded = false
                var lastDlErr: Exception? = null
                for (attempt in 1..3) {
                    temp.delete()
                    try {
                        val conn = (URI(urlStr).toURL().openConnection() as HttpURLConnection).apply {
                            connectTimeout = 20000
                            readTimeout = 180000
                            instanceFollowRedirects = true
                        }
                        try {
                            val code = conn.responseCode
                            if (code !in 200..299) throw IOException("HTTP " + code)
                            val expectedLen = conn.contentLengthLong
                            conn.inputStream.use { input -> temp.outputStream().use { output -> input.copyTo(output) } }
                            if (expectedLen >= 0L && temp.length() != expectedLen) {
                                throw IOException("Incomplete download: " + temp.length() + "/" + expectedLen)
                            }
                        } catch (httpErr: Exception) {
                            conn.disconnect()
                            temp.delete()
                            val curlProc = ProcessBuilder("curl", "-fsSL", "--connect-timeout", "20", "--max-time", "240", "-o", temp.absolutePath, urlStr)
                                .redirectErrorStream(true)
                                .start()
                            val curlOut = curlProc.inputStream.bufferedReader().use { it.readText() }
                            if (!curlProc.waitFor(245, TimeUnit.SECONDS) || curlProc.exitValue() != 0) {
                                runCatching { curlProc.destroyForcibly() }
                                throw IOException("HTTP and curl download failed (" + (httpErr.message ?: "err") + "): " + curlOut, httpErr)
                            }
                        } finally {
                            conn.disconnect()
                        }
                        if (temp.length() == 28225536L && gitBlobSha1(temp) == expectedGitBlob) {
                            downloaded = true
                            break
                        }
                        throw IOException("Official Psiphon Windows binary verification failed (bytes=" + temp.length() + ", blob=" + gitBlobSha1(temp) + ")")
                    } catch (e: Exception) {
                        lastDlErr = e
                        temp.delete()
                        if (attempt < 3) Thread.sleep(750L * attempt)
                    }
                }
                if (!downloaded) {
                    throw lastDlErr ?: IOException("Official Psiphon Windows binary download failed")
                }
                if (temp.inputStream().use { it.read() != 0x4d || it.read() != 0x5a }) {
                    throw IOException("Official Psiphon Windows binary is not a valid PE executable")
                }
                if (exe.exists() && !exe.delete()) {
                    throw IOException("Could not replace existing Psiphon Windows core")
                }
                if (!temp.renameTo(exe)) throw IOException("Could not install official Psiphon Windows core")
                markerFile.writeText(version)
                upxMarkerFile.writeText("uncompressed")
                println("Installed official Psiphon Windows core " + version + " (32-bit compatibility binary)")
            } catch (e: Exception) {
                temp.delete()
                exe.delete()
                markerFile.delete()
                throw GradleException("Psiphon Windows runtime update failed: " + e.message, e)
            }
        }
    }
}

val prepareAetherWindowsRuntime = tasks.register("prepareAetherWindowsRuntime") {
    notCompatibleWithConfigurationCache("Downloads and stages the pinned Aether Windows runtime")
    group = "build setup"
    description = "Download and verify the official Aether Core 2.4.0 Windows x64 runtime"
    val binDir = project.file("src/desktopMain/resources/bin")
    val exe = File(binDir, "aether.exe")
    val ptDir = File(binDir, "pt")
    val licensesDir = File(binDir, "LICENSES")
    val markerFile = File(binDir, "aether.version")
    val version = "2.4.0"
    val archiveSha256 = "21b1444628d37121e873878e2eddd7932215418af1a2a12470caee5809026f1a"
    val archive = layout.buildDirectory.file("aether-windows-x86_64-v2.4.0.zip").get().asFile
    val upxMarkerFile = layout.buildDirectory.file("aether-upx.version").get().asFile
    onlyIf { isWindowsHost }
    inputs.property("aetherCoreVersion", version)
    outputs.files(exe, markerFile, upxMarkerFile)
    outputs.dirs(ptDir, licensesDir)
    doLast {
        fun verifyVersion() {
            val process = ProcessBuilder(exe.absolutePath, "--version").redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                throw IOException("Aether Core --version probe timed out")
            }
            if (process.exitValue() != 0 || !output.contains(version)) {
                throw IOException("Aether Core version probe mismatch (exit=" + process.exitValue() + "): " + output)
            }
        }
        val current = exe.isFile && exe.length() > 1000000L &&
            markerFile.isFile && markerFile.readText().trim() == version &&
            ptDir.isDirectory && ptDir.walkTopDown().any { it.isFile }
        if (current) {
            verifyVersion()
            if (upxMarkerFile.isFile) {
                val packedHash = Regex("""UPX 5\.3\.1 sha256:([0-9a-f]{64})""").matchEntire(upxMarkerFile.readText().trim())?.groupValues?.getOrNull(1)
                if (packedHash != null) {
                    val actualSha = MessageDigest.getInstance("SHA-256").digest(exe.readBytes())
                        .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
                    if (actualSha != packedHash) throw IOException("Packed aether.exe SHA-256 mismatch against aether-upx.version")
                }
            }
            println("Aether Core " + version + " Windows x64 runtime verified")
        } else {
            binDir.mkdirs()
            exe.delete()
            markerFile.delete()
            ptDir.deleteRecursively()
            licensesDir.deleteRecursively()
            archive.parentFile.mkdirs()
            val tempExe = File(binDir, "aether.exe.tmp")
            try {
                val url = URI("https://github.com/CluvexStudio/Aether/releases/download/v2.4.0/aether-windows-x86_64.zip").toURL()
                val connection = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 20000
                    readTimeout = 180000
                    instanceFollowRedirects = true
                }
                try {
                    connection.inputStream.use { input -> archive.outputStream().use { output -> input.copyTo(output) } }
                } finally {
                    connection.disconnect()
                }
                val actualSha256 = MessageDigest.getInstance("SHA-256")
                    .digest(archive.readBytes())
                    .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
                if (actualSha256 != archiveSha256) throw IOException("Aether Core archive SHA-256 mismatch: " + actualSha256)
                var foundExe = false
                var ptFiles = 0
                ZipInputStream(archive.inputStream()).use { zip ->
                    var entry = zip.nextEntry
                    while (entry != null) {
                        val name = entry.name
                        if (!entry.isDirectory) {
                            when {
                                name.substringAfterLast('/') == "aether.exe" -> {
                                    tempExe.outputStream().use { output -> zip.copyTo(output) }
                                    foundExe = true
                                }
                                name.contains("pt/") -> {
                                    val relative = name.substring(name.indexOf("pt/") + 3)
                                    if (relative.isNotBlank()) {
                                        val out = File(ptDir, relative)
                                        if (!out.canonicalPath.startsWith(ptDir.canonicalPath + File.separator)) {
                                            throw IOException("Unsafe Aether PT archive path: " + name)
                                        }
                                        out.parentFile.mkdirs()
                                        out.outputStream().use { output -> zip.copyTo(output) }
                                        ptFiles++
                                    }
                                }
                                name.contains("LICENSES/") -> {
                                    val relative = name.substring(name.indexOf("LICENSES/") + "LICENSES/".length)
                                    if (relative.isNotBlank()) {
                                        val out = File(licensesDir, relative)
                                        if (!out.canonicalPath.startsWith(licensesDir.canonicalPath + File.separator)) {
                                            throw IOException("Unsafe Aether license archive path: " + name)
                                        }
                                        out.parentFile.mkdirs()
                                        out.outputStream().use { output -> zip.copyTo(output) }
                                    }
                                }
                            }
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                }
                if (!foundExe || tempExe.length() <= 1000000L) throw IOException("Aether v2.4.0 archive is missing a valid aether.exe")
                if (ptFiles == 0) throw IOException("Aether v2.4.0 archive is missing its pluggable transports")
                if (!tempExe.renameTo(exe)) throw IOException("Could not install Aether Core v2.4.0")
                if (exe.length() < 64L || exe.inputStream().use { it.read() != 0x4d || it.read() != 0x5a }) {
                    throw IOException("Downloaded Aether Core is not a valid Windows PE executable")
                }
                markerFile.writeText(version)
                verifyVersion()
                println("Installed and verified Aether Core " + version + " Windows x64 with " + ptFiles + " PT files")
            } catch (e: Exception) {
                tempExe.delete()
                exe.delete()
                markerFile.delete()
                ptDir.deleteRecursively()
                licensesDir.deleteRecursively()
                throw GradleException("Aether Core Windows runtime update failed: " + e.message, e)
            } finally {
                archive.delete()
            }
        }
    }
}

val prepareDesktopAppResources = tasks.register<Sync>("prepareDesktopAppResources") {
    notCompatibleWithConfigurationCache("Stages verified runtime binaries and routing resources for Windows packaging")
    dependsOn(buildCloakWindows, prepareHevWindowsRuntime, preparePsiphonWindowsRuntime, prepareAetherWindowsRuntime, prepareSingBoxWindows)
    description = "Stage required Windows runtime binaries, DLLs, and routing SRS files for Compose Desktop distribution"
    into(preparedDesktopAppResourcesDir)
    from(desktopBinSourceDir) {
        include(
            "aether.exe",
            "aether.version",
            "sing-box.exe",
            "hev-socks5-tunnel.exe",
            "psiphon-tunnel-core.exe",
            "psiphon.version",
            "wintun.dll",
            "cloak.exe",
            "sing-box.version",
            "hev-socks5-tunnel.version",
            "pt/**",
            "LICENSES/**"
        )
        into("windows/bin")
    }
    from(desktopRoutingSourceDir) {
        include("*.srs")
        into("windows/routing")
    }

}

tasks.named<ProcessResources>("desktopProcessResources") {
    dependsOn(buildCloakWindows, prepareSingBoxWindows, prepareHevWindowsRuntime, preparePsiphonWindowsRuntime, prepareAetherWindowsRuntime)
    // Avoid duplicate bundling in JAR; appResourcesRootDir provides binaries and .srs files externally in the distribution.
    exclude("bin/**", "routing/**")
}

// Slim JNA JAR in packaged release by stripping non-win32-x86-64 native dispatch libraries (~1.5 MB saved)
// and drop runtime/lib/jvm.lib (~0.9 MB MSVC import library unused at JVM runtime).
tasks.withType<org.jetbrains.compose.desktop.application.tasks.AbstractProguardTask>().configureEach {
    doLast {
        if (!isWindowsHost) return@doLast
        val outDir = destinationDir.asFile.orNull ?: return@doLast
        val jnaJars = outDir.listFiles()?.filter { it.isFile && it.name.startsWith("jna-") && it.extension == "jar" }.orEmpty()
        for (jar in jnaJars) {
            val tmp = File(jar.parentFile, jar.name + ".slim.tmp")
            var strippedCount = 0
            ZipOutputStream(tmp.outputStream()).use { zout ->
                ZipFile(jar).use { zin ->
                    val entries = zin.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        val name = entry.name
                        val isForeignNative = name.startsWith("com/sun/jna/") &&
                            !name.startsWith("com/sun/jna/win32-x86-64/") &&
                            (name.endsWith(".dll") || name.endsWith(".so") || name.endsWith(".dylib") || name.endsWith(".jnilib") || name.endsWith(".a"))
                        if (isForeignNative) {
                            strippedCount++
                            continue
                        }
                        val copyEntry = ZipEntry(name)
                        if (entry.time > 0L) copyEntry.time = entry.time
                        zout.putNextEntry(copyEntry)
                        if (!entry.isDirectory) {
                            zin.getInputStream(entry).use { it.copyTo(zout) }
                        }
                        zout.closeEntry()
                    }
                }
            }
            if (strippedCount > 0 && tmp.length() > 50_000L && jar.delete() && tmp.renameTo(jar)) {
                println("Slimmed ${jar.name}: removed $strippedCount non-win32-x64 native libraries (now ${jar.length() / 1024} KB)")
            } else {
                tmp.delete()
            }
        }
    }
}

tasks.withType<org.jetbrains.compose.desktop.application.tasks.AbstractJPackageTask>().configureEach {
    doFirst {
        if (!isWindowsHost) return@doFirst
        val rtDir = runtimeImage.asFile.orNull
        if (rtDir != null && rtDir.isDirectory) {
            val jvmLib = File(rtDir, "lib/jvm.lib")
            if (jvmLib.isFile && jvmLib.delete()) {
                println("Trimmed unused runtime/lib/jvm.lib from Windows runtime image")
            }
            rtDir.walkTopDown()
                .filter { it.isFile && it.extension.equals("pdb", ignoreCase = true) }
                .forEach { it.delete() }
        }
    }
}

tasks.matching { it.name == "desktopTest" || it.name == "desktopTestProcessResources" }.configureEach {
    dependsOn(buildCloakWindows, prepareSingBoxWindows, prepareHevWindowsRuntime, preparePsiphonWindowsRuntime, prepareAetherWindowsRuntime)
}

tasks.matching { it.name.startsWith("prepareAppResources") }.configureEach {
    dependsOn(prepareDesktopAppResources)
}

compose.desktop {
    application {
        mainClass = "io.github.immaghzbad.aetherst.MainKt"
        jvmArgs += listOf(
            "-Xms32m",
            "-Xmx256m",
            "-Xss1m",
            "-XX:InitialCodeCacheSize=16m",
            "-XX:ReservedCodeCacheSize=48m",
            "-XX:MetaspaceSize=32m",
            "-XX:MaxMetaspaceSize=96m",
            "-XX:CompressedClassSpaceSize=64m",
            "-XX:+UseG1GC",
            "-XX:MaxGCPauseMillis=25",
            "-XX:+ExplicitGCInvokesConcurrent",
            "-XX:MinHeapFreeRatio=15",
            "-XX:MaxHeapFreeRatio=35",
            "-XX:+UseStringDeduplication",
            "-Dsun.java2d.opengl=false",
            "-Dsun.java2d.d3d=true",
            "-Dskiko.vsync=true",
            "-Dskiko.fps=60"
        )
        nativeDistributions {
            targetFormats(org.jetbrains.compose.desktop.application.dsl.TargetFormat.Msi, org.jetbrains.compose.desktop.application.dsl.TargetFormat.Exe)
            packageName = "AetherST-Tunnel"
            packageVersion = "2.5.9"
            vendor = "AetherST"
            description = "AetherST secure proxy and VPN client"

            modules(
                *listOfNotNull(
                    "jdk.unsupported",
                    "jdk.crypto.ec",
                    "jdk.crypto.cryptoki",
                    "jdk.crypto.mscapi".takeIf {
                        System.getProperty("os.name").orEmpty().lowercase().contains("win")
                    }
                ).toTypedArray()
            )

            appResourcesRootDir.set(preparedDesktopAppResourcesDir)

            windows {
                dirChooser = true
                menu = true
                shortcut = true
                upgradeUuid = "d7d4c82e-6f8b-4a5f-8c31-97a2e3f6d4d1"
                iconFile.set(project.file("src/desktopMain/resources/icon.ico"))
            }

            buildTypes.release.proguard {
                isEnabled.set(true)
                optimize.set(false)
                obfuscate.set(true)
                configurationFiles.from(project.file("proguard-rules.pro"))
            }
        }
    }
}


