import com.android.build.api.dsl.LibraryExtension
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.zip.ZipInputStream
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
    val version = "2.20.0-snap+2d5b099"
    val archiveSha256 = "8879b8e4ba7a415c06345e0551bc4f42e30cdbe120d388768b1ceef7f81d3d5b"
    val archiveFile = layout.buildDirectory.file("hev-socks5-tunnel-win-x64-snapshot-2d5b099.zip").get().asFile
    val tempExe = File(binDir, "hev-socks5-tunnel.exe.tmp")
    val tempWintun = File(binDir, "wintun.dll.tmp")
    onlyIf { isWindowsHost }
    inputs.property("hevVersion", version)
    outputs.files(hevExe, wintunDll, versionMarker)
    doLast {
        val current = hevExe.isFile && hevExe.length() > 100_000L &&
            wintunDll.isFile && wintunDll.length() > 100_000L &&
            versionMarker.isFile && versionMarker.readText().trim() == version
        if (current) {
            println("HEV $version Windows runtime already verified")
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
                if (actualSha256 != archiveSha256) {
                    throw IOException("HEV snapshot archive SHA-256 mismatch: " + actualSha256)
                }
                var foundExe = false
                var foundWintun = false
                val archiveEntries = mutableListOf<String>()
                ZipInputStream(archiveFile.inputStream()).use { zip ->
                    var entry = zip.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory) {
                            val leaf = entry.name.substringAfterLast('/').lowercase()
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
                if (!foundExe || tempExe.length() <= 100_000L ||
                    tempExe.inputStream().use { it.read() != 0x4d || it.read() != 0x5a }) {
                    throw IOException("HEV snapshot archive is missing a valid Windows PE executable. Entries: " + archiveEntries.joinToString("; "))
                }
                if (!foundWintun || tempWintun.length() <= 100_000L ||
                    tempWintun.inputStream().use { it.read() != 0x4d || it.read() != 0x5a }) {
                    throw IOException("HEV snapshot archive is missing a valid matching Wintun PE DLL. Entries: " + archiveEntries.joinToString("; "))
                }
                if (!tempExe.renameTo(hevExe)) throw IOException("Could not install HEV snapshot executable")
                wintunDll.delete()
                if (!tempWintun.renameTo(wintunDll)) throw IOException("Could not install matching Wintun DLL")
                versionMarker.writeText(version)
                println("Installed HEV $version Windows x64 and matching Wintun")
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

val preparePsiphonWindowsRuntime = tasks.register("preparePsiphonWindowsRuntime") {
    notCompatibleWithConfigurationCache("Downloads and verifies a platform runtime during packaging")
    group = "build setup"
    description = "Download and verify the latest official Psiphon Windows tunnel-core binary"
    val binDir = project.file("src/desktopMain/resources/bin")
    val exe = File(binDir, "psiphon-tunnel-core.exe")
    val markerFile = File(binDir, "psiphon.version")
    val version = "2.0.43+97c7eb11de"
    val sourceCommit = "ef9ab04f41a2a127976e02ea5f70a813b9ae1446"
    val expectedGitBlob = "d5c30f74b02cf74bb2991c0e1dd8950430108aef"
    onlyIf { isWindowsHost }
    inputs.property("psiphonCoreVersion", version)
    outputs.files(exe, markerFile)
    doLast {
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
        val current = exe.isFile && exe.length() == 28225536L &&
            markerFile.isFile && markerFile.readText().trim() == version &&
            gitBlobSha1(exe) == expectedGitBlob
        if (current) {
            println("Psiphon Windows core " + version + " already verified")
        } else {
            binDir.mkdirs()
            val temp = File(binDir, "psiphon-tunnel-core.exe.tmp")
            temp.delete()
            try {
                val url = URI("https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/" + sourceCommit + "/windows/psiphon-tunnel-core-i686.exe").toURL()
                val connection = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 20000
                    readTimeout = 180000
                    instanceFollowRedirects = true
                }
                try {
                    connection.inputStream.use { input -> temp.outputStream().use { output -> input.copyTo(output) } }
                } finally {
                    connection.disconnect()
                }
                if (temp.length() != 28225536L || gitBlobSha1(temp) != expectedGitBlob) {
                    throw IOException("Official Psiphon Windows binary Git blob verification failed")
                }
                if (temp.inputStream().use { it.read() != 0x4d || it.read() != 0x5a }) {
                    throw IOException("Official Psiphon Windows binary is not a valid PE executable")
                }
                if (!temp.renameTo(exe)) throw IOException("Could not install official Psiphon Windows core")
                markerFile.writeText(version)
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
    onlyIf { isWindowsHost }
    inputs.property("aetherCoreVersion", version)
    outputs.files(exe, markerFile, ptDir, licensesDir)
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
    dependsOn(buildCloakWindows, prepareHevWindowsRuntime, preparePsiphonWindowsRuntime, prepareAetherWindowsRuntime)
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
            "hev-socks5-tunnel.version"
        )
        into("windows/bin")
    }
    from(desktopRoutingSourceDir) {
        include("*.srs")
        into("windows/routing")
    }
}

tasks.named<ProcessResources>("desktopProcessResources") {
    dependsOn(buildCloakWindows)
    // Avoid duplicate bundling in JAR; appResourcesRootDir provides binaries externally in the distribution
    exclude("bin/**")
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
            packageVersion = "2.5.4"
            vendor = "AetherST"
            description = "AetherST secure proxy and VPN client"

            modules("java.instrument", "jdk.unsupported")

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


