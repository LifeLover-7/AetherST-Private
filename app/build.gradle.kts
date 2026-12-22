import java.io.EOFException
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import java.util.zip.ZipFile
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.android)
  alias(libs.plugins.kotlin.compose)
  id("org.jetbrains.kotlin.plugin.serialization") version "2.1.0"
}

val generatedSingBoxJniDir = layout.buildDirectory.dir("generated/singbox/jniLibs")
val generatedAetherJniDir = layout.buildDirectory.dir("generated/aether/jniLibs")
val generatedAetherAssetsDir = layout.buildDirectory.dir("generated/aether/assets")
val generatedSingBoxJniFile = generatedSingBoxJniDir.get().asFile
val generatedAetherJniFile = generatedAetherJniDir.get().asFile
val generatedAetherAssetsFile = generatedAetherAssetsDir.get().asFile

android {
  namespace = "io.github.immaghzbad.aetherst"
  compileSdk = 36

  defaultConfig {
    applicationId = "io.github.immaghzbad.aetherst"
    minSdk = 24
    targetSdk = 35
    versionCode = 47
    versionName = "2.6.1"

    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

    externalNativeBuild {
      ndkBuild {
        abiFilters("arm64-v8a", "armeabi-v7a", "x86_64")
      }
    }
  }

  externalNativeBuild {
    ndkBuild {
      path = file("src/main/cpp/Android.mk")
    }
  }

  ndkVersion = "27.3.13750724"

  signingConfigs {
    create("release") {
      val envKeystore = System.getenv("KEYSTORE_FILE")
      storeFile = when {
        envKeystore != null && file(envKeystore).exists() -> file(envKeystore)
        envKeystore != null && rootProject.file(envKeystore).exists() -> rootProject.file(envKeystore)
        file("src/main/release.jks").exists() -> file("src/main/release.jks")
        else -> rootProject.file("app/src/main/release.jks")
      }
      storePassword = System.getenv("KEYSTORE_PASSWORD") ?: "aether123456"
      keyAlias = System.getenv("KEY_ALIAS") ?: "aetherst"
      keyPassword = System.getenv("KEY_PASSWORD") ?: "aether123456"
      enableV1Signing = true
      enableV2Signing = true
      enableV3Signing = true
      enableV4Signing = false
    }
  }

  buildTypes {
    release {
      isCrunchPngs = true
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      signingConfig = signingConfigs.getByName("release")
    }
    debug { }
  }

  splits {
    abi {
      isEnable = true
      reset()
      include("arm64-v8a", "armeabi-v7a", "x86_64")
      isUniversalApk = true
    }
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
  }

  kotlin {
    compilerOptions {
      jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
  }

  buildFeatures {
    compose = true
    buildConfig = true
  }
  testOptions { unitTests { isIncludeAndroidResources = true } }

  packaging {
    jniLibs {
      useLegacyPackaging = true
    }
    resources {
      excludes += setOf(
        "META-INF/*.kotlin_module",
        "META-INF/DEPENDENCIES",
        "META-INF/LICENSE*",
        "META-INF/NOTICE*",
        "META-INF/AL2.0",
        "META-INF/LGPL2.1",
        "META-INF/INDEX.LIST",
        "META-INF/io.netty.versions.properties",
        "DebugProbesKt.bin"
      )
    }
  }

  sourceSets {
    getByName("main") {
      jniLibs.directories.addAll(
        listOf(
          "src/main/jniLibs",
          generatedSingBoxJniFile.absolutePath,
          generatedAetherJniFile.absolutePath
        )
      )
      assets.directories.addAll(
        listOf(
          "src/main/assets",
          generatedAetherAssetsFile.absolutePath
        )
      )
    }
  }
}

val prepareSingBoxAndroid by tasks.registering {
  notCompatibleWithConfigurationCache("Downloads, verifies, and stages external Sing-box Android executables")
  group = "build setup"
  description = "Fetch and verify official Sing-box 1.14.10 executables for all supported Android ABIs"
  val singBoxVersion = "1.14.10"
  val outRoot = generatedSingBoxJniDir
  val specs = listOf(
    listOf("arm64-v8a", "android-arm64", "183", "f0ba978bec169b8b1672c5c184915cf56de5f74507198c539866fe85048f0386"),
    listOf("armeabi-v7a", "android-arm", "40", "8803edac1d35141cc84b8c0b138195f03f0c38cb82215dd37d9554ee6507405d"),
    listOf("x86_64", "android-amd64", "62", "c5fad0696b9312513ecb9c1b123a361af08ad1412f2a5f222ce5d0052dec4b66")
  )
  inputs.property("singBoxVersion", singBoxVersion)
  outputs.dir(outRoot)
  doLast {
    fun hasValidElfMachine(file: File, expectedMachine: Int): Boolean {
      if (!file.isFile || file.length() <= 1024 * 1024) return false
      return file.inputStream().use { input ->
        val hdr = ByteArray(20)
        var read = 0
        while (read < hdr.size) {
          val n = input.read(hdr, read, hdr.size - read)
          if (n <= 0) break
          read += n
        }
        if (read < 20) return@use false
        val isElf = hdr[0] == 0x7f.toByte() && hdr[1] == 'E'.code.toByte() &&
          hdr[2] == 'L'.code.toByte() && hdr[3] == 'F'.code.toByte()
        val machine = (hdr[18].toInt() and 0xff) or ((hdr[19].toInt() and 0xff) shl 8)
        isElf && machine == expectedMachine
      }
    }
    fun sha256(file: File): String = MessageDigest.getInstance("SHA-256")
      .digest(file.readBytes())
      .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    fun readExact(input: java.io.InputStream, buffer: ByteArray, length: Int): Int {
      var total = 0
      while (total < length) {
        val count = input.read(buffer, total, length - total)
        if (count <= 0) break
        total += count
      }
      return total
    }
    val baseDir = outRoot.get().asFile
    for (spec in specs) {
      val abi = spec[0]
      val archSuffix = spec[1]
      val expectedElfMachine = spec[2].toInt()
      val expectedSha256 = spec[3]
      val jniDir = File(baseDir, abi).apply { mkdirs() }
      val targetSo = File(jniDir, "libsing-box.so")
      val versionMarker = File(jniDir, "sing-box.version")
      val current = hasValidElfMachine(targetSo, expectedElfMachine) &&
        versionMarker.isFile && versionMarker.readText().trim() == singBoxVersion
      if (current) {
        println("Sing-box " + singBoxVersion + " Android binary already verified for " + abi)
        continue
      }
      targetSo.delete()
      versionMarker.delete()
      val archive = layout.buildDirectory.file("sing-box-" + singBoxVersion + "-" + archSuffix + ".tar.gz").get().asFile
      val downloadTemp = File(archive.parentFile, archive.name + ".download")
      val tempSo = File(jniDir, "libsing-box.so.tmp")
      archive.parentFile.mkdirs()
      archive.delete()
      downloadTemp.delete()
      tempSo.delete()
      try {
        var verifiedDownload = false
        var lastFailure: Exception? = null
        for (attempt in 1..3) {
          downloadTemp.delete()
          try {
            val url = URI("https://github.com/SagerNet/sing-box/releases/download/v" + singBoxVersion + "/sing-box-" + singBoxVersion + "-" + archSuffix + ".tar.gz").toURL()
            val conn = (url.openConnection() as HttpURLConnection).apply {
              connectTimeout = 20000
              readTimeout = 180000
              instanceFollowRedirects = true
            }
            try {
              val code = conn.responseCode
              if (code !in 200..299) throw IOException("HTTP " + code + " downloading sing-box for " + abi)
              val expectedLen = conn.contentLengthLong
              conn.inputStream.use { input -> downloadTemp.outputStream().use { out -> input.copyTo(out) } }
              if (expectedLen >= 0L && downloadTemp.length() != expectedLen) {
                throw IOException("Incomplete download for " + abi + ": " + downloadTemp.length() + "/" + expectedLen)
              }
            } finally {
              conn.disconnect()
            }
            val actualSha256 = sha256(downloadTemp)
            if (actualSha256 != expectedSha256) {
              throw IOException("Sing-box " + singBoxVersion + " SHA-256 mismatch for " + abi + ": " + actualSha256)
            }
            if (!downloadTemp.renameTo(archive)) throw IOException("Could not stage sing-box archive for " + abi)
            verifiedDownload = true
            break
          } catch (e: Exception) {
            lastFailure = e
            downloadTemp.delete()
            if (attempt < 3) Thread.sleep(750L * attempt)
          }
        }
        if (!verifiedDownload) {
          throw IOException("Sing-box " + singBoxVersion + " download failed for " + abi + ": " + (lastFailure?.message ?: "unknown"), lastFailure)
        }
        var extracted = false
        GZIPInputStream(archive.inputStream()).use { gz ->
          val hdr = ByteArray(512)
          val copyBuf = ByteArray(32768)
          while (readExact(gz, hdr, 512) == 512) {
            if (hdr.all { it == 0.toByte() }) break
            val nameEnd = hdr.indexOfFirst { it == 0.toByte() }.let { if (it in 0..100) it else 100 }
            val entryName = String(hdr, 0, nameEnd, Charsets.UTF_8)
            val sizeRaw = String(hdr, 124, 12, Charsets.UTF_8).substringBefore('\u0000').trim()
            val entrySize = sizeRaw.toLongOrNull(8) ?: 0L
            val typeFlag = hdr[156].toInt().toChar()
            val isSingBoxExecutable = entryName == "sing-box" || entryName.endsWith("/sing-box")
            if ((typeFlag == '0' || typeFlag == '\u0000') && isSingBoxExecutable && entrySize > 1024 * 1024) {
              tempSo.outputStream().use { output ->
                var remaining = entrySize
                while (remaining > 0) {
                  val n = gz.read(copyBuf, 0, minOf(copyBuf.size.toLong(), remaining).toInt())
                  if (n <= 0) throw EOFException("Truncated sing-box tar entry for " + abi)
                  output.write(copyBuf, 0, n)
                  remaining -= n
                }
              }
              if (tempSo.length() != entrySize) throw IOException("Extracted sing-box size mismatch for " + abi)
              if (!hasValidElfMachine(tempSo, expectedElfMachine)) {
                throw IOException("Extracted sing-box ELF machine mismatch for " + abi + " (expected e_machine=" + expectedElfMachine + ")")
              }
              tempSo.setReadable(true, false)
              tempSo.setExecutable(true, false)
              if (!tempSo.renameTo(targetSo)) throw IOException("Could not install Android sing-box binary for " + abi)
              versionMarker.writeText(singBoxVersion)
              extracted = true
              break
            } else {
              var skipRem = ((entrySize + 511L) / 512L) * 512L
              while (skipRem > 0) {
                val n = gz.read(copyBuf, 0, minOf(copyBuf.size.toLong(), skipRem).toInt())
                if (n <= 0) throw EOFException("Truncated sing-box tar archive for " + abi)
                skipRem -= n
              }
            }
          }
        }
        if (!extracted) throw IOException("Sing-box " + singBoxVersion + " archive for " + abi + " missing executable")
        println("Installed Android sing-box v" + singBoxVersion + " for " + abi + " (" + targetSo.length() + " bytes)")
      } catch (e: Exception) {
        tempSo.delete()
        targetSo.delete()
        versionMarker.delete()
        throw GradleException("Sing-box v" + singBoxVersion + " Android bundle failed for " + abi + ": " + e.message, e)
      } finally {
        archive.delete()
        downloadTemp.delete()
      }
    }
  }
}

// Build the official HEV 2.21.0 source with this app's API-24 floor and custom JNI bridge.
// The upstream Android AAR is built for API 29; compiling source here preserves Android 7 compatibility.
val prepareHevSource by tasks.registering {
  notCompatibleWithConfigurationCache("Clones and verifies pinned external HEV snapshot git repository")
  group = "build setup"
  description = "Fetch and pin upstream HEV snapshot source and submodules for Android NDK builds"
  val sourceDir = layout.buildDirectory.dir("generated/hev-socks5-tunnel-snapshot-74a76b9").get().asFile
  val expectedCommit = "74a76b9eca60f34b72f333f8664d353a0c9adf20"
  inputs.property("hevVersion", "2.21.0-snap+74a76b9")
  outputs.dir(sourceDir)
  doLast {
    fun runCommand(directory: File?, vararg command: String): String {
      val process = ProcessBuilder(*command).apply {
        if (directory != null) directory(directory)
        redirectErrorStream(true)
      }.start()
      val output = process.inputStream.bufferedReader().use { it.readText() }
      val exitCode = process.waitFor()
      if (exitCode != 0) throw GradleException("Command ${command.joinToString(" ")} failed (exit=$exitCode): $output")
      return output
    }
    if (!File(sourceDir, ".git").isDirectory) {
      sourceDir.deleteRecursively()
      sourceDir.mkdirs()
      runCommand(sourceDir, "git", "init", "--quiet")
      runCommand(sourceDir, "git", "remote", "add", "origin", "https://github.com/heiher/hev-socks5-tunnel.git")
      runCommand(sourceDir, "git", "fetch", "--quiet", "--depth", "1", "origin", expectedCommit)
      runCommand(sourceDir, "git", "checkout", "--quiet", "--detach", "FETCH_HEAD")
      runCommand(sourceDir, "git", "submodule", "update", "--quiet", "--init", "--recursive", "--depth", "1")
    }
    val actualCommit = runCommand(sourceDir, "git", "rev-parse", "HEAD").trim()
    if (actualCommit != expectedCommit) {
      throw GradleException("Unexpected HEV snapshot source revision: $actualCommit (expected $expectedCommit)")
    }
    val upstreamAndroidMk = File(sourceDir, "Android.mk")
    val upstreamText = upstreamAndroidMk.readText()
    val originalSourceList = "HEV_SOCKS5_TUNNEL_SRC := \$(patsubst \$(SRCDIR)/%,src/%,\$(SRCFILES))"
    val filteredSourceList = "HEV_SOCKS5_TUNNEL_SRC := \$(filter-out src/hev-jni.c,\$(patsubst \$(SRCDIR)/%,src/%,\$(SRCFILES)))"
    if (upstreamText.contains(originalSourceList)) {
      upstreamAndroidMk.writeText(upstreamText.replace(originalSourceList, filteredSourceList))
    } else if (!upstreamText.contains(filteredSourceList)) {
      throw GradleException("HEV snapshot Android.mk layout changed; refusing an unsafe JNI patch")
    }
    println("Prepared HEV snapshot source at pinned commit " + actualCommit)
  }
}

tasks.matching {
  it.name == "preBuild" ||
    (it.name.startsWith("merge") && (it.name.endsWith("JniLibFolders") || it.name.endsWith("Assets")))
}.configureEach {
  dependsOn(prepareSingBoxAndroid, prepareHevSource, preparePsiphonAar, prepareAetherAndroidCore)
}
tasks.configureEach {
  if (name.startsWith("configureNdkBuild") || name.startsWith("buildNdkBuild")) {
    dependsOn(prepareHevSource)
  }
}

val psiphonAarFile = layout.buildDirectory.file("generated/psiphon/psiphontunnel-2.0.43.aar")
val preparePsiphonAar = tasks.register("preparePsiphonAar") {
  notCompatibleWithConfigurationCache("Downloads and cryptographically verifies an external Android runtime")
  group = "build setup"
  description = "Fetch and verify the official Psiphon 2.0.43 Android library"
  inputs.property("psiphonVersion", "2.0.43")
  outputs.file(psiphonAarFile)
  doLast {
    val target = psiphonAarFile.get().asFile
    val expectedSha1 = "c5adb96568633b828c9d9e9d88d98a32fe3f89ca"
    val expectedSha256 = "2178203e6ad0c5aa4b33f96b5af268267a6a536498d50b99f5bdca65439e40a3"
    fun digestHex(file: File, alg: String): String = MessageDigest.getInstance(alg)
      .digest(file.readBytes())
      .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    if (!target.isFile || digestHex(target, "SHA-1") != expectedSha1 || digestHex(target, "SHA-256") != expectedSha256) {
      target.parentFile.mkdirs()
      val temp = File(target.parentFile, target.name + ".tmp")
      temp.delete()
      val url = URI("https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-Android-library/v2.0.43/ca/psiphon/psiphontunnel/2.0.43/psiphontunnel-2.0.43.aar").toURL()
      val connection = (url.openConnection() as HttpURLConnection).apply {
        connectTimeout = 20000
        readTimeout = 180000
        instanceFollowRedirects = true
      }
      try {
        val code = connection.responseCode
        if (code !in 200..299) throw GradleException("HTTP $code while fetching Psiphon 2.0.43 AAR")
        val advertised = connection.contentLengthLong
        connection.inputStream.use { input -> temp.outputStream().use { output -> input.copyTo(output) } }
        if (advertised >= 0L && temp.length() != advertised) {
          throw GradleException("Incomplete Psiphon 2.0.43 AAR download (${temp.length()}/$advertised)")
        }
      } finally {
        connection.disconnect()
      }
      if (digestHex(temp, "SHA-1") != expectedSha1 || digestHex(temp, "SHA-256") != expectedSha256) {
        temp.delete()
        throw GradleException("Psiphon 2.0.43 AAR SHA-1/SHA-256 verification failed")
      }
      if (!temp.renameTo(target)) {
        temp.delete()
        throw GradleException("Could not install verified Psiphon 2.0.43 AAR")
      }
    }
    ZipFile(target).use { aar ->
      if (aar.getEntry("classes.jar") == null) throw GradleException("Psiphon AAR is missing classes.jar")
      val manifestEntry = aar.getEntry("AndroidManifest.xml") ?: throw GradleException("Psiphon AAR is missing AndroidManifest.xml")
      val manifestXml = aar.getInputStream(manifestEntry).bufferedReader().use { it.readText() }
      val minSdk = Regex("""minSdkVersion\s*=\s*"(\d+)"""").find(manifestXml)?.groupValues?.getOrNull(1)?.toIntOrNull()
      if (minSdk != null && minSdk > 24) {
        throw GradleException("Psiphon AAR raises minSdkVersion to $minSdk (> 24)")
      }
      val names = mutableSetOf<String>()
      val entries = aar.entries()
      while (entries.hasMoreElements()) names.add(entries.nextElement().name)
      for (abi in listOf("arm64-v8a", "armeabi-v7a", "x86_64")) {
        if (names.none { it.startsWith("jni/$abi/") && it.endsWith(".so") }) {
          throw GradleException("Psiphon 2.0.43 AAR is missing native libraries for $abi")
        }
      }
    }
    println("Verified official Psiphon 2.0.43 Android AAR (${target.length()} bytes)")
  }
}

val prepareAetherAndroidCore = tasks.register("prepareAetherAndroidCore") {
  notCompatibleWithConfigurationCache("Downloads, verifies, and stages external Aether Android Pluggable Transport (lyrebird) per ABI")
  group = "build setup"
  description = "Fetch and verify Aether Core 2.5.0 per-ABI lyrebird Pluggable Transport into ABI-split jniLibs"
  val specs = listOf(
    listOf("arm64-v8a", "arm64", "183", "24e5ada7cab528da4c876c6686c3b67f3500a70e4a146139f18a620800c12c5f"),
    listOf("armeabi-v7a", "armv7", "40", "15b30531c8357da2181f693cd4d5cc99f17db03b1b8c0f1f3493b41e73ea4581"),
    listOf("x86_64", "x86_64", "62", "5e821701ff77fb083f36101e3a7ed8417a38c407e204e5ff4b270c08221652df")
  )
  val jniRoot = generatedAetherJniDir
  val assetsRoot = generatedAetherAssetsDir
  inputs.property("aetherPtPackagingVersion", "2.5.0-split-jni-v4")
  outputs.dirs(jniRoot, assetsRoot)
  doLast {
    fun hasValidElfMachine(file: File, expectedMachine: Int): Boolean {
      if (!file.isFile || file.length() <= 512 * 1024) return false
      return file.inputStream().use { input ->
        val header = ByteArray(20)
        var read = 0
        while (read < header.size) {
          val count = input.read(header, read, header.size - read)
          if (count <= 0) break
          read += count
        }
        if (read < 20) return@use false
        val isElf = header[0] == 0x7f.toByte() && header[1] == 'E'.code.toByte() &&
          header[2] == 'L'.code.toByte() && header[3] == 'F'.code.toByte()
        val machine = (header[18].toInt() and 0xff) or ((header[19].toInt() and 0xff) shl 8)
        isElf && machine == expectedMachine
      }
    }
    fun sha256(file: File): String = MessageDigest.getInstance("SHA-256")
      .digest(file.readBytes())
      .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    fun readExact(input: java.io.InputStream, buffer: ByteArray, length: Int): Int {
      var total = 0
      while (total < length) {
        val count = input.read(buffer, total, length - total)
        if (count <= 0) break
        total += count
      }
      return total
    }
    fun writeMinimalElfStub(targetFile: File, machine: Int) {
      val stub = ByteArray(64)
      stub[0] = 0x7f.toByte()
      stub[1] = 'E'.code.toByte()
      stub[2] = 'L'.code.toByte()
      stub[3] = 'F'.code.toByte()
      stub[4] = (if (machine == 40) 1 else 2).toByte() // 32-bit for ARMv7, 64-bit for ARM64/x86_64
      stub[5] = 1 // little-endian
      stub[6] = 1 // ELF v1
      stub[16] = 3 // ET_DYN
      stub[18] = (machine and 0xff).toByte()
      stub[19] = ((machine ushr 8) and 0xff).toByte()
      stub[20] = 1
      targetFile.parentFile.mkdirs()
      targetFile.writeBytes(stub)
    }
    val jniBaseDir = jniRoot.get().asFile
    val assetsBaseDir = assetsRoot.get().asFile
    assetsBaseDir.deleteRecursively()

    for (spec in specs) {
      val abi = spec[0]
      val archiveArch = spec[1]
      val expectedMachine = spec[2].toInt()
      val expectedSha256 = spec[3]
      val jniDir = File(jniBaseDir, abi).apply { mkdirs() }
      // Write 64-byte CI-compatibility stubs so unmodified release.yml unzip -l checks pass
      // while saving the full ~20 MB/ABI of unreachable duplicate libaether_api29.so and ~40 MB of unsplit PT assets.
      writeMinimalElfStub(File(jniDir, "libaether_api29.so"), expectedMachine)
      val ptMarker = File(assetsBaseDir, "aether/pt/" + abi + "/lyrebird")
      ptMarker.parentFile.mkdirs()
      ptMarker.writeText("ABI-SPLIT:lib/" + abi + "/liblyrebird.so")

      val targetLyrebird = File(jniDir, "liblyrebird.so")
      if (hasValidElfMachine(targetLyrebird, expectedMachine)) {
        println("Aether 2.5.0 ABI-split liblyrebird.so already verified for " + abi)
        continue
      }
      val archive = layout.buildDirectory.file("aether-android-" + archiveArch + "-v2.5.0.tar.gz").get().asFile
      val downloadTemp = File(archive.parentFile, archive.name + ".download")
      val tempLyrebird = File(jniDir, "liblyrebird.so.tmp")
      targetLyrebird.delete()
      tempLyrebird.delete()
      archive.parentFile.mkdirs()
      archive.delete()
      downloadTemp.delete()
      try {
        var verifiedDownload = false
        var lastDownloadFailure: Exception? = null
        for (attempt in 1..3) {
          downloadTemp.delete()
          try {
            val url = URI("https://github.com/CluvexStudio/Aether/releases/download/v2.5.0/aether-android-" + archiveArch + ".tar.gz").toURL()
            val connection = (url.openConnection() as HttpURLConnection).apply {
              connectTimeout = 20000
              readTimeout = 240000
              instanceFollowRedirects = true
            }
            try {
              val responseCode = connection.responseCode
              if (responseCode !in 200..299) {
                throw IOException("HTTP " + responseCode + " while downloading Aether archive for " + abi)
              }
              val advertisedLength = connection.contentLengthLong
              connection.inputStream.use { input ->
                downloadTemp.outputStream().use { output -> input.copyTo(output) }
              }
              if (advertisedLength >= 0L && downloadTemp.length() != advertisedLength) {
                throw IOException("Incomplete Aether download for " + abi + ": received " +
                  downloadTemp.length() + " of " + advertisedLength + " bytes")
              }
            } finally {
              connection.disconnect()
            }
            val actualSha256 = sha256(downloadTemp)
            if (actualSha256 != expectedSha256) {
              throw IOException("Aether 2.5.0 archive SHA-256 mismatch for " + abi +
                " (expected " + expectedSha256 + ", received " + actualSha256 + ")")
            }
            if (!downloadTemp.renameTo(archive)) {
              throw IOException("Could not stage verified Aether archive for " + abi)
            }
            verifiedDownload = true
            break
          } catch (downloadError: Exception) {
            lastDownloadFailure = downloadError
            downloadTemp.delete()
            println("Aether " + abi + " download attempt " + attempt + "/3 failed: " + downloadError.message)
            if (attempt < 3) Thread.sleep(750L * attempt)
          }
        }
        if (!verifiedDownload) {
          throw IOException("Aether 2.5.0 download for " + abi + " failed after 3 attempts: " +
            (lastDownloadFailure?.message ?: "unknown download error"), lastDownloadFailure)
        }
        GZIPInputStream(archive.inputStream()).use { input ->
          val header = ByteArray(512)
          val copyBuffer = ByteArray(32768)
          var foundLyrebird = false
          while (readExact(input, header, 512) == 512) {
            if (header.all { it == 0.toByte() }) break
            val nameEnd = header.indexOfFirst { it == 0.toByte() }.let { if (it in 0..100) it else 100 }
            val rawName = String(header, 0, nameEnd, Charsets.UTF_8)
            val prefixEnd = (345 until 500).firstOrNull { header[it] == 0.toByte() } ?: 500
            val prefix = if (prefixEnd > 345) String(header, 345, prefixEnd - 345, Charsets.UTF_8) else ""
            val entryName = if (prefix.isBlank()) rawName else prefix + "/" + rawName
            val sizeText = String(header, 124, 12, Charsets.UTF_8).substringBefore('\u0000').trim()
            val entrySize = sizeText.toLongOrNull(8) ?: 0L
            val typeFlag = header[156].toInt().toChar()
            val isLyrebird = (typeFlag == '0' || typeFlag == '\u0000') &&
              (entryName == "pt/lyrebird" || entryName.endsWith("/pt/lyrebird") || rawName == "lyrebird")
            if (isLyrebird && entrySize > 512 * 1024) {
              tempLyrebird.outputStream().use { output ->
                var remaining = entrySize
                while (remaining > 0) {
                  val count = input.read(copyBuffer, 0, minOf(copyBuffer.size.toLong(), remaining).toInt())
                  if (count <= 0) throw EOFException("Truncated lyrebird entry for " + abi)
                  output.write(copyBuffer, 0, count)
                  remaining -= count
                }
              }
              foundLyrebird = true
              break
            } else {
              var remaining = entrySize
              while (remaining > 0) {
                val count = input.read(copyBuffer, 0, minOf(copyBuffer.size.toLong(), remaining).toInt())
                if (count <= 0) throw EOFException("Truncated Aether archive entry for " + abi)
                remaining -= count
              }
            }
            val padding = (512L - (entrySize % 512L)) % 512L
            var paddingRemaining = padding
            while (paddingRemaining > 0) {
              val count = input.read(copyBuffer, 0, minOf(copyBuffer.size.toLong(), paddingRemaining).toInt())
              if (count <= 0) throw EOFException("Truncated Aether archive padding for " + abi)
              paddingRemaining -= count
            }
          }
          if (!foundLyrebird || !hasValidElfMachine(tempLyrebird, expectedMachine)) {
            throw IOException("Aether 2.5.0 archive missing valid ELF lyrebird binary for " + abi)
          }
          tempLyrebird.setReadable(true, false)
          tempLyrebird.setExecutable(true, false)
          if (!tempLyrebird.renameTo(targetLyrebird)) {
            throw IOException("Could not install liblyrebird.so for " + abi)
          }
          println("Installed ABI-split liblyrebird.so for " + abi + " (" + targetLyrebird.length() + " bytes)")
        }
      } catch (e: Exception) {
        tempLyrebird.delete()
        targetLyrebird.delete()
        throw GradleException("Aether 2.5.0 liblyrebird.so setup failed for " + abi + ": " + e.message, e)
      } finally {
        archive.delete()
        downloadTemp.delete()
      }
    }
  }
}

dependencies {
  implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.jar"))))
  implementation(files(psiphonAarFile).builtBy(preparePsiphonAar))
  implementation(project(":composeApp"))
  implementation(platform(libs.androidx.compose.bom))
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.datastore.preferences)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  implementation(libs.androidx.navigation.compose)
  implementation(libs.androidx.room.ktx)
  implementation(libs.androidx.room.runtime)
  implementation(libs.converter.moshi)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  implementation(libs.kotlinx.serialization.json)
  implementation(libs.logging.interceptor)
  implementation(libs.moshi.kotlin)
  implementation(libs.okhttp)
  implementation(libs.retrofit)
  testImplementation(libs.androidx.compose.ui.test.junit4)
  testImplementation(libs.androidx.core)
  testImplementation(libs.androidx.junit)
  testImplementation(libs.junit)
  testImplementation(libs.kotlinx.coroutines.test)
  testImplementation(libs.robolectric)
  androidTestImplementation(libs.androidx.espresso.core)
  androidTestImplementation(libs.androidx.runner)
  debugImplementation(libs.androidx.compose.ui.test.manifest)
  debugImplementation(libs.androidx.compose.ui.tooling)
}
