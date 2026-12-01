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

run {
  fun hasValidElfMachine(file: File, expectedMachine: Int): Boolean {
    if (!file.isFile || file.length() <= 1024 * 1024) return false
    return try {
      file.inputStream().use { input ->
        val hdr = ByteArray(20)
        var read = 0
        while (read < hdr.size) {
          val n = input.read(hdr, read, hdr.size - read)
          if (n <= 0) break
          read += n
        }
        if (read < 20) return false
        val isElf = hdr[0] == 0x7f.toByte() && hdr[1] == 'E'.code.toByte() &&
            hdr[2] == 'L'.code.toByte() && hdr[3] == 'F'.code.toByte()
        val machine = (hdr[18].toInt() and 0xFF) or ((hdr[19].toInt() and 0xFF) shl 8)
        isElf && machine == expectedMachine
      }
    } catch (_: Exception) {
      false
    }
  }

  // 1. Bundle and pin Android sing-box executables to v1.14.4 across all supported ABIs.
  // A size-only check is unsafe: an older or wrong-ABI binary must be rejected via version marker + ELF header.
  val androidAbiSpecs = listOf(
    Triple("arm64-v8a", "android-arm64", 183),
    Triple("armeabi-v7a", "android-arm", 40),
    Triple("x86_64", "android-amd64", 62),
  )
  for ((abi, archSuffix, expectedElfMachine) in androidAbiSpecs) {
    val jniDir = File(projectDir, "src/main/jniLibs/$abi")
    jniDir.mkdirs()
    val targetSo = File(jniDir, "libsing-box.so")
    val androidVersionMarker = File(jniDir, "sing-box.version")
    val androidBundleIsCurrent = hasValidElfMachine(targetSo, expectedElfMachine) &&
        androidVersionMarker.isFile && androidVersionMarker.readText().trim() == "1.14.4"
    if (!androidBundleIsCurrent) {
      targetSo.delete()
      androidVersionMarker.delete()
      val tempSo = File(jniDir, "libsing-box.so.tmp")
      tempSo.delete()
      try {
        val url = URI("https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-${archSuffix}.tar.gz").toURL()
        val conn = (url.openConnection() as HttpURLConnection).apply {
          connectTimeout = 20000
          readTimeout = 90000
          instanceFollowRedirects = true
        }
        val gz = GZIPInputStream(conn.inputStream)
        var extracted = false
        try {
          val hdr = ByteArray(512)
          fun readExact(buf: ByteArray, len: Int): Int {
            var total = 0
            while (total < len) {
              val n = gz.read(buf, total, len - total)
              if (n <= 0) break
              total += n
            }
            return total
          }
          while (readExact(hdr, 512) == 512) {
            if (hdr.all { it == 0.toByte() }) break
            val nameEnd = hdr.indexOfFirst { it == 0.toByte() }.let { if (it in 0..100) it else 100 }
            val entryName = String(hdr, 0, nameEnd, Charsets.UTF_8)
            val sizeRaw = String(hdr, 124, 12, Charsets.UTF_8).substringBefore('\u0000').trim()
            val entrySize = sizeRaw.toLongOrNull(8) ?: 0L
            val typeFlag = hdr[156].toInt().toChar()
            val isSingBoxExecutable = entryName == "sing-box" || entryName.endsWith("/sing-box")
            if ((typeFlag == '0' || typeFlag == '\u0000') && isSingBoxExecutable && entrySize > 1024 * 1024) {
              tempSo.outputStream().use { output ->
                val buf = ByteArray(32768)
                var remaining = entrySize
                while (remaining > 0) {
                  val toRead = minOf(buf.size.toLong(), remaining).toInt()
                  val n = gz.read(buf, 0, toRead)
                  if (n <= 0) throw EOFException("Truncated sing-box tar entry for $abi")
                  output.write(buf, 0, n)
                  remaining -= n
                }
              }
              if (tempSo.length() != entrySize) throw IOException("Extracted sing-box size mismatch for $abi")
              if (!hasValidElfMachine(tempSo, expectedElfMachine)) {
                throw IOException("Extracted sing-box ELF machine mismatch for $abi (expected e_machine=$expectedElfMachine)")
              }
              tempSo.setReadable(true, false)
              tempSo.setExecutable(true, false)
              if (!tempSo.renameTo(targetSo)) throw IOException("Could not install Android sing-box binary for $abi")
              androidVersionMarker.writeText("1.14.4")
              extracted = true
              break
            } else {
              var skipRem = ((entrySize + 511L) / 512L) * 512L
              val skipBuf = ByteArray(8192)
              while (skipRem > 0) {
                val toRead = minOf(skipBuf.size.toLong(), skipRem).toInt()
                val n = gz.read(skipBuf, 0, toRead)
                if (n <= 0) throw EOFException("Truncated sing-box tar archive for $abi")
                skipRem -= n
              }
            }
          }
        } finally {
          gz.close()
          conn.disconnect()
        }
        if (!extracted) throw IOException("The v1.14.4 Android archive for $abi did not contain a usable sing-box executable")
        println("Installed Android sing-box v1.14.4 for $abi (${targetSo.length()} bytes)")
      } catch (e: Exception) {
        tempSo.delete()
        targetSo.delete()
        androidVersionMarker.delete()
        if (System.getenv("CI") == "true") {
          throw GradleException("Sing-box v1.14.4 Android bundle FAILED for $abi: ${e.message}", e)
        }
        println("Sing-box v1.14.4 Android bundle FAILED for $abi: ${e.message}")
      }
    }
  }

  // 2. Bundle and pin the Windows desktop executable to v1.14.4.
  val desktopBinDir = File(rootProject.projectDir, "composeApp/src/desktopMain/resources/bin")
  desktopBinDir.mkdirs()
  val targetExe = File(desktopBinDir, "sing-box.exe")
  val desktopVersionMarker = File(desktopBinDir, "sing-box.version")
  val desktopBundleIsCurrent = targetExe.isFile && targetExe.length() > 1024 * 1024 &&
      desktopVersionMarker.isFile && desktopVersionMarker.readText().trim() == "1.14.4"
  if (!desktopBundleIsCurrent) {
    targetExe.delete()
    desktopVersionMarker.delete()
    val tempExe = File(desktopBinDir, "sing-box.exe.tmp")
    tempExe.delete()
    try {
      val winUrl = URI("https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-windows-amd64.zip").toURL()
      val winConn = (winUrl.openConnection() as HttpURLConnection).apply {
        connectTimeout = 20000
        readTimeout = 90000
        instanceFollowRedirects = true
      }
      ZipInputStream(winConn.inputStream).use { zis ->
        var found = false
        var entry = zis.nextEntry
        while (entry != null) {
          if (!entry.isDirectory && entry.name.substringAfterLast('/') == "sing-box.exe") {
            tempExe.outputStream().use { output ->
              val buf = ByteArray(32768)
              while (true) {
                val n = zis.read(buf)
                if (n < 0) break
                output.write(buf, 0, n)
              }
            }
            if (tempExe.length() <= 1024 * 1024) throw IOException("Extracted Windows sing-box executable is too small")
            if (!tempExe.renameTo(targetExe)) throw IOException("Could not install Windows sing-box executable")
            desktopVersionMarker.writeText("1.14.4")
            found = true
            break
          }
          zis.closeEntry()
          entry = zis.nextEntry
        }
        if (!found) throw IOException("The v1.14.4 Windows archive did not contain sing-box.exe")
      }
      winConn.disconnect()
      println("Installed Windows sing-box v1.14.4 (${targetExe.length()} bytes)")
    } catch (e: Exception) {
      tempExe.delete()
      targetExe.delete()
      desktopVersionMarker.delete()
      println("Sing-box v1.14.4 Desktop bundle FAILED: ${e.message}")
    }
  }


}

android {
  namespace = "io.github.immaghzbad.aetherst"
  compileSdk = 36

  defaultConfig {
    applicationId = "io.github.immaghzbad.aetherst"
    minSdk = 24
    targetSdk = 35
    versionCode = 40
    versionName = "2.5.4"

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
  }
}


// Build the official HEV 2.20.0 source with this app's API-24 floor and custom JNI bridge.
// The upstream Android AAR is built for API 29; compiling source here preserves Android 7 compatibility.
val prepareHevSource by tasks.registering {
  group = "build setup"
  description = "Fetch and pin upstream HEV snapshot source and submodules for Android NDK builds"
  val sourceDir = layout.buildDirectory.dir("generated/hev-socks5-tunnel-snapshot-2d5b099").get().asFile
  val expectedCommit = "2d5b09931813c91e79df08682c388b295fd6a5e4"
  inputs.property("hevVersion", "2.20.0-snap+2d5b099")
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
      sourceDir.parentFile.mkdirs()
      runCommand(
        sourceDir.parentFile,
        "git", "clone", "--quiet", "--recursive", "--depth", "1", "--shallow-submodules",
        "--branch", "snapshot",
        "https://github.com/heiher/hev-socks5-tunnel.git",
        sourceDir.absolutePath
      )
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

tasks.matching { it.name == "preBuild" }.configureEach {
  dependsOn(prepareHevSource, preparePsiphonAar, prepareAetherAndroidCore)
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
    val expectedSha1 = "fa63003718d3569b4c07d520ccaaa326eb8d742a"
    fun sha1(file: File): String = MessageDigest.getInstance("SHA-1")
      .digest(file.readBytes())
      .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    if (!target.isFile || sha1(target) != expectedSha1) {
      target.parentFile.mkdirs()
      val temp = File(target.parentFile, target.name + ".tmp")
      temp.delete()
      val url = URI("https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-Android-library/v2.0.43/releases/ca/psiphon/psiphontunnel/1.0.9/psiphontunnel-1.0.9.aar").toURL()
      val connection = (url.openConnection() as HttpURLConnection).apply {
        connectTimeout = 20000
        readTimeout = 120000
        instanceFollowRedirects = true
      }
      try {
        connection.inputStream.use { input -> temp.outputStream().use { output -> input.copyTo(output) } }
      } finally {
        connection.disconnect()
      }
      if (sha1(temp) != expectedSha1) {
        temp.delete()
        throw GradleException("Psiphon 2.0.43 AAR SHA-1 verification failed")
      }
      if (!temp.renameTo(target)) {
        temp.delete()
        throw GradleException("Could not install verified Psiphon 2.0.43 AAR")
      }
    }
    ZipFile(target).use { aar ->
      if (aar.getEntry("classes.jar") == null) throw GradleException("Psiphon AAR is missing classes.jar")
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
  notCompatibleWithConfigurationCache("Downloads, verifies, and stages external Aether Android runtime files")
  group = "build setup"
  description = "Fetch and verify Aether Core 2.4.0 Android API-29 binaries while preserving the API-24 legacy fallback"
  val specs = listOf(
    listOf("arm64-v8a", "arm64", "183", "02f1a1d673cf2f3e5592c90ce7ef4d6f03e218d41a333bdd175e0da92ce2073c"),
    listOf("armeabi-v7a", "armv7", "40", "13a170d175eab5a64d69cfa3c174430754f01171d616a00eba0b3598315da1d"),
    listOf("x86_64", "x86_64", "62", "b8d18baf6b1efe120d04109f819d08ca822c1fafeb3d61297b0e035cf095ae07")
  )
  inputs.property("aetherCoreVersion", "2.4.0")
  outputs.files(specs.map { spec ->
    listOf(
      File(projectDir, "src/main/jniLibs/" + spec[0] + "/libaether_api29.so"),
      File(projectDir, "src/main/assets/aether/pt/" + spec[0]),
      File(projectDir, "src/main/assets/aether/LICENSES/" + spec[0])
    )
  }.flatten())
  doLast {
    fun hasValidElfMachine(file: File, expectedMachine: Int): Boolean {
      if (!file.isFile || file.length() <= 1024 * 1024) return false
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
    for (spec in specs) {
      val abi = spec[0]
      val archiveArch = spec[1]
      val expectedMachine = spec[2].toInt()
      val expectedSha256 = spec[3]
      val jniDir = File(projectDir, "src/main/jniLibs/" + abi).apply { mkdirs() }
      val target = File(jniDir, "libaether_api29.so")
      val ptDir = File(projectDir, "src/main/assets/aether/pt/" + abi)
      val licensesDir = File(projectDir, "src/main/assets/aether/LICENSES/" + abi)
      val hasPtFiles = ptDir.isDirectory && ptDir.walkTopDown().any { it.isFile }
      if (hasValidElfMachine(target, expectedMachine) && hasPtFiles) {
        println("Aether Core 2.4.0 Android API-29 binary already verified for " + abi)
        continue
      }
      val archive = layout.buildDirectory.file("aether-android-" + archiveArch + "-v2.4.0.tar.gz").get().asFile
      val downloadTemp = File(archive.parentFile, archive.name + ".download")
      val tempCore = File(jniDir, "libaether_api29.so.tmp")
      target.delete()
      ptDir.deleteRecursively()
      licensesDir.deleteRecursively()
      tempCore.delete()
      archive.parentFile.mkdirs()
      archive.delete()
      downloadTemp.delete()
      try {
        var verifiedDownload = false
        var lastDownloadFailure: Exception? = null
        for (attempt in 1..3) {
          downloadTemp.delete()
          try {
            val url = URI("https://github.com/CluvexStudio/Aether/releases/download/v2.4.0/aether-android-" + archiveArch + ".tar.gz").toURL()
            val connection = (url.openConnection() as HttpURLConnection).apply {
              connectTimeout = 20000
              readTimeout = 240000
              instanceFollowRedirects = true
            }
            try {
              val responseCode = connection.responseCode
              if (responseCode !in 200..299) {
                throw IOException("HTTP " + responseCode + " while downloading Aether Core for " + abi)
              }
              val advertisedLength = connection.contentLengthLong
              connection.inputStream.use { input ->
                downloadTemp.outputStream().use { output -> input.copyTo(output) }
              }
              if (advertisedLength >= 0L && downloadTemp.length() != advertisedLength) {
                throw IOException("Incomplete Aether Core download for " + abi + ": received " +
                  downloadTemp.length() + " of " + advertisedLength + " bytes")
              }
            } finally {
              connection.disconnect()
            }
            val actualSha256 = sha256(downloadTemp)
            if (actualSha256 != expectedSha256) {
              throw IOException("Aether Core 2.4.0 Android archive SHA-256 mismatch for " + abi +
                " (expected " + expectedSha256 + ", received " + actualSha256 + ")")
            }
            if (!downloadTemp.renameTo(archive)) {
              throw IOException("Could not stage verified Aether Core archive for " + abi)
            }
            verifiedDownload = true
            break
          } catch (downloadError: Exception) {
            lastDownloadFailure = downloadError
            downloadTemp.delete()
            println("Aether Core " + abi + " download attempt " + attempt + "/3 failed: " + downloadError.message)
            if (attempt < 3) Thread.sleep(750L * attempt)
          }
        }
        if (!verifiedDownload) {
          throw IOException("Aether Core 2.4.0 download for " + abi + " failed after 3 attempts: " +
            (lastDownloadFailure?.message ?: "unknown download error"), lastDownloadFailure)
        }
        GZIPInputStream(archive.inputStream()).use { input ->
          val header = ByteArray(512)
          val copyBuffer = ByteArray(32768)
          var foundCore = false
          var ptCount = 0
          var licenseCount = 0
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
            val coreEntry = rawName == "aether" || rawName.endsWith("/aether")
            val ptIndex = entryName.indexOf("pt/")
            val licensesIndex = entryName.indexOf("LICENSES/")
            val destination = when {
              (typeFlag == '0' || typeFlag == '\u0000') && coreEntry -> tempCore
              (typeFlag == '0' || typeFlag == '\u0000') && ptIndex >= 0 -> File(ptDir, entryName.substring(ptIndex + 3))
              (typeFlag == '0' || typeFlag == '\u0000') && licensesIndex >= 0 -> File(licensesDir, entryName.substring(licensesIndex + "LICENSES/".length))
              else -> null
            }
            if (destination != null) {
              if (destination == tempCore) {
                tempCore.outputStream().use { output ->
                  var remaining = entrySize
                  while (remaining > 0) {
                    val count = input.read(copyBuffer, 0, minOf(copyBuffer.size.toLong(), remaining).toInt())
                    if (count <= 0) throw EOFException("Truncated Aether Core entry for " + abi)
                    output.write(copyBuffer, 0, count)
                    remaining -= count
                  }
                }
                foundCore = true
              } else {
                destination.parentFile.mkdirs()
                if (!destination.canonicalPath.startsWith((if (ptIndex >= 0) ptDir else licensesDir).canonicalPath + File.separator)) {
                  throw IOException("Unsafe Aether archive path: " + entryName)
                }
                destination.outputStream().use { output ->
                  var remaining = entrySize
                  while (remaining > 0) {
                    val count = input.read(copyBuffer, 0, minOf(copyBuffer.size.toLong(), remaining).toInt())
                    if (count <= 0) throw EOFException("Truncated Aether resource entry for " + abi)
                    output.write(copyBuffer, 0, count)
                    remaining -= count
                  }
                }
                if (ptIndex >= 0) ptCount++ else licenseCount++
              }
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
          if (!foundCore || tempCore.length() <= 1024 * 1024) throw IOException("Aether 2.4.0 archive has no usable Android executable for " + abi)
          if (ptCount == 0) throw IOException("Aether 2.4.0 archive has no pluggable transport files for " + abi)
          if (!hasValidElfMachine(tempCore, expectedMachine)) throw IOException("Aether 2.4.0 ELF architecture mismatch for " + abi)
          tempCore.setReadable(true, false)
          tempCore.setExecutable(true, false)
          if (!tempCore.renameTo(target)) throw IOException("Could not install Aether Core 2.4.0 for " + abi)
          println("Installed Aether Core 2.4.0 Android API-29 for " + abi + " (" + target.length() + " bytes; PT=" + ptCount + "; licenses=" + licenseCount + ")")
        }
      } catch (e: Exception) {
        tempCore.delete()
        target.delete()
        ptDir.deleteRecursively()
        licensesDir.deleteRecursively()
        throw GradleException("Aether Core 2.4.0 Android update failed for " + abi + ": " + e.message, e)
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
