import java.io.EOFException
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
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


  if (System.getProperty("os.name").orEmpty().lowercase().contains("win")) {
    // Pin the official HEV 2.20.0 snapshot Windows x64 archive and verify its published SHA-256.
    val hevVersion = "2.20.0-snap+2d5b099"
    val hevZipSha256 = "8879b8e4ba7a415c06345e0551bc4f42e30cdbe120d388768b1ceef7f81d3d5b"
    val hevExe = File(desktopBinDir, "hev-socks5-tunnel.exe")
    val hevWintunDll = File(desktopBinDir, "wintun.dll")
    val hevVersionMarker = File(desktopBinDir, "hev-socks5-tunnel.version")
    val hevBundleIsCurrent = hevExe.isFile && hevExe.length() > 100_000L &&
        hevWintunDll.isFile && hevWintunDll.length() > 100_000L &&
        hevVersionMarker.isFile && hevVersionMarker.readText().trim() == hevVersion
    if (!hevBundleIsCurrent) {
      hevExe.delete()
      hevVersionMarker.delete()
      val hevTempExe = File(desktopBinDir, "hev-socks5-tunnel.exe.tmp")
      val hevTempWintun = File(desktopBinDir, "wintun.dll.tmp")
      val hevZip = File(buildDir, "hev-socks5-tunnel-win-x64-snapshot-2d5b099.zip")
      hevTempExe.delete()
      hevTempWintun.delete()
      hevZip.parentFile.mkdirs()
      try {
        val hevUrl = URI("https://github.com/heiher/hev-socks5-tunnel/releases/download/snapshot/hev-socks5-tunnel-win-x64.zip").toURL()
        val hevConn = (hevUrl.openConnection() as HttpURLConnection).apply {
          connectTimeout = 20000
          readTimeout = 90000
          instanceFollowRedirects = true
        }
        hevConn.inputStream.use { input -> hevZip.outputStream().use { output -> input.copyTo(output) } }
        hevConn.disconnect()
        val actualSha256 = MessageDigest.getInstance("SHA-256").digest(hevZip.readBytes())
            .joinToString("") { "%02x".format(it) }
        if (actualSha256 != hevZipSha256) {
          throw IOException("HEV snapshot Windows archive SHA-256 mismatch: $actualSha256")
        }
        var foundExe = false
        var foundWintun = false
        ZipInputStream(hevZip.inputStream()).use { zis ->
          var entry = zis.nextEntry
          while (entry != null) {
            when {
              !entry.isDirectory && entry.name.substringAfterLast('/') == "hev-socks5-tunnel.exe" -> {
                hevTempExe.outputStream().use { output ->
                  val buffer = ByteArray(32768)
                  while (true) {
                    val n = zis.read(buffer)
                    if (n < 0) break
                    output.write(buffer, 0, n)
                  }
                }
                foundExe = true
              }
              !entry.isDirectory && entry.name.substringAfterLast('/') == "wintun.dll" -> {
                hevTempWintun.outputStream().use { output ->
                  val buffer = ByteArray(32768)
                  while (true) {
                    val n = zis.read(buffer)
                    if (n < 0) break
                    output.write(buffer, 0, n)
                  }
                }
                foundWintun = true
              }
            }
            zis.closeEntry()
            entry = zis.nextEntry
          }
        }
        if (!foundExe || hevTempExe.length() <= 100_000L) {
          throw IOException("The verified HEV snapshot Windows archive did not contain a valid executable")
        }
        if (!foundWintun || hevTempWintun.length() <= 100_000L) {
          throw IOException("The verified HEV snapshot Windows archive did not contain a valid Wintun DLL")
        }
        if (!hevTempExe.renameTo(hevExe)) throw IOException("Could not install HEV snapshot Windows executable")
        hevWintunDll.delete()
        if (!hevTempWintun.renameTo(hevWintunDll)) throw IOException("Could not install matching Wintun DLL")
        hevVersionMarker.writeText(hevVersion)
        println("Installed HEV $hevVersion Windows x64 and matching Wintun (" + hevExe.length() + " bytes)")
      } catch (e: Exception) {
        hevTempExe.delete()
        hevTempWintun.delete()
        hevExe.delete()
        hevVersionMarker.delete()
        if (System.getenv("CI") == "true") {
          throw GradleException("HEV $hevVersion Windows binary download/verification failed: " + e.message, e)
        }
        println("HEV $hevVersion Windows binary download/verification failed: " + e.message)
      } finally {
        hevZip.delete()
      }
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
    versionCode = 39
    versionName = "2.5.3"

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
    if (!File(sourceDir, ".git").isDirectory) {
      sourceDir.deleteRecursively()
      sourceDir.parentFile.mkdirs()
      exec {
        commandLine(
          "git", "clone", "--recursive", "--depth", "1", "--shallow-submodules",
          "--branch", "snapshot",
          "https://github.com/heiher/hev-socks5-tunnel.git",
          sourceDir.absolutePath
        )
      }
    }
    val revisionOutput = java.io.ByteArrayOutputStream()
    exec {
      workingDir(sourceDir)
      commandLine("git", "rev-parse", "HEAD")
      standardOutput = revisionOutput
    }
    val actualCommit = revisionOutput.toString().trim()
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
  dependsOn(prepareHevSource)
}
tasks.configureEach {
  if (name.startsWith("configureNdkBuild") || name.startsWith("buildNdkBuild")) {
    dependsOn(prepareHevSource)
  }
}

dependencies {
  implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar", "*.jar"))))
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
