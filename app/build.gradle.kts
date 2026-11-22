import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.android)
  alias(libs.plugins.kotlin.compose)
  id("org.jetbrains.kotlin.plugin.serialization") version "2.1.0"
}

run {
  val dupRelPaths = listOf(
    "composeApp/src/commonMain/kotlin/io/github/immaghzbad/aetherst/ui/DashboardScreen.kt",
    "composeApp/src/commonMain/kotlin/io/github/immaghzbad/aetherst/ui/FirefoxVpnDialog.kt",
    "composeApp/src/commonMain/kotlin/io/github/immaghzbad/aetherst/shared/core/AetherProcessRunner.kt",
    "composeApp/src/desktopMain/kotlin/io/github/immaghzbad/aetherst/shared/core/ConnectionController.desktop.kt",
    "composeApp/src/commonMain/kotlin/io/github/immaghzbad/aetherst/ui/ProtonVpnWebView.kt",
    "composeApp/src/androidMain/kotlin/io/github/immaghzbad/aetherst/ui/ProtonVpnWebView.android.kt",
    "composeApp/src/desktopMain/kotlin/io/github/immaghzbad/aetherst/ui/ProtonVpnWebView.desktop.kt"
  )
  for (rel in dupRelPaths) {
    val f = File(rootProject.projectDir, rel)
    if (f.exists()) f.delete()
  }

  // 1. Bundle Sing-box v1.14.4 for Android (libsing-box.so)
  val jniDir = File(projectDir, "src/main/jniLibs/arm64-v8a")
  jniDir.mkdirs()
  val targetSo = File(jniDir, "libsing-box.so")
  if (!targetSo.exists() || targetSo.length() < 1024 * 1024) {
    try {
      val url = URI("https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-android-arm64.tar.gz").toURL()
      val conn = (url.openConnection() as HttpURLConnection).apply {
        connectTimeout = 20000
        readTimeout = 60000
        instanceFollowRedirects = true
      }
      val gz = GZIPInputStream(conn.inputStream)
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
          if ((typeFlag == '0' || typeFlag == '\u0000') && entryName.endsWith("/sing-box") && entrySize > 1024 * 1024) {
            val out = targetSo.outputStream()
            try {
              val buf = ByteArray(32768)
              var remaining = entrySize
              while (remaining > 0) {
                val toRead = minOf(buf.size.toLong(), remaining).toInt()
                val n = gz.read(buf, 0, toRead)
                if (n <= 0) break
                out.write(buf, 0, n)
                remaining -= n
              }
            } finally {
              out.close()
            }
            targetSo.setExecutable(true, false)
            break
          } else {
            var skipRem = ((entrySize + 511L) / 512L) * 512L
            val skipBuf = ByteArray(8192)
            while (skipRem > 0) {
              val toRead = minOf(skipBuf.size.toLong(), skipRem).toInt()
              val n = gz.read(skipBuf, 0, toRead)
              if (n <= 0) break
              skipRem -= n
            }
          }
        }
      } finally {
        gz.close()
      }
    } catch (e: Exception) {
      println("Sing-box v1.14.4 Android bundle notice: ${e.message}")
    }
  }

  // 2. Bundle Sing-box v1.14.4 for Windows Desktop (sing-box.exe)
  val desktopBinDir = File(rootProject.projectDir, "composeApp/src/desktopMain/resources/bin")
  desktopBinDir.mkdirs()
  val targetExe = File(desktopBinDir, "sing-box.exe")
  if (!targetExe.exists() || targetExe.length() < 1024 * 1024) {
    try {
      val winUrl = URI("https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-windows-amd64.zip").toURL()
      val winConn = (winUrl.openConnection() as HttpURLConnection).apply {
        connectTimeout = 20000
        readTimeout = 60000
        instanceFollowRedirects = true
      }
      val zis = ZipInputStream(winConn.inputStream)
      try {
        var entry = zis.nextEntry
        while (entry != null) {
          if (!entry.isDirectory && entry.name.endsWith("sing-box.exe")) {
            val out = targetExe.outputStream()
            try {
              val buf = ByteArray(32768)
              while (true) {
                val n = zis.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
              }
            } finally {
              out.close()
            }
            break
          }
          zis.closeEntry()
          entry = zis.nextEntry
        }
      } finally {
        zis.close()
      }
    } catch (e: Exception) {
      println("Sing-box v1.14.4 Desktop bundle notice: ${e.message}")
    }
  }
}

android {
  namespace = "io.github.immaghzbad.aetherst"
  compileSdk = 36

  defaultConfig {
    applicationId = "io.github.immaghzbad.aetherst"
    minSdk = 26
    targetSdk = 35
    versionCode = 33
    versionName = "2.4.4"

    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

    externalNativeBuild {
      ndkBuild {
        abiFilters("arm64-v8a")
      }
    }
  }

  externalNativeBuild {
    ndkBuild {
      path = file("src/main/cpp/Android.mk")
    }
  }

  ndkVersion = "30.0.15729638"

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
      include("arm64-v8a")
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
