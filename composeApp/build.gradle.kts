import com.android.build.api.dsl.LibraryExtension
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

val prepareDesktopAppResources = tasks.register<Sync>("prepareDesktopAppResources") {
    dependsOn(buildCloakWindows)
    description = "Stage required Windows runtime binaries, DLLs, and routing SRS files for Compose Desktop distribution"
    into(preparedDesktopAppResourcesDir)
    from(desktopBinSourceDir) {
        include(
            "aether.exe",
            "sing-box.exe",
            "hev-socks5-tunnel.exe",
            "psiphon-tunnel-core.exe",
            "msys-2.0.dll",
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
            packageVersion = "2.5.3"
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


