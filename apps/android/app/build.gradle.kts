import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Single source of truth for the version: the workspace Cargo.toml. Keeps the APK in lockstep
// with the CLI/desktop/server release instead of drifting.
val leshiyVersion: String = run {
    val toml = File(rootProject.projectDir, "../../Cargo.toml").readText()
    val block = toml.substringAfter("[workspace.package]", missingDelimiterValue = "")
    require(block.isNotEmpty()) { "Missing [workspace.package] section in root Cargo.toml" }
    Regex("""version\s*=\s*"([^"]+)"""").find(block)?.groupValues?.get(1)
        ?: error("Missing version field under [workspace.package] in root Cargo.toml")
}

fun versionToCode(v: String): Int {
    val trimmed = v.trim()
    val clean = if (trimmed.contains("+")) {
        val build = trimmed.substringAfter("+")
        require(build.isNotEmpty() && !build.contains("+")) {
            "Invalid SemVer build metadata in '$v'"
        }
        trimmed.substringBefore("+")
    } else {
        trimmed
    }
    val hasPre = clean.contains("-")
    val core = if (hasPre) clean.substringBefore("-") else clean
    val pre = if (hasPre) clean.substringAfter("-") else null
    val parts = core.split(".")
    require(parts.size == 3) {
        "Invalid semantic version '$v': expected MAJOR.MINOR.PATCH"
    }
    val canonicalInt = Regex("""^(0|[1-9]\d*)$""")
    require(parts.all { canonicalInt.matches(it) }) {
        "Invalid semantic version '$v': core components must be canonical non-negative integers without leading zeros"
    }
    val major = parts[0].toIntOrNull()
        ?: throw IllegalArgumentException("Invalid major version in '$v'")
    val minor = parts[1].toIntOrNull()
        ?: throw IllegalArgumentException("Invalid minor version in '$v'")
    val patch = parts[2].toIntOrNull()
        ?: throw IllegalArgumentException("Invalid patch version in '$v'")
    require(major in 0..2099) {
        "Android versionCode overflow: major=$major in '$v' must be in 0..2099"
    }
    require(minor in 0..99) {
        "Android versionCode collision risk: minor=$minor in '$v' must be in 0..99"
    }
    require(patch in 0..99) {
        "Android versionCode collision risk: patch=$patch in '$v' must be in 0..99"
    }
    val stage = if (pre == null) {
        99
    } else {
        // Low-4: Enforce strictly canonical lowercase dot-separated prerelease tags (alpha.N,
        // beta.N, rc.N with N >= 1 and no leading zeros) so variants like beta1 or BETA.1 are
        // rejected at build time and can never collide on the same versionCode.
        val match = Regex("""^(alpha|beta|rc)\.([1-9]\d*)$""").matchEntire(pre)
        require(match != null) {
            "Unsupported prerelease tag '$pre' in '$v': expected strictly canonical lowercase dot-separated alpha.N, beta.N, or rc.N (N >= 1, no leading zeros)"
        }
        val channel = match.groupValues[1]
        val preNum = match.groupValues[2].toIntOrNull()
            ?: throw IllegalArgumentException("Invalid prerelease number in '$v'")
        when (channel) {
            "alpha" -> {
                require(preNum in 1..29) {
                    "Android versionCode collision risk: alpha.$preNum in '$v' must be in 1..29 (max 29 before colliding with beta)"
                }
                10 + preNum
            }
            "beta" -> {
                require(preNum in 1..29) {
                    "Android versionCode collision risk: beta.$preNum in '$v' must be in 1..29 (max 29 before colliding with rc)"
                }
                40 + preNum
            }
            "rc" -> {
                require(preNum in 1..28) {
                    "Android versionCode collision risk: rc.$preNum in '$v' must be in 1..28 (max 28 before colliding with stable)"
                }
                70 + preNum
            }
            else -> throw IllegalArgumentException("Unsupported prerelease channel '$channel' in '$v'")
        }
    }
    return major * 1_000_000 + minor * 10_000 + patch * 100 + stage
}

android {
    namespace = "dev.leshiy"
    compileSdk = 37

    defaultConfig {
        applicationId = "dev.leshiy.aegis"
        minSdk = 26
        targetSdk = 35
        versionCode = versionToCode(leshiyVersion)
        versionName = leshiyVersion
    }

    // Release signing is driven by environment variables so CI can inject the keystore from
    // secrets (see .github/workflows/android-release.yml). Absent (local/dev/forks) → unsigned.
    signingConfigs {
        create("release") {
            System.getenv("ANDROID_KEYSTORE_PATH")?.let { path ->
                storeFile = file(path)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            // R8: a smaller, faster APK. JNA and the UniFFI bindings are reached reflectively and
            // from native code, so proguard-rules.pro keeps them whole.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Sign only when a keystore is provided (CI release); otherwise leave it unsigned
            // (still installable for testing, just not updatable).
            if (System.getenv("ANDROID_KEYSTORE_PATH") != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    // Built-in Kotlin takes its JVM target from targetCompatibility.
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // One APK per ABI (each carries only its own native bridge) plus the universal one, which
    // pre-split app versions look for when they update. The updater picks the device's ABI.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true // BuildConfig.VERSION_NAME / DEBUG for the in-app updater
    }
    // The Rust bridge .so files are staged by scripts/build-android-jni.sh into src/main/jniLibs,
    // AGP's default location — no source-set override needed.
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.navigation:navigation-compose:2.10.2")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.0")
    implementation("androidx.biometric:biometric:1.1.0")
    // QR import: CameraX preview + ML Kit barcode scanning (offline).
    implementation("androidx.camera:camera-camera2:1.6.2")
    implementation("androidx.camera:camera-lifecycle:1.6.2")
    implementation("androidx.camera:camera-view:1.6.2")
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    // QR export: encode issued credential URIs to a bitmap (offline, pure-Java).
    implementation("com.google.zxing:core:3.5.4")
    // UniFFI-generated Kotlin needs the JNA runtime.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    testImplementation("junit:junit:4.13.2")
    // android.jar's org.json classes are stubs in JVM unit tests; this real implementation
    // shadows them so the release-JSON parsing is testable off-device.
    testImplementation("org.json:json:20260814")
}
