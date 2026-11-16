// Single-module Android build: `./gradlew assembleDebug` -> build/outputs/apk/debug/ewifi-agent-debug.apk
plugins {
    id("com.android.application") version "8.10.1"
    id("org.jetbrains.kotlin.android") version "2.1.21"
}

android {
    namespace = "com.enterprise.wifilite"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.enterprise.wifilite"
        minSdk = 29          // Android 10
        // targetSdk 28 on purpose: Android 10+ only blocks WifiManager.addNetwork/updateNetwork/
        // removeNetwork for apps targeting API 29+. Targeting 28 keeps that documented legacy
        // behaviour, so the agent works WITHOUT Device Owner (phones may keep their accounts).
        // Verified on Android 10 and 14. Not for Google Play (adb install only).
        targetSdk = 28
        versionCode = 2
        versionName = "1.1"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // The command receiver is protected by android.permission.DUMP on purpose (ADB shell only).
    lint { disable += listOf("ProtectedPermissions", "ExpiredTargetSdkVersion", "OldTargetApi") }
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}
