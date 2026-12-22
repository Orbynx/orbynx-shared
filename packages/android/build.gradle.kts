// `cargo android` generates the Kotlin sources and the native libraries. Run it before you build
// this module. The app that includes the module provides the Android Gradle plugin.
plugins {
    id("com.android.library")
}

android {
    namespace = "com.orbynx.noise"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        // Keep this value the same as ANDROID_API in xtask/src/main.rs.
        minSdk = 33
        consumerProguardFiles("consumer-rules.pro")
    }
}

dependencies {
    // The generated Kotlin code calls the native library through JNA.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}
