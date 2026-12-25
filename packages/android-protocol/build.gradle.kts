// `cargo proto` generates the Java and Kotlin sources. Run it before you build this module. The app
// that includes the module provides the Android Gradle plugin.
plugins {
    id("com.android.library")
}

android {
    namespace = "com.orbynx.protocol"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        minSdk = 33
        consumerProguardFiles("consumer-rules.pro")
    }
}

dependencies {
    // Version 4.x.y belongs to protoc x.y. Keep it the same as PROTOC_VERSION in xtask/src/main.rs.
    api("com.google.protobuf:protobuf-kotlin-lite:4.37.1")
}
