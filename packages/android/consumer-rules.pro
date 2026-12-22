# JNA and the generated bindings find classes, fields, and methods by name.
-keep class com.sun.jna.** { *; }
-keep class uniffi.orbynx_noise.** { *; }
# JNA refers to desktop classes that Android doesn't have.
-dontwarn java.awt.**
