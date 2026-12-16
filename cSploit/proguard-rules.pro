# JNI entry points and native callbacks must keep their names.
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class org.csploit.android.core.Client { *; }
-keep class org.csploit.android.events.** { *; }
# Reflection / serialization users.
-keep class org.msgpack.** { *; }
-keep class org.acra.** { *; }
-dontwarn org.msgpack.**
-dontwarn ch.acra.**
