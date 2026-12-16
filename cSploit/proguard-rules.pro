# JNI entry points and native callbacks must keep their names.
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class org.csploit.android.core.Client { *; }
-keep class org.csploit.android.events.** { *; }
# Reflection / serialization users.
-keep class org.msgpack.** { *; }
-dontwarn org.msgpack.**

# Shizuku UserService: Shizuku instancia la clase por nombre en su
# proceso y el AIDL viaja por binder; sin keep, R8 rompe el enlace.
-keep class org.csploit.android.core.ShizukuShellService { *; }
-keep class org.csploit.android.core.IShizukuShellService { *; }
-keep class org.csploit.android.core.IShizukuShellService$* { *; }
-dontwarn rikka.shizuku.**
