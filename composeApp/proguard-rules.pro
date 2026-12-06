-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable
-keepattributes RuntimeVisible*Annotation*,AnnotationDefault
-dontoptimize
-dontnote **

# Desktop Entry Point & Compose Resources
-keep public class io.github.immaghzbad.aetherst.MainKt {
    public static void main(java.lang.String[]);
}
-keep class aetherst.composeapp.generated.resources.** { *; }
-keep class org.jetbrains.compose.resources.** { *; }

# Compose Runtime & Skiko Native JNI Bridges (allow unused material icons/components to shrink)
-keep class androidx.compose.runtime.** { *; }
-keepclassmembers,allowobfuscation class * {
    @androidx.compose.runtime.Composable *;
    @androidx.compose.runtime.ReadOnlyComposable *;
}
-keepclasseswithmembers class * {
    native <methods>;
}
-keep class org.jetbrains.skiko.** { *; }
-keep class org.jetbrains.skia.** { *; }
-keep class androidx.lifecycle.** { *; }
-dontwarn androidx.compose.material.icons.**

# Kotlinx Serialization & Coroutines ServiceLoader Hooks
-keep @kotlinx.serialization.Serializable class * { *; }
-keepclassmembers,allowobfuscation class * {
    @kotlinx.serialization.Serializable *;
}
-keepclasseswithmembers class * {
    @kotlinx.serialization.Serializable *;
}
-keepclassmembers class **$$serializer { *; }
-keepclassmembers class * {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep class * implements kotlinx.coroutines.CoroutineExceptionHandler
-keep class * implements kotlinx.coroutines.internal.MainDispatcherFactory
-keepclassmembers class kotlinx.coroutines.internal.MainDispatcherFactory { *; }
-keepclassmembers class * implements kotlinx.coroutines.CoroutineExceptionHandler { *; }
-dontwarn kotlin.reflect.**

# JNA Win32 Interfaces, Callbacks, & Structures
-keep class com.sun.jna.Native { *; }
-keep class com.sun.jna.Callback { *; }
-keep class com.sun.jna.Structure { *; }
-keep class com.sun.jna.ptr.** { *; }
-keep class com.sun.jna.win32.** { *; }
-keep interface * extends com.sun.jna.Library { *; }
-keep interface * extends com.sun.jna.win32.StdCallLibrary { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keep class * implements com.sun.jna.Callback { *; }
-dontwarn com.sun.jna.**

# OkHttp / Okio platform reflection warnings
-dontwarn okio.**
-dontwarn okhttp3.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn javax.annotation.**
-dontwarn dalvik.system.**
-dontwarn com.jetbrains.**
-dontwarn org.codehaus.mojo.animal_sniffer.**
-dontwarn java.lang.invoke.**
