# R8 Full Mode + Obfuscation configuration for AetherST Android
-optimizationpasses 5
-allowaccessmodification
-repackageclasses 'a'

# Keep native methods and JNI bridge classes untouched
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}
-keep class io.github.immaghzbad.aetherst.core.HevTun2SocksNative { *; }
-keep class io.github.immaghzbad.aetherst.core.CloakNative { *; }

# Respect @Keep annotations (Application, JNI bridges, reflection APIs)
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers class * {
    @androidx.annotation.Keep *;
}

# Keep Psiphon AAR classes and reflection-invoked tunnel interfaces
-keep class ca.psiphon.** { *; }
-dontwarn ca.psiphon.**

# Keep WebView @JavascriptInterface bridges (ProtonBridge, FirefoxBridge)
-keepattributes JavascriptInterface
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
-dontwarn androidx.webkit.**

# Kotlinx Serialization & metadata attributes required under R8 Full Mode
-keepattributes RuntimeVisibleAnnotations,RuntimeVisibleParameterAnnotations,Signature,InnerClasses,EnclosingMethod,*Annotation*
-keep,allowobfuscation,includedescriptorclasses @kotlinx.serialization.Serializable class * { *; }
-keepclassmembers,allowobfuscation class * {
    @kotlinx.serialization.Serializable <fields>;
}
-keepclassmembers class * {
    *** Companion;
}
-keepclasseswithmembers,allowobfuscation class * {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,allowobfuscation class **$$serializer { *; }
-keepclassmembers class **$$serializer {
    public static final ** INSTANCE;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep class kotlinx.serialization.json.Json { *; }

# Keep Android manifest components cleanly (allow body/helper optimization)
-keep public class * extends android.app.Application {
    <init>();
    void onCreate();
}
-keep public class * extends android.app.Activity {
    <init>();
}
-keep public class * extends android.app.Service {
    <init>();
}
-keep public class * extends android.content.BroadcastReceiver {
    <init>();
}
-keep public class * extends android.appwidget.AppWidgetProvider {
    <init>();
}
-keep public class * extends android.service.quicksettings.TileService {
    <init>();
}

# General networking and runtime stability
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn okhttp3.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn sun.misc.Unsafe
-dontwarn kotlin.reflect.**
