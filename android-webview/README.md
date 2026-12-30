# Se-Toop HTML Android wrapper

This is a small, offline Android shell around the existing `preview/index.html`. It uses Android's built-in WebView and does not bundle Godot, a game engine, a separate JavaScript runtime, or third-party Android libraries.

The Gradle build copies `../preview/index.html` into the APK at build time, so gameplay and graphics stay in sync with the browser preview. JavaScript and local storage are enabled for the game; external URL navigation and content access are disabled. The Android status/navigation bars remain available, and their insets are applied to the WebView so the canvas and menus fit inside cutouts and system bars. Text selection and long-press browser menus are disabled because the game is touch-controlled. Android's Back key is forwarded as Escape to the game, and vibration permission is included for its haptic setting.

The WebView application ID is `com.lifelover.setoop.html`; the Godot application uses a different ID (`com.lifelover.setoop`). The small WebView APK is therefore a separate app from the full Godot APK. Matching `applicationId` and increasing `versionCode` are not sufficient for an update: Android also requires the APK to be signed by the same private key as the installed app. GitHub-hosted debug builds use runner-generated debug keys, so a debug APK from a later workflow run is not guaranteed to update an earlier downloaded debug APK. The original signing key is required to update that installation; if it is unavailable, uninstall the old WebView app and install a new baseline, then use one persistent private release key for all future updates. Never commit that key to the repository.

The game now includes pre-rendered PNG assets under `preview/assets`: seven playing-surface textures, four unlockable wood-surface variants, a reusable ball sprite, and static classic/metal/paper net layers. The deforming soft net and team-colored net remain dynamic by design. The PNGs are baked into the APK and loaded as canvas images; procedural drawing remains as a fallback while assets load. `ci/render_preview_assets.py` regenerates them (requires Pillow).

## Build

Requires JDK 17, Android SDK platform 35/build tools 35.0.0, and Gradle 8.9:

```sh
gradle --no-daemon :app:assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.
