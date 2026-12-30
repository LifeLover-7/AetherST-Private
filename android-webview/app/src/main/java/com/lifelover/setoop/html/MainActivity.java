package com.lifelover.setoop.html;

import android.app.Activity;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private WebView gameView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        enterImmersiveMode();

        gameView = new WebView(this);
        gameView.setBackgroundColor(Color.rgb(11, 8, 6));
        gameView.setOverScrollMode(View.OVER_SCROLL_NEVER);
        gameView.setVerticalScrollBarEnabled(false);
        gameView.setHorizontalScrollBarEnabled(false);
        // The game is controlled by taps/swipes, not browser text selection or context menus.
        gameView.setOnLongClickListener(view -> true);
        gameView.setWebChromeClient(new WebChromeClient());
        gameView.setOnApplyWindowInsetsListener((view, insets) -> {
            // Keep the playfield and menu inside the status/navigation bars and display cutout.
            view.setPadding(
                    insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        WebSettings settings = gameView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(false);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setMediaPlaybackRequiresUserGesture(true);
        settings.setTextZoom(100);

        gameView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !"file".equals(request.getUrl().getScheme());
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                String path = uri.getPath();
                if ("setoop.local".equals(uri.getHost()) && path != null
                        && path.startsWith("/assets/") && !path.contains("..")) {
                    try {
                        return new WebResourceResponse(
                                "image/png", null, getAssets().open(path.substring(1)));
                    } catch (IOException ignored) {
                        // Fall through to the normal WebView response when an optional asset is absent.
                    }
                }
                return super.shouldInterceptRequest(view, request);
            }
        });

        setContentView(gameView);
        loadBundledGame();
    }

    private void loadBundledGame() {
        try (InputStream input = getAssets().open("index.html");
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = input.read(buffer)) != -1) {
                output.write(buffer, 0, count);
            }
            String html = output.toString(StandardCharsets.UTF_8.name());
            // A stable HTTPS-style origin lets WebView DOM storage work offline, unlike file:// origins.
            gameView.loadDataWithBaseURL(
                    "https://setoop.local/", html, "text/html", "UTF-8", null);
        } catch (IOException error) {
            gameView.loadDataWithBaseURL(
                    "https://setoop.local/", "<meta charset=utf-8><p>بازی بارگذاری نشد. لطفاً برنامه را دوباره نصب کنید.</p>",
                    "text/html", "UTF-8", null);
        }
    }

    @SuppressWarnings("deprecation")
    private void enterImmersiveMode() {
        // Draw a background edge-to-edge while leaving system bars visible; WebView padding
        // above applies their insets (including cutouts) to the actual game viewport.
        getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                        | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
    }

    private void sendEscapeToGame() {
        if (gameView == null) {
            finish();
            return;
        }
        gameView.evaluateJavascript(
                "window.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));",
                null);
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        sendEscapeToGame();
    }

    @Override
    protected void onDestroy() {
        if (gameView != null) {
            gameView.stopLoading();
            gameView.destroy();
            gameView = null;
        }
        super.onDestroy();
    }
}
