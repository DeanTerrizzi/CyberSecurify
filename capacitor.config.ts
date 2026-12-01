import type { CapacitorConfig } from '@capacitor/cli';

/**
 * Capacitor wraps the same web build (dist/) into native iOS and Android apps.
 * The desktop app (Electron) is unaffected.
 */
const config: CapacitorConfig = {
  appId: 'io.github.cybersecurify.app',
  appName: 'CyberSecurify',
  webDir: 'dist',
  backgroundColor: '#05110e',
  android: {
    // Debugging the WebView is only allowed in debug builds.
    webContentsDebuggingEnabled: false,
  },
  ios: {
    // Safe areas are handled in CSS (env() / injected --safe-area-inset-* variables).
    contentInset: 'never',
    backgroundColor: '#05110e',
  },
  plugins: {
    SystemBars: {
      insetsHandling: 'css',
      style: 'DARK',
    },
  },
};

export default config;
