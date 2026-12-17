package org.csploit.android.ai;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Ajustes de IA. Las claves API se cifran con AES-GCM y una clave
 * del Android Keystore: nunca van en claro en preferencias, repo,
 * logs ni informes.
 */
public final class AiSettings {
    private static final String PREFS = "AI_SETTINGS_V1";
    private static final String KEY_ALIAS = "csploit_ai_api_keys";

    private final SharedPreferences prefs;

    public AiSettings(Context context) {
        prefs = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public AiProvider provider() {
        return AiProvider.fromName(prefs.getString("provider", null));
    }

    public void setProvider(AiProvider provider) {
        prefs.edit().putString("provider", provider.name()).apply();
    }

    public String baseUrl(AiProvider provider) {
        String value = prefs.getString("base_" + provider.name(), null);
        return value == null || value.isEmpty()
                ? provider.defaultBaseUrl : value;
    }

    public void setBaseUrl(AiProvider provider, String url) {
        prefs.edit().putString("base_" + provider.name(),
                AiProvider.normalizeBaseUrl(url)).apply();
    }

    public String model(AiProvider provider) {
        String value = prefs.getString("model_" + provider.name(), null);
        return value == null || value.isEmpty()
                ? provider.defaultModel : value;
    }

    public void setModel(AiProvider provider, String model) {
        prefs.edit().putString("model_" + provider.name(),
                model == null ? "" : model.trim()).apply();
    }

    public int permissionMode() {
        return prefs.getInt("permission_mode", AiPolicy.MODE_ASK);
    }

    public void setPermissionMode(int mode) {
        prefs.edit().putInt("permission_mode", mode).apply();
    }

    public boolean cloudConsent() {
        return prefs.getBoolean("cloud_consent", false);
    }

    public void setCloudConsent(boolean consent) {
        prefs.edit().putBoolean("cloud_consent", consent).apply();
    }

    public boolean autoMarked(String tool) {
        return prefs.getBoolean("auto_" + tool, false);
    }

    public void setAutoMarked(String tool, boolean marked) {
        prefs.edit().putBoolean("auto_" + tool, marked).apply();
    }

    public float temperature() {
        return Math.max(0f, Math.min(1f,
                prefs.getFloat("temperature", 0.7f)));
    }

    public void setTemperature(float temperature) {
        prefs.edit().putFloat("temperature",
                Math.max(0f, Math.min(1f, temperature))).apply();
    }

    public int contextTokens() {
        int value = prefs.getInt("context_tokens", 4096);
        return value == 2048 || value == 4096 || value == 8192
                || value == 16384 ? value : 4096;
    }

    public void setContextTokens(int tokens) {
        prefs.edit().putInt("context_tokens", tokens).apply();
    }

    public boolean offlineMode() {
        return prefs.getBoolean("offline_mode", false);
    }

    public void setOfflineMode(boolean offline) {
        prefs.edit().putBoolean("offline_mode", offline).apply();
    }

    public String localModelPath() {
        return prefs.getString("local_model_path", "");
    }

    public void setLocalModelPath(String path) {
        prefs.edit().putString("local_model_path", path == null ? "" : path)
                .apply();
    }

    public boolean hasApiKey(AiProvider provider) {
        return prefs.contains("key_" + provider.name());
    }

    public void setApiKey(AiProvider provider, String apiKey) throws Exception {
        if (apiKey == null || apiKey.trim().isEmpty()) {
            clearApiKey(provider);
            return;
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey());
        byte[] encrypted = cipher.doFinal(
                apiKey.trim().getBytes(StandardCharsets.UTF_8));
        String stored = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP)
                + ":" + Base64.encodeToString(encrypted, Base64.NO_WRAP);
        prefs.edit().putString("key_" + provider.name(), stored).apply();
    }

    public String apiKey(AiProvider provider) {
        String stored = prefs.getString("key_" + provider.name(), null);
        if (stored == null)
            return "";
        try {
            String[] parts = stored.split(":", 2);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey(),
                    new GCMParameterSpec(128,
                            Base64.decode(parts[0], Base64.NO_WRAP)));
            return new String(cipher.doFinal(
                    Base64.decode(parts[1], Base64.NO_WRAP)),
                    StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    public void clearApiKey(AiProvider provider) {
        prefs.edit().remove("key_" + provider.name()).apply();
    }

    private SecretKey secretKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        if (keyStore.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) keyStore.getEntry(KEY_ALIAS, null))
                    .getSecretKey();
        }
        KeyGenerator generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build());
        return generator.generateKey();
    }
}
