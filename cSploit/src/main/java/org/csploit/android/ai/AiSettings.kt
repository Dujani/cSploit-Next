package org.csploit.android.ai

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Ajustes de IA. Las claves API se cifran con AES-GCM y una clave
 * del Android Keystore: nunca van en claro en preferencias, repo,
 * logs ni informes.
 */
class AiSettings(context: Context) {

    private val prefs: SharedPreferences = context.getApplicationContext()
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun provider(): AiProvider {
        return AiProvider.fromName(prefs.getString("provider", null))
    }

    fun setProvider(provider: AiProvider) {
        prefs.edit().putString("provider", provider.name).apply()
    }

    fun baseUrl(provider: AiProvider): String {
        val value = prefs.getString("base_" + provider.name, null)
        return if (value == null || value.isEmpty())
            provider.defaultBaseUrl else value
    }

    fun setBaseUrl(provider: AiProvider, url: String?) {
        prefs.edit().putString(
            "base_" + provider.name,
            AiProvider.normalizeBaseUrl(url)
        ).apply()
    }

    fun model(provider: AiProvider): String {
        val value = prefs.getString("model_" + provider.name, null)
        return if (value == null || value.isEmpty())
            provider.defaultModel else value
    }

    fun setModel(provider: AiProvider, model: String?) {
        prefs.edit().putString(
            "model_" + provider.name,
            model?.trim() ?: ""
        ).apply()
    }

    fun permissionMode(): Int {
        return prefs.getInt("permission_mode", AiPolicy.MODE_ASK)
    }

    fun setPermissionMode(mode: Int) {
        prefs.edit().putInt("permission_mode", mode).apply()
    }

    fun cloudConsent(): Boolean {
        return prefs.getBoolean("cloud_consent", false)
    }

    fun setCloudConsent(consent: Boolean) {
        prefs.edit().putBoolean("cloud_consent", consent).apply()
    }

    fun autoMarked(tool: String?): Boolean {
        return prefs.getBoolean("auto_" + tool, false)
    }

    fun setAutoMarked(tool: String?, marked: Boolean) {
        prefs.edit().putBoolean("auto_" + tool, marked).apply()
    }

    fun temperature(): Float {
        return Math.max(
            0f, Math.min(
                1f,
                prefs.getFloat("temperature", 0.7f)
            )
        )
    }

    fun setTemperature(temperature: Float) {
        prefs.edit().putFloat(
            "temperature",
            Math.max(0f, Math.min(1f, temperature))
        ).apply()
    }

    fun contextTokens(): Int {
        val value = prefs.getInt("context_tokens", 4096)
        return if (value == 2048 || value == 4096 || value == 8192 ||
            value == 16384
        ) value else 4096
    }

    fun setContextTokens(tokens: Int) {
        prefs.edit().putInt("context_tokens", tokens).apply()
    }

    fun offlineMode(): Boolean {
        return prefs.getBoolean("offline_mode", false)
    }

    fun setOfflineMode(offline: Boolean) {
        prefs.edit().putBoolean("offline_mode", offline).apply()
    }

    fun localModelPath(): String? {
        return prefs.getString("local_model_path", "")
    }

    fun setLocalModelPath(path: String?) {
        prefs.edit().putString("local_model_path", path ?: "")
            .apply()
    }

    fun hasApiKey(provider: AiProvider): Boolean {
        return prefs.contains("key_" + provider.name)
    }

    @Throws(Exception::class)
    fun setApiKey(provider: AiProvider, apiKey: String?) {
        if (apiKey == null || apiKey.trim().isEmpty()) {
            clearApiKey(provider)
            return
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val encrypted = cipher.doFinal(
            apiKey.trim().toByteArray(StandardCharsets.UTF_8)
        )
        val stored = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) +
                ":" + Base64.encodeToString(encrypted, Base64.NO_WRAP)
        prefs.edit().putString("key_" + provider.name, stored).apply()
    }

    fun apiKey(provider: AiProvider): String {
        val stored = prefs.getString("key_" + provider.name, null)
            ?: return ""
        try {
            val parts = stored.split(":".toRegex(), 2).toTypedArray()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE, secretKey(),
                GCMParameterSpec(
                    128,
                    Base64.decode(parts[0], Base64.NO_WRAP)
                )
            )
            return String(
                cipher.doFinal(
                    Base64.decode(parts[1], Base64.NO_WRAP)
                ),
                StandardCharsets.UTF_8
            )
        } catch (e: Exception) {
            return ""
        }
    }

    fun clearApiKey(provider: AiProvider) {
        prefs.edit().remove("key_" + provider.name).apply()
    }

    @Throws(Exception::class)
    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        if (keyStore.containsAlias(KEY_ALIAS)) {
            return (keyStore.getEntry(KEY_ALIAS, null) as KeyStore.SecretKeyEntry)
                .getSecretKey()
        }
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"
        )
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private const val PREFS = "AI_SETTINGS_V1"
        private const val KEY_ALIAS = "csploit_ai_api_keys"
    }
}
