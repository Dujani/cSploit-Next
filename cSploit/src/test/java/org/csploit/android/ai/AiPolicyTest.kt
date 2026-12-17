package org.csploit.android.ai

import org.junit.Test

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse

class AiPolicyTest {
    @Test
    fun readOnlyAlwaysAllowed() {
        assertEquals(AiPolicy.Decision.ALLOW, AiPolicy.decide(
                "query_devices", AiPolicy.MODE_READ_ONLY, true, false))
    }

    @Test
    fun actionDeniedInReadOnly() {
        assertEquals(AiPolicy.Decision.DENY, AiPolicy.decide(
                "port_scan", AiPolicy.MODE_READ_ONLY, false, true))
    }

    @Test
    fun intrusiveAlwaysAsks() {
        assertEquals(AiPolicy.Decision.ASK, AiPolicy.decide(
                "adb_shell", AiPolicy.MODE_AUTO_MARKED, false, true))
        assertEquals(AiPolicy.Decision.ASK, AiPolicy.decide(
                "open_module", AiPolicy.MODE_AUTO_MARKED, false, true))
    }

    @Test
    fun safeModeForcesAsk() {
        assertEquals(AiPolicy.Decision.ASK, AiPolicy.decide(
                "port_scan", AiPolicy.MODE_AUTO_MARKED, true, true))
    }

    @Test
    fun markedAutoAllowed() {
        assertEquals(AiPolicy.Decision.ALLOW, AiPolicy.decide(
                "port_scan", AiPolicy.MODE_AUTO_MARKED, false, true))
    }

    @Test
    fun structuredActionParsedAndUnknownIgnored() {
        val text = "```csploit-action {\"tool\":\"query_devices\"," +
                "\"arguments\":{}}``` " +
                "```csploit-action {\"tool\":\"inventada\"," +
                "\"arguments\":{}}```"
        assertEquals(1, AiActionParser.parse(text).size)
        assertEquals("query_devices",
                AiActionParser.parse(text).get(0).tool)
    }

    @Test
    fun providerUrlNormalized() {
        assertEquals("https://api.openai.com/v1",
                AiProvider.normalizeBaseUrl("https://api.openai.com/v1/"))
        assertEquals("", AiProvider.normalizeBaseUrl("api.openai.com"))
    }

    @Test
    fun catalogContainsUserPages() {
        var huggingFace = false
        var civitai = false
        for (entry in AiModelCatalog.ENTRIES) {
            if (entry.url.contains("huggingface.co"))
                huggingFace = true
            if (entry.url.contains("civitai.com"))
                civitai = true
        }
        assertTrue(huggingFace)
        assertTrue(civitai)
        assertTrue(AiModelCatalog.estimatedRamBytes(1000000000L) > 1000000000L)
    }

    @Test
    fun downloadableModelsAreCompatibleGguf() {
        assertTrue(AiModelCatalog.DOWNLOADS.size >= 4)
        var hasQ4 = false
        var hasQ5 = false
        var hasHuggingFace = false
        for (model in AiModelCatalog.DOWNLOADS) {
            assertTrue(model.name,
                    AiModelCatalog.isCompatibleDownload(model))
            assertTrue(model.name,
                    model.name.lowercase(java.util.Locale.ROOT)
                            .contains("instruct"))
            assertTrue(model.name, model.sizeBytes > 100000000L)
            assertTrue(model.name, model.sizeBytes < 3000000000L)
            assertTrue(model.label().contains(
                    AiModelCatalog.formatSize(model.sizeBytes)))
            hasQ4 = hasQ4 or model.quantization!!.startsWith("Q4")
            hasQ5 = hasQ5 or model.quantization!!.startsWith("Q5")
            hasHuggingFace = hasHuggingFace or (model.url!!.contains("huggingface.co/") &&
                    model.url!!.contains("/resolve/main/"))
        }
        assertTrue(hasQ4)
        assertTrue(hasQ5)
        assertTrue(hasHuggingFace)
        assertFalse(AiModelCatalog.isCompatibleDownload(null))
    }

    @Test
    fun catalogPagesIncludeDownloadPlatforms() {
        var ollama = false
        for (entry in AiModelCatalog.ENTRIES) {
            if (entry.url.contains("ollama.com"))
                ollama = true
        }
        assertTrue(ollama)
    }
}
