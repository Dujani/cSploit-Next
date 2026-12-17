package org.csploit.android.ai;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertFalse;

public class AiPolicyTest {
    @Test
    public void readOnlyAlwaysAllowed() {
        assertEquals(AiPolicy.Decision.ALLOW, AiPolicy.decide(
                "query_devices", AiPolicy.MODE_READ_ONLY, true, false));
    }

    @Test
    public void actionDeniedInReadOnly() {
        assertEquals(AiPolicy.Decision.DENY, AiPolicy.decide(
                "port_scan", AiPolicy.MODE_READ_ONLY, false, true));
    }

    @Test
    public void intrusiveAlwaysAsks() {
        assertEquals(AiPolicy.Decision.ASK, AiPolicy.decide(
                "adb_shell", AiPolicy.MODE_AUTO_MARKED, false, true));
        assertEquals(AiPolicy.Decision.ASK, AiPolicy.decide(
                "open_module", AiPolicy.MODE_AUTO_MARKED, false, true));
    }

    @Test
    public void safeModeForcesAsk() {
        assertEquals(AiPolicy.Decision.ASK, AiPolicy.decide(
                "port_scan", AiPolicy.MODE_AUTO_MARKED, true, true));
    }

    @Test
    public void markedAutoAllowed() {
        assertEquals(AiPolicy.Decision.ALLOW, AiPolicy.decide(
                "port_scan", AiPolicy.MODE_AUTO_MARKED, false, true));
    }

    @Test
    public void structuredActionParsedAndUnknownIgnored() {
        String text = "```csploit-action {\"tool\":\"query_devices\","
                + "\"arguments\":{}}``` "
                + "```csploit-action {\"tool\":\"inventada\","
                + "\"arguments\":{}}```";
        assertEquals(1, AiActionParser.parse(text).size());
        assertEquals("query_devices",
                AiActionParser.parse(text).get(0).tool);
    }

    @Test
    public void providerUrlNormalized() {
        assertEquals("https://api.openai.com/v1",
                AiProvider.normalizeBaseUrl("https://api.openai.com/v1/"));
        assertEquals("", AiProvider.normalizeBaseUrl("api.openai.com"));
    }

    @Test
    public void catalogContainsUserPages() {
        boolean huggingFace = false;
        boolean civitai = false;
        for (AiModelCatalog.Entry entry : AiModelCatalog.ENTRIES) {
            if (entry.url.contains("huggingface.co"))
                huggingFace = true;
            if (entry.url.contains("civitai.com"))
                civitai = true;
        }
        assertTrue(huggingFace);
        assertTrue(civitai);
        assertTrue(AiModelCatalog.estimatedRamBytes(1000000000L) > 1000000000L);
    }

    @Test
    public void downloadableModelsAreCompatibleGguf() {
        assertTrue(AiModelCatalog.DOWNLOADS.length >= 4);
        boolean hasQ4 = false;
        boolean hasQ5 = false;
        boolean hasHuggingFace = false;
        for (AiModelCatalog.DownloadableModel model
                : AiModelCatalog.DOWNLOADS) {
            assertTrue(model.name,
                    AiModelCatalog.isCompatibleDownload(model));
            assertTrue(model.name,
                    model.name.toLowerCase(java.util.Locale.ROOT)
                            .contains("instruct"));
            assertTrue(model.name, model.sizeBytes > 100000000L);
            assertTrue(model.name, model.sizeBytes < 3000000000L);
            assertTrue(model.label().contains(
                    AiModelCatalog.formatSize(model.sizeBytes)));
            hasQ4 |= model.quantization.startsWith("Q4");
            hasQ5 |= model.quantization.startsWith("Q5");
            hasHuggingFace |= model.url.contains("huggingface.co/")
                    && model.url.contains("/resolve/main/");
        }
        assertTrue(hasQ4);
        assertTrue(hasQ5);
        assertTrue(hasHuggingFace);
        assertFalse(AiModelCatalog.isCompatibleDownload(null));
    }

    @Test
    public void catalogPagesIncludeDownloadPlatforms() {
        boolean ollama = false;
        for (AiModelCatalog.Entry entry : AiModelCatalog.ENTRIES) {
            if (entry.url.contains("ollama.com"))
                ollama = true;
        }
        assertTrue(ollama);
    }
}
