package org.csploit.android.ai;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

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
}
