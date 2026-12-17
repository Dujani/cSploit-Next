package org.csploit.android.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Redacción de secretos del registro persistente. */
public class AppLogTest {

    @Test
    public void redactsKeyValueSecrets() {
        assertEquals("password=[redactado] ok",
                AppLog.redact("password=hunter2 ok"));
        assertEquals("token: [redactado]",
                AppLog.redact("token: abc123"));
        assertEquals("set PASSWORD [redactado]",
                AppLog.redact("set PASSWORD hunter2"));
        assertEquals("clave=[redactado]",
                AppLog.redact("clave=secreta"));
        assertEquals("--password [redactado] -u admin",
                AppLog.redact("--password hunter2 -u admin"));
        assertEquals("--api-key=[redactado]",
                AppLog.redact("--api-key=xyz"));
    }

    @Test
    public void redactsBearerAndUrlCredentials() {
        // Bearer y Authorization redactados: el token no queda.
        assertFalse(AppLog.redact("Authorization: Bearer abc.def")
                .contains("abc.def"));
        assertEquals("https://user:[redactado]@example.com/x",
                AppLog.redact("https://user:hunter2@example.com/x"));
    }

    @Test
    public void redactsAdbPairCodeAndPem() {
        assertEquals("adb pair 192.168.1.5:37123 [redactado]",
                AppLog.redact("adb pair 192.168.1.5:37123 123456"));
        String pem = "-----BEGIN PRIVATE KEY-----\nabc\n"
                + "-----END PRIVATE KEY-----";
        assertEquals("[redactado]", AppLog.redact(pem));
    }

    @Test
    public void keepsNormalTextAndHashes() {
        String line = "nmap -sV 192.168.1.1 · SHA-256 "
                + "0123456789abcdef0123456789abcdef"
                + "0123456789abcdef0123456789abcdef";
        assertEquals(line, AppLog.redact(line));
        assertFalse(AppLog.redact("comando terminado, código 0")
                .contains("[redactado]"));
        assertEquals("clave de firma sin configurar",
                AppLog.redact("clave de firma sin configurar"));
        assertTrue(AppLog.redact(null).isEmpty());
    }
}
