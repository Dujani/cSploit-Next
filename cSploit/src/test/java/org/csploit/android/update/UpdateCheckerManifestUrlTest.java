package org.csploit.android.update;

import static org.junit.Assert.assertEquals;

import org.csploit.android.services.UpdateChecker;
import org.junit.Test;

public class UpdateCheckerManifestUrlTest {

    @Test
    public void legacyWrongDefaultMigratesToSignedManifest() {
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl(
                        "https://github.com/Dujani/cSploit-Next/releases"
                                + "/latest/download/release-manifest.txt"));
    }

    @Test
    public void emptyStoredUsesDefault() {
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl(null));
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl("  "));
    }

    @Test
    public void customUrlIsRespected() {
        String custom = "https://github.com/Dujani/android.native"
                + "/releases/download/core-v9/release-manifest.txt";
        assertEquals(custom, UpdateChecker.resolveManifestUrl(custom));
    }
}
