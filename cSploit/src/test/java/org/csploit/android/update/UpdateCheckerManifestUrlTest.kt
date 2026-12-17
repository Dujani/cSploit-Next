package org.csploit.android.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

import org.csploit.android.services.UpdateChecker
import org.junit.Test

class UpdateCheckerManifestUrlTest {

    @Test
    fun legacyWrongDefaultMigratesToSignedManifest() {
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl(
                        "https://github.com/Dujani/cSploit-Next/releases"
                                + "/latest/download/release-manifest.txt"))
    }

    @Test
    fun previousCoreDefaultMigratesToCompleteManifest() {
        // El default core-v2.0.0 persistido se migra al
        // manifiesto completo core-v2.0.1.
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl(
                        "https://github.com/Dujani/android.native"
                                + "/releases/download/core-v2.0.0"
                                + "/release-manifest.txt"))
        assertTrue(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL
                .contains("core-v2.0.1"))
    }

    @Test
    fun emptyStoredUsesDefault() {
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl(null))
        assertEquals(UpdateChecker.DEFAULT_RELEASE_MANIFEST_URL,
                UpdateChecker.resolveManifestUrl("  "))
    }

    @Test
    fun customUrlIsRespected() {
        val custom = "https://github.com/Dujani/android.native"
                + "/releases/download/core-v9/release-manifest.txt"
        assertEquals(custom, UpdateChecker.resolveManifestUrl(custom))
    }
}
