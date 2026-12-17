package org.csploit.android.update

import junit.framework.TestCase

import java.util.HashMap
import java.util.HashSet
import java.util.Map
import java.util.Set

/**
 * Comparación de versiones y compatibilidad entre componentes
 * (apk/core/ruby/msf) del manifiesto de release firmado.
 */
class CompatibilityCheckerTest : TestCase() {

  companion object {
    private const val SHA =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  private fun manifest(body: String): ReleaseManifest {
    val manifest = ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\n" + body)
    assertNotNull(manifest)
    return manifest!!
  }

  private fun component(id: String, version: String, extra: String?): String {
    return id + ".version=" + version + "\n"
            + id + ".url=https://github.com/Dujani/cSploit-Next/releases/download/v"
            + version + "/" + id + ".tar.xz\n"
            + id + ".sha256=" + SHA + "\n"
            + id + ".size=1024\n"
            + (if (extra == null) "" else extra)
  }

  @Suppress("UNCHECKED_CAST")
  private fun current(apk: String, core: String,
                                      ruby: String?, msf: String?): Map<String, String> {
    // Como en Java: el mapa puede llevar valores null (no instalado).
    val map = HashMap<String, String?>()
    map.put("apk", apk)
    map.put("core", core)
    map.put("ruby", ruby)
    map.put("msf", msf)
    return map as Map<String, String>
  }

  private fun allEnabled(): Set<String> {
    val enabled: Set<String> = HashSet<String>()
    enabled.add("apk")
    enabled.add("core")
    enabled.add("ruby")
    enabled.add("msf")
    return enabled
  }

  private fun decision(
          decisions: List<CompatibilityChecker.Decision>, id: String): CompatibilityChecker.Decision {
    for (decision in decisions)
      if (decision.componentId.equals(id))
        return decision
    fail("sin decisión para " + id)
    // Inalcanzable: fail() ya lanza AssertionError, como en Java
    // el return null posterior nunca se ejecutaba.
    throw AssertionError("sin decisión para " + id)
  }

  fun testVersionCompare() {
    assertTrue(VersionCompare.compare("1.2.3", "1.2.2") > 0)
    assertTrue(VersionCompare.compare("v2.0.0", "1.9.9") > 0)
    assertEquals(0, VersionCompare.compare("3.4", "3.4.0"))
    assertTrue(VersionCompare.compare("4.0.1", "3.4.9") > 0)
    assertTrue(VersionCompare.compare("1.0.0-beta", "1.0.0") < 0)
    assertFalse(VersionCompare.isValid("no-es-version"))
    assertFalse(VersionCompare.isValid(null))
    assertTrue(VersionCompare.isNewer("3.4.1", "3.3.8"))
    assertFalse(VersionCompare.isNewer("3.3.8", "3.4.1"))
  }

  fun testConstraints() {
    assertTrue(VersionCompare.satisfies("3.4.1", ">=3.3,<4.0"))
    assertFalse(VersionCompare.satisfies("4.0.1", ">=3.3,<4.0"))
    assertTrue(VersionCompare.satisfies("3.3.8", "3.3.x"))
    assertFalse(VersionCompare.satisfies("3.4.1", "3.3.x"))
    assertTrue(VersionCompare.satisfies("6.4.0", ">=6.4"))
    assertFalse(VersionCompare.satisfies("basura", ">=6.4"))
    assertFalse(VersionCompare.satisfies("6.4.0", ">=basura"))
    assertTrue(VersionCompare.satisfies("6.4.0", null))
  }

  fun testCompatibleRubyUpdateOffered() {
    val manifest = manifest(
            component("ruby", "3.4.1", "ruby.compatible_msf=>=6.4\n")
                    + component("msf", "6.4.0",
                            "msf.requires.ruby=>=3.3,<4.0\n"))
    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.3.8", "6.4.0"),
                    manifest, allEnabled())
    assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
            decision(decisions, "ruby").status)
    assertEquals(CompatibilityChecker.Status.UP_TO_DATE,
            decision(decisions, "msf").status)
  }

  fun testRuby4IncompatibleWithPackagedMsf() {
    // Ruby 4.x ofrecido pero el MSF instalado exige <4.0 a través
    // de la restricción declarada en el propio ruby.
    val manifest = manifest(
            component("ruby", "4.0.1", "ruby.compatible_msf=>=7.0\n")
                    + component("msf", "6.4.0",
                            "msf.requires.ruby=>=3.3,<4.0\n"))
    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.3.8", "6.4.0"),
                    manifest, allEnabled())
    val ruby = decision(decisions, "ruby")
    assertEquals(CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
            ruby.status)
    assertNotNull(ruby.reason)
    assertTrue(CompatibilityChecker.compatible(decisions).isEmpty())
  }

  fun testLatestIncompatibleAnnouncedNotOffered() {
    val manifest = manifest(
            component("ruby", "3.4.1",
                    "ruby.compatible_msf=>=6.4\n"
                            + "ruby.latest_version=4.0.1\n"
                            + "ruby.latest_compatible=false\n"
                            + "ruby.latest_reason=Ruby 4.x aún no compatible\n"))
    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.4.1", "6.4.0"),
                    manifest, allEnabled())
    val ruby = decision(decisions, "ruby")
    assertEquals(CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
            ruby.status)
    assertEquals("4.0.1", ruby.offeredVersion)
    assertTrue(CompatibilityChecker.compatible(decisions).isEmpty())
  }

  fun testChainUpdateEvaluatedTogether() {
    // MSF nuevo exige ruby nuevo y ruby nuevo viene en el mismo
    // manifiesto: ambos compatibles en conjunto.
    val manifest = manifest(
            component("ruby", "4.0.1", "ruby.compatible_msf=>=7.0\n")
                    + component("msf", "7.0.0",
                            "msf.requires.ruby=>=4.0,<5.0\n"))
    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.3.8", "6.4.0"),
                    manifest, allEnabled())
    assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
            decision(decisions, "ruby").status)
    assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
            decision(decisions, "msf").status)
  }

  fun testDisabledComponentNotOffered() {
    val manifest = manifest(component("core", "2.0.0", null))
    val enabled = allEnabled()
    enabled.remove("core")
    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", null, null),
                    manifest, enabled)
    assertEquals(CompatibilityChecker.Status.DISABLED,
            decision(decisions, "core").status)
  }

  fun testInvalidManifestRejected() {
    assertNull(ReleaseManifest.parseSigned("otra-cosa\ncore.version=1.0.0\n"))
    assertNull(ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\ncore.version=basura\n"))
    assertNull(ReleaseManifest.parseAndVerify(ByteArray(0)))
  }
}
