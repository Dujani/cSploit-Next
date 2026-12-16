package org.csploit.android.update;

import junit.framework.TestCase;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Comparación de versiones y compatibilidad entre componentes
 * (apk/core/ruby/msf) del manifiesto de release firmado.
 */
public class CompatibilityCheckerTest extends TestCase {

  private static final String SHA =
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

  private ReleaseManifest manifest(String body) {
    ReleaseManifest manifest = ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\n" + body);
    assertNotNull(manifest);
    return manifest;
  }

  private String component(String id, String version, String extra) {
    return id + ".version=" + version + "\n"
            + id + ".url=https://github.com/Dujani/cSploit-Next/releases/download/v"
            + version + "/" + id + ".tar.xz\n"
            + id + ".sha256=" + SHA + "\n"
            + id + ".size=1024\n"
            + (extra == null ? "" : extra);
  }

  private Map<String, String> current(String apk, String core,
                                      String ruby, String msf) {
    Map<String, String> map = new HashMap<String, String>();
    map.put("apk", apk);
    map.put("core", core);
    map.put("ruby", ruby);
    map.put("msf", msf);
    return map;
  }

  private Set<String> allEnabled() {
    Set<String> enabled = new HashSet<String>();
    enabled.add("apk");
    enabled.add("core");
    enabled.add("ruby");
    enabled.add("msf");
    return enabled;
  }

  private CompatibilityChecker.Decision decision(
          List<CompatibilityChecker.Decision> decisions, String id) {
    for (CompatibilityChecker.Decision decision : decisions)
      if (decision.componentId.equals(id))
        return decision;
    fail("sin decisión para " + id);
    return null;
  }

  public void testVersionCompare() {
    assertTrue(VersionCompare.compare("1.2.3", "1.2.2") > 0);
    assertTrue(VersionCompare.compare("v2.0.0", "1.9.9") > 0);
    assertEquals(0, VersionCompare.compare("3.4", "3.4.0"));
    assertTrue(VersionCompare.compare("4.0.1", "3.4.9") > 0);
    assertTrue(VersionCompare.compare("1.0.0-beta", "1.0.0") < 0);
    assertFalse(VersionCompare.isValid("no-es-version"));
    assertFalse(VersionCompare.isValid(null));
    assertTrue(VersionCompare.isNewer("3.4.1", "3.3.8"));
    assertFalse(VersionCompare.isNewer("3.3.8", "3.4.1"));
  }

  public void testConstraints() {
    assertTrue(VersionCompare.satisfies("3.4.1", ">=3.3,<4.0"));
    assertFalse(VersionCompare.satisfies("4.0.1", ">=3.3,<4.0"));
    assertTrue(VersionCompare.satisfies("3.3.8", "3.3.x"));
    assertFalse(VersionCompare.satisfies("3.4.1", "3.3.x"));
    assertTrue(VersionCompare.satisfies("6.4.0", ">=6.4"));
    assertFalse(VersionCompare.satisfies("basura", ">=6.4"));
    assertFalse(VersionCompare.satisfies("6.4.0", ">=basura"));
    assertTrue(VersionCompare.satisfies("6.4.0", null));
  }

  public void testCompatibleRubyUpdateOffered() {
    ReleaseManifest manifest = manifest(
            component("ruby", "3.4.1", "ruby.compatible_msf=>=6.4\n")
                    + component("msf", "6.4.0",
                            "msf.requires.ruby=>=3.3,<4.0\n"));
    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.3.8", "6.4.0"),
                    manifest, allEnabled());
    assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
            decision(decisions, "ruby").status);
    assertEquals(CompatibilityChecker.Status.UP_TO_DATE,
            decision(decisions, "msf").status);
  }

  public void testRuby4IncompatibleWithPackagedMsf() {
    // Ruby 4.x ofrecido pero el MSF instalado exige <4.0 a través
    // de la restricción declarada en el propio ruby.
    ReleaseManifest manifest = manifest(
            component("ruby", "4.0.1", "ruby.compatible_msf=>=7.0\n")
                    + component("msf", "6.4.0",
                            "msf.requires.ruby=>=3.3,<4.0\n"));
    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.3.8", "6.4.0"),
                    manifest, allEnabled());
    CompatibilityChecker.Decision ruby = decision(decisions, "ruby");
    assertEquals(CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
            ruby.status);
    assertNotNull(ruby.reason);
    assertTrue(CompatibilityChecker.compatible(decisions).isEmpty());
  }

  public void testLatestIncompatibleAnnouncedNotOffered() {
    ReleaseManifest manifest = manifest(
            component("ruby", "3.4.1",
                    "ruby.compatible_msf=>=6.4\n"
                            + "ruby.latest_version=4.0.1\n"
                            + "ruby.latest_compatible=false\n"
                            + "ruby.latest_reason=Ruby 4.x aún no compatible\n"));
    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.4.1", "6.4.0"),
                    manifest, allEnabled());
    CompatibilityChecker.Decision ruby = decision(decisions, "ruby");
    assertEquals(CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
            ruby.status);
    assertEquals("4.0.1", ruby.offeredVersion);
    assertTrue(CompatibilityChecker.compatible(decisions).isEmpty());
  }

  public void testChainUpdateEvaluatedTogether() {
    // MSF nuevo exige ruby nuevo y ruby nuevo viene en el mismo
    // manifiesto: ambos compatibles en conjunto.
    ReleaseManifest manifest = manifest(
            component("ruby", "4.0.1", "ruby.compatible_msf=>=7.0\n")
                    + component("msf", "7.0.0",
                            "msf.requires.ruby=>=4.0,<5.0\n"));
    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", "3.3.8", "6.4.0"),
                    manifest, allEnabled());
    assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
            decision(decisions, "ruby").status);
    assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
            decision(decisions, "msf").status);
  }

  public void testDisabledComponentNotOffered() {
    ReleaseManifest manifest = manifest(component("core", "2.0.0", null));
    Set<String> enabled = allEnabled();
    enabled.remove("core");
    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(
                    current("1.0.0", "1.0.0", null, null),
                    manifest, enabled);
    assertEquals(CompatibilityChecker.Status.DISABLED,
            decision(decisions, "core").status);
  }

  public void testInvalidManifestRejected() {
    assertNull(ReleaseManifest.parseSigned("otra-cosa\ncore.version=1.0.0\n"));
    assertNull(ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\ncore.version=basura\n"));
    assertNull(ReleaseManifest.parseAndVerify(new byte[0]));
  }
}
