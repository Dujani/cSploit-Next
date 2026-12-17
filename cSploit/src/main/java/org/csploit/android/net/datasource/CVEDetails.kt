package org.csploit.android.net.datasource

import org.csploit.android.core.Logger
import org.csploit.android.net.RemoteReader
import org.csploit.android.net.Target
import org.csploit.android.net.reference.CVE
import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * get CVE info from cvedetails.com
 */
internal class CVEDetails {

    open class Receiver(
        private val exploit: Target.Exploit,
        private val reference: CVE,
        private val receiver: Search.Receiver<Target.Exploit>
    ) : RemoteReader.Receiver {

        private fun parseReference(html: String) {
            var matcher: Matcher = TITLE.matcher(html)

            if (matcher.find()) {
                reference.setSummary(String(matcher.group(1)!!.toCharArray()))
            }

            matcher = DESCRIPTION.matcher(html)

            if (matcher.find()) {
                reference.setDescription(String(matcher.group(1)!!.toCharArray()))
            }

            matcher = CVSSCORE.matcher(html)

            if (matcher.find()) {
                reference.setSeverity(
                    java.lang.Short.parseShort(matcher.group(1)!!.replace(".", ""))
                )
            }
        }

        private fun checkCompatibility(html: String) {
            var matcher: Matcher
            val target: Target?

            if (exploit.isEnabled())
                return

            target = exploit.getParent()

            if (target == null || !target.hasOpenPorts()) {
                return
            }

            for (p in target.getOpenPorts()) {
                val version = p.getVersion() ?: continue

                matcher = Pattern.compile(
                    String.format(VERSION_PATTERN, p.getService()),
                    Pattern.CASE_INSENSITIVE
                ).matcher(html)

                while (matcher.find()) {
                    val foundVersion = matcher.group(2)!!

                    if (foundVersion.length <= version.length) {
                        if (version.startsWith(foundVersion)) {
                            exploit.setEnabled(true)
                            receiver.onFoundItemChanged(exploit)
                            return
                        }
                    } else if (foundVersion.startsWith(version)) {
                        exploit.setEnabled(true)
                        receiver.onFoundItemChanged(exploit)
                        return
                    }
                }
            }
        }

        override fun onContentFetched(content: ByteArray) {
            val html = String(content)

            parseReference(html)
            checkCompatibility(html)
        }

        override fun onError(description: ByteArray) {
            Logger.error(String.format("%s: %s", reference.getUrl(), String(description)))
        }

        companion object {
            private val TITLE: Pattern = Pattern.compile("<title>([^<]+)")
            private val DESCRIPTION: Pattern =
                Pattern.compile("<meta *name=\"description\" *content=\"[^:]+: ([^\"]+)")
            private val CVSSCORE: Pattern =
                Pattern.compile("<meta *name=\"keywords\" *content=\"[^\"]+CVSS *([0-9]+\\.[0-9])")
            private const val VERSION_PATTERN =
                "/version/[0-9]+/(%1\$s-[^ ]+|[^ ]+-%1\$s)-([^ ]+)\\.html"
        }
    }
}
