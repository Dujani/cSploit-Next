package org.csploit.android.net.datasource

import org.csploit.android.core.Logger
import org.csploit.android.net.RemoteReader
import org.csploit.android.net.reference.Link
import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * set a reference summary from HTTP title
 */
internal class Generic {
    open class Receiver(private val link: Link) : RemoteReader.Receiver {

        override fun onContentFetched(content: ByteArray) {
            val html = String(content)
            val matcher: Matcher = TITLE.matcher(html)

            if (!matcher.find())
                return

            link.setName(String(matcher.group(1)!!.toCharArray()))
        }

        override fun onError(description: ByteArray) {
            Logger.warning(String.format("%s: %s", link.getUrl(), String(description)))
        }

        companion object {
            private val TITLE: Pattern =
                Pattern.compile("<title>(.*?)</title>", Pattern.DOTALL or Pattern.MULTILINE)
        }
    }
}
