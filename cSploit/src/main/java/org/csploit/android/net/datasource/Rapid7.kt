/*
 * This file is part of the cSploit.
 *
 * Copyleft of Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.net.datasource

import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.RemoteReader
import org.csploit.android.net.Target
import org.csploit.android.net.metasploit.Author
import org.csploit.android.net.metasploit.MsfExploit
import org.csploit.android.net.reference.CVE
import org.csploit.android.net.reference.Link
import org.csploit.android.net.reference.OSVDB
import org.csploit.android.net.reference.Reference
import org.unbescape.html.HtmlEscape
import java.io.UnsupportedEncodingException
import java.net.MalformedURLException
import java.net.URLEncoder
import java.util.ArrayList
import java.util.LinkedList
import java.util.regex.Matcher
import java.util.regex.Pattern

internal class Rapid7 {

    private class ExploitReceiver(
        private val job: RemoteReader.Job,
        private val exploit: MsfExploit,
        private val receiver: Search.Receiver<Target.Exploit>
    ) : RemoteReader.Receiver {

        override fun onContentFetched(content: ByteArray) {

            val result: MsfExploit? = parsePage(String(content))

            if (result == null)
                return

            result.copyTo(exploit)

            receiver.onFoundItemChanged(exploit)

            beginFetchReferences(job, exploit, receiver)
        }

        override fun onError(description: ByteArray) {
            Logger.error(exploit.getId() + ": " + String(description))
        }

        companion object {
            private val SECTION: Pattern = Pattern.compile(
                "<section[^>]*>(.*?)</section>",
                Pattern.MULTILINE or Pattern.DOTALL
            )
            private val TITLE: Pattern = Pattern.compile("<h1>(.+?)</h1>")
            private val PARAGRAPH: Pattern = Pattern.compile(
                "<p>(.+?)</p>",
                Pattern.MULTILINE or Pattern.DOTALL
            )
            private val ITEM: Pattern = Pattern.compile(
                "<li>(.*?)</li>",
                Pattern.MULTILINE or Pattern.DOTALL
            )
            private val LINK: Pattern =
                Pattern.compile("<a +href=['\"]([^\"]+?)['\"][^>]*>([^<]+)</a>")

            private fun getTitle(section: String): String? {
                val matcher: Matcher = TITLE.matcher(section)

                if (!matcher.find())
                    return null
                return String(matcher.group(1)!!.toCharArray())
            }

            private fun getParagraph(section: String): String? {
                val matcher: Matcher = PARAGRAPH.matcher(section)

                if (!matcher.find())
                    return null
                return HtmlEscape.unescapeHtml(matcher.group(1))
                    .replace("(?s)[\\r\\n\\s]+".toRegex(), " ")
            }

            private fun getItems(section: String): ArrayList<String> {
                val matcher: Matcher = ITEM.matcher(section)
                val list = ArrayList<String>()

                while (matcher.find()) {
                    list.add(String(matcher.group(1)!!.toCharArray()))
                }

                return list
            }

            private fun getReferences(section: String): MutableCollection<Reference> {
                val matcher: Matcher = LINK.matcher(section)
                val list = LinkedList<Reference>()

                while (matcher.find()) {
                    val link = matcher.group(1)!!
                    val label = matcher.group(2)!!
                    val ref: Reference

                    if (label.startsWith("CVE-")) {
                        ref = CVE(String(label.substring(4).toCharArray()))
                    } else if (label.startsWith("OSVDB-")) {
                        ref = OSVDB(Integer.parseInt(label.substring(6)))
                    } else {
                        ref = Link(
                            String(label.toCharArray()),
                            String(link.toCharArray())
                        )
                    }

                    list.add(ref)
                }

                return list
            }

            private fun getAuthors(section: String): MutableCollection<Author> {
                val matcher: Matcher = ITEM.matcher(section)
                val list = LinkedList<Author>()

                while (matcher.find()) {
                    list.add(
                        Author.fromString(
                            HtmlEscape.unescapeHtml(matcher.group(1))
                        )
                    )
                }

                return list
            }

            private fun getRanking(section: String): MsfExploit.Ranking? {
                val matcher: Matcher = LINK.matcher(section)

                if (!matcher.find())
                    return null

                return MsfExploit.Ranking.valueOf(matcher.group(2)!!)
            }

            fun parsePage(html: String): MsfExploit? {
                var matcher: Matcher
                var name: String?
                var summary: String?
                var description: String?
                var targets: ArrayList<String>?
                var platforms: ArrayList<String>?
                var architectures: ArrayList<String>?
                var authors: MutableCollection<Author>?
                var references: MutableCollection<Reference>?
                var ranking: MsfExploit.Ranking?

                name = null
                summary = null
                description = null
                targets = null
                platforms = null
                architectures = null
                authors = null
                references = null
                ranking = MsfExploit.Ranking.Normal

                matcher = TITLE.matcher(html)

                if (matcher.find()) {
                    summary = String(matcher.group(1)!!.toCharArray())
                }

                matcher = SECTION.matcher(html)

                while (matcher.find()) {
                    val section = matcher.group(1)!!
                    val title = getTitle(section)

                    if (title == null) {
                        if (description == null)
                            description = getParagraph(section)
                        continue
                    }

                    if (title == "Module Name") {
                        name = getParagraph(section)
                    } else if (title == "Authors") {
                        authors = getAuthors(section)
                    } else if (title == "References") {
                        references = getReferences(section)
                    } else if (title == "Targets") {
                        targets = getItems(section)
                    } else if (title == "Platforms") {
                        platforms = getItems(section)
                    } else if (title == "Architectures") {
                        architectures = getItems(section)
                    } else if (title == "Reliability") {
                        ranking = getRanking(section)
                    }
                }

                // name is a required field
                if (name == null)
                    return null

                return MsfExploit(
                    name, summary, description, ranking, targets, authors,
                    platforms, architectures, references
                )
            }

            fun beginFetchReferences(
                job: RemoteReader.Job,
                exploit: Target.Exploit,
                receiver: Search.Receiver<Target.Exploit>
            ) {
                for (ref in exploit.getReferences()) {
                    try {
                        if (ref is CVE) {
                            job.add(
                                ref.getUrl()!!,
                                CVEDetails.Receiver(exploit, ref, receiver)
                            )
                        } else if (ref is Link) {
                            if (!ref.getName()!!.startsWith("http"))
                                continue

                            job.add(
                                ref.getUrl()!!,
                                Generic.Receiver(ref)
                            )
                        }
                    } catch (e: MalformedURLException) {
                        Logger.error("Bad URL: " + ref)
                    } catch (e: IllegalStateException) {
                        Logger.warning(e.message)
                    }
                }
            }
        }
    }

    private class ResultsReceiver : RemoteReader.Receiver {

        private val receiver: Search.Receiver<Target.Exploit>
        private val job: RemoteReader.Job
        private val originalUrl: String?
        private val port: Target.Port?

        private var analyzePagination = true

        constructor(
            job: RemoteReader.Job,
            url: String?,
            port: Target.Port?,
            receiver: Search.Receiver<Target.Exploit>
        ) {
            this.job = job
            this.receiver = receiver
            this.originalUrl = url
            this.port = port
        }

        constructor(
            job: RemoteReader.Job,
            url: String?,
            receiver: Search.Receiver<Target.Exploit>
        ) : this(job, url, null, receiver)

        private fun parsePagination(html: String) {
            val matcher: Matcher = PAGES.matcher(html)
            val pages = ArrayList<Int>()

            while (matcher.find()) {
                val p: Int = Integer.parseInt(matcher.group(1))
                if (pages.contains(p))
                    continue
                pages.add(p)

                try {
                    job.add(originalUrl + "&page=" + p, this)
                } catch (e: MalformedURLException) {
                    Logger.error("Bad URL: " + originalUrl + "&page=" + p)
                } catch (e: IllegalStateException) {
                    Logger.warning(e.message)
                }
            }
        }

        private fun parseSearchResults(html: String) {
            val matcher: Matcher = RESULT.matcher(html)
            var ex: MsfExploit

            while (matcher.find()) {
                ex = MsfExploit(String(matcher.group(1)!!.toCharArray()), port)

                receiver.onItemFound(ex)

                if (ex.isSynced()) {
                    ExploitReceiver.beginFetchReferences(job, ex, receiver)
                    continue
                }

                // not connected to MSF, retrieve exploit info from web

                val r = ExploitReceiver(job, ex, receiver)

                try {
                    job.add(ex.getUrl()!!, r)
                } catch (e: MalformedURLException) {
                    Logger.error("Bad URL: " + ex.getUrl())
                } catch (e: IllegalStateException) {
                    Logger.warning(e.message)
                }
            }

            synchronized(this) {
                if (!analyzePagination) {
                    return
                }
                analyzePagination = false
            }

            parsePagination(html)
        }

        private fun parseExploit(html: String) {
            val exploit: MsfExploit? = ExploitReceiver.parsePage(html)

            if (exploit != null) {
                exploit.setPort(port)

                receiver.onItemFound(exploit)
            }
        }

        override fun onContentFetched(content: ByteArray) {
            val html = String(content)

            if (html.contains(SEARCHFORMID)) {
                parseSearchResults(html)
            } else {
                parseExploit(html)
            }
        }

        override fun onError(description: ByteArray) {
            Logger.error(this.toString() + ": " + String(description))
        }

        override fun toString(): String {
            return this.javaClass.name + "[" + originalUrl + "]"
        }

        companion object {
            private const val SEARCHFORMID = "search_form"
            private val PAGES: Pattern = Pattern.compile("[&?]page=([0-9]+)")
            private val RESULT: Pattern = Pattern.compile(
                "<a +href=['\"]/db/modules/(exploit/[^\"]+)['\"] *>([^<]+)</a>"
            )
        }
    }

    open fun beginSearch(
        job: RemoteReader.Job,
        query: String,
        port: Target.Port?,
        receiver: Search.Receiver<Target.Exploit>
    ) {
        var url: String

        url = "https://www.rapid7.com/db/search?q="

        try {
            url += URLEncoder.encode(query, "UTF-8")
        } catch (e: UnsupportedEncodingException) {
            @Suppress("DEPRECATION")
            url += URLEncoder.encode(query)
        }

        url += "&t=m"

        Logger.debug("url = '" + url + "'")

        val r = ResultsReceiver(job, url, port, receiver)

        try {
            job.add(url, r)
        } catch (e: MalformedURLException) {
            Logger.error("Bad URL: " + url)
        } catch (e: IllegalStateException) {
            System.errorLogging(e)
        }
    }

    open fun beginSearch(
        job: RemoteReader.Job,
        query: String,
        receiver: Search.Receiver<Target.Exploit>
    ) {
        beginSearch(job, query, null, receiver)
    }
}
