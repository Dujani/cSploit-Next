package org.csploit.android.net.datasource

import org.csploit.android.net.RemoteReader
import org.csploit.android.net.Target
import java.util.concurrent.Future

/**
 * Searcher manager
 *
 * it handle multiple searchers
 */
open class Search {

    interface Receiver<T> : RemoteReader.EndReceiver {
        fun onItemFound(item: T)
        /* TODO make (target|exploit|reference) extends Observable class.
         * so we can drop this method and UI get updated when we call notify() on updated objects.
         */
        fun onFoundItemChanged(item: T)
    }

    companion object {
        private val RAPID7 = Rapid7()
        private val EXPLOIT_DB = ExploitDb()

        @JvmStatic
        fun searchExploitForServices(
            target: Target,
            receiver: Receiver<Target.Exploit>
        ): Future<*>? {
            var job: RemoteReader.Job? = null

            for (p in target.getOpenPorts()) {
                val service = p.getService() ?: continue

                if (job == null) {
                    job = RemoteReader.Job(receiver)
                }

                val pref = org.csploit.android.core.System.getSettings()
                    .getString("SEARCH_EXDB", "BOTH")

                if (pref == "EXDB") {
                    EXPLOIT_DB.beginSearch(job, service, p, receiver)
                } else if (pref == "MSF") {
                    RAPID7.beginSearch(job, service, p, receiver)
                } else {
                    RAPID7.beginSearch(job, service, p, receiver)
                    EXPLOIT_DB.beginSearch(job, service, p, receiver)
                }
            }

            return job
        }
    }
}
