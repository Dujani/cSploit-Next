package org.csploit.android.net

import org.apache.commons.compress.utils.IOUtils
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.URL
import java.net.URLConnection
import java.util.ArrayDeque
import java.util.Deque
import java.util.LinkedList
import java.util.Queue
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * take advantage of persistent HTTP connections
 * by use 1 thread for each host.
 */
open class RemoteReader private constructor(private val host: String?) : Runnable {

    /**
     * receive fetched content
     */
    interface Receiver {
        fun onContentFetched(content: ByteArray)
        fun onError(description: ByteArray)
    }

    /**
     * receive the job end notification
     */
    interface EndReceiver {
        fun onEnd()
    }

    /**
     * Asynchronous fetch job.
     *
     * waits that all pending urls get fetched and received.
     * is possible to add more urls while the job is running using [add]
     */
    open class Job(private val endReceiver: EndReceiver) : Future<Any?> {
        private val taskQueue: Queue<Task> = ArrayDeque<Task>(5)
        private var status: JobStatus = JobStatus.RUNNING

        override fun cancel(mayInterruptIfRunning: Boolean): Boolean {
            if (status == JobStatus.FINISHED || status == JobStatus.CANCELLED)
                return false

            synchronized(taskQueue) {
                for (t in taskQueue) {
                    try {
                        RemoteReader.fromUrl(t.getUrl()!!).remove(t)
                    } catch (e: MalformedURLException) {
                        System.errorLogging(e)
                    }
                }
                status = JobStatus.CANCELLED
                taskQueue.clear()
                (taskQueue as java.lang.Object).notify()
            }
            endReceiver.onEnd()
            return true
        }

        override fun isCancelled(): Boolean {
            return status == JobStatus.CANCELLED
        }

        override fun isDone(): Boolean {
            return status != JobStatus.RUNNING
        }

        @Throws(InterruptedException::class, ExecutionException::class)
        override fun get(): Any? {
            synchronized(taskQueue) {
                while (taskQueue.size > 0)
                    (taskQueue as java.lang.Object).wait()
            }

            return null
        }

        @Throws(
            InterruptedException::class, ExecutionException::class,
            TimeoutException::class
        )
        override fun get(l: Long, timeUnit: TimeUnit): Any? {

            if (isDone)
                return null

            synchronized(taskQueue) {
                (taskQueue as java.lang.Object).wait(timeUnit.toMillis(l))

                if (!isDone)
                    throw TimeoutException()
            }

            return null
        }

        private enum class JobStatus {
            RUNNING,
            CANCELLED,
            FINISHED
        }

        @Throws(MalformedURLException::class, IllegalStateException::class)
        open fun add(url: String, receiver: Receiver) {
            val reader = RemoteReader.fromUrl(url)
            val task = Task(url, this, receiver)

            synchronized(taskQueue) {
                if (status != JobStatus.RUNNING) {
                    throw IllegalStateException(
                        "RemoteReader Job " +
                                if (status == JobStatus.CANCELLED) "cancelled" else "finished"
                    )
                }
                taskQueue.add(task)
            }

            reader.add(task)
        }

        open fun onTaskDone(t: Task) {
            var notifyJobEnd = false

            synchronized(taskQueue) {
                if (taskQueue.remove(t) && taskQueue.isEmpty()) {
                    (taskQueue as java.lang.Object).notify()
                    if (status == JobStatus.RUNNING) {
                        status = JobStatus.FINISHED
                        notifyJobEnd = true
                    }
                }
            }

            if (notifyJobEnd)
                endReceiver.onEnd()
        }
    }

    /**
     * send the fetched content to the receiver.
     */
    private class Notifier(
        private val task: Task,
        private val content: ByteArray,
        private val isError: Boolean
    ) : Runnable {

        /**
         * Send fetched content to the [Receiver receiver]
         *
         * @param task the finished task to notify
         * @param content fetched content
         * @param isError is this content about an error ?
         */
        override fun run() {
            Thread.currentThread().name = "Notifier[" + task.getUrl() + "]"
            if (isError) {
                task.getReceiver()!!.onError(content)
            } else {
                task.getReceiver()!!.onContentFetched(content)
            }
            task.onDone()
        }
    }

    /**
     * a task is a single fetch operation.
     *
     * it's made by 2 steps:
     * <ul>
     *   <li>download the content</li>
     *   <li>notify about the download content</li>
     * </ul>
     *
     * En Java era private, pero aparece en firmas públicas
     * (add/remove/onTaskDone) y Kotlin no permite exponer un tipo
     * privado en la API pública: queda pública.
     */
    open class Task {
        private val url: String?
        private val owner: Job?
        private val receiver: Receiver?

        constructor(url: String?, owner: Job?, receiver: Receiver?) {
            this.url = url
            this.owner = owner
            this.receiver = receiver
        }

        constructor(url: String?, receiver: Receiver?) {
            this.url = url
            this.receiver = receiver
            this.owner = null
        }

        open fun getUrl(): String? {
            return url
        }

        open fun getReceiver(): Receiver? {
            return receiver
        }

        open fun onDone() {
            if (owner != null)
                owner.onTaskDone(this)
        }
    }

    private var running: Boolean = false
    private val tasks: Queue<Task> = LinkedList<Task>()

    private fun getHost(): String? {
        return host
    }

    private fun addFirst(task: Task) {
        synchronized(tasks) {
            (tasks as Deque<Task>).addFirst(task)
            (tasks as java.lang.Object).notify()
        }
    }

    open fun add(task: Task) {
        synchronized(tasks) {
            tasks.add(task)
            (tasks as java.lang.Object).notify()
        }
    }

    open fun remove(task: Task) {
        synchronized(tasks) {
            tasks.remove(task)
        }
    }

    override fun run() {
        var connection: URLConnection? = null
        var task: Task? = null
        var isError: Boolean
        var stream: InputStream?
        var notifier: Notifier?
        var url: URL

        running = true

        Thread.currentThread().name = "RemoteReader[" + host + "]"

        Logger.debug("RemoteReader[" + host + "] started")

        while (running) {

            try {
                synchronized(tasks) {
                    task = tasks.poll()
                    while (running && task == null) {
                        (tasks as java.lang.Object).wait()
                        task = tasks.poll()
                    }
                }
            } catch (e: InterruptedException) {
                Logger.warning("RemoteReader[" + host + "] interrupted")
                break
            }

            if (task == null) break

            isError = false
            notifier = null
            stream = null

            try {
                url = URL(task.getUrl())
            } catch (e: MalformedURLException) {
                notifiers.execute(
                    Notifier(task, ("Bad URL: " + task.getUrl()).toByteArray(), true)
                )
                continue
            }

            if (url.host != host) {
                Logger.error(
                    String.format(
                        "RemoteReader[%s]: URL host does not belong to me", host
                    )
                )
                notifiers.execute(Notifier(task, "Host mismatch".toByteArray(), true))
                continue
            }

            // Fase 2: la app solo descarga por https. El tráfico HTTP del
            // objetivo en el MITM va por sockets crudos (proxy/servidores),
            // no por aquí, así que esto no recorta la función pentest.
            if (!"https".equals(url.protocol, ignoreCase = true)) {
                notifiers.execute(
                    Notifier(
                        task,
                        ("Refusing non-https URL for host: " + url.host).toByteArray(),
                        true
                    )
                )
                continue
            }

            Logger.info("fetching from host '" + url.host + "'")

            try {
                var current: URL = url
                var redirect = 0
                while (true) {
                    connection = current.openConnection()
                    connection.connectTimeout = 15000
                    connection.readTimeout = 30000
                    if (connection is HttpURLConnection) {
                        val http = connection
                        http.instanceFollowRedirects = false
                        val code: Int = http.responseCode
                        if (code == 301 || code == 302 || code == 303 ||
                            code == 307 || code == 308
                        ) {
                            val location: String? = http.getHeaderField("Location")
                            http.disconnect()
                            if (location == null || redirect >= 5)
                                throw IOException("too many redirects")
                            val next = URL(current, location)
                            if (!"https".equals(next.protocol, ignoreCase = true))
                                throw IOException("redirect to non-https URL refused")
                            current = next
                            redirect++
                            continue
                        }
                    }
                    break
                }
                stream = connection!!.getInputStream()
            } catch (e: IOException) {
                if (connection != null && connection is HttpURLConnection) {
                    stream = (connection as HttpURLConnection).errorStream
                    isError = true
                } else {
                    notifier = Notifier(task, e.message!!.toByteArray(), true)
                }
            }

            if (notifier == null) {
                try {
                    notifier = Notifier(task, IOUtils.toByteArray(stream), isError)
                    stream!!.close()
                } catch (e: IOException) {
                    notifier = Notifier(task, e.message!!.toByteArray(), true)
                } catch (e: IllegalStateException) {
                    notifier = Notifier(task, e.message!!.toByteArray(), true)
                }
            }

            notifiers.execute(notifier)
        }

        Logger.debug("RemoteReader[" + host + "] quitting")

        running = false

        synchronized(readers) {
            readers.remove(this)
        }
    }

    open fun terminate() {
        running = false
        synchronized(tasks) {
            (tasks as java.lang.Object).notify()
        }
    }

    companion object {
        private val readers: LinkedList<RemoteReader> = LinkedList<RemoteReader>()
        private val _readers: ExecutorService = Executors.newCachedThreadPool()
        private val notifiers: ExecutorService = Executors.newCachedThreadPool()

        init {
            // Fase 2: nada de seguimiento automático de redirecciones (podría
            // bajar de https a http); se siguen a mano validando cada salto.
            HttpURLConnection.setFollowRedirects(false)
        }

        @JvmStatic
        fun fromHost(host: String?): RemoteReader {
            synchronized(readers) {
                for (reader in readers) {
                    if (reader.getHost() == host) {
                        return reader
                    }
                }

                val r = RemoteReader(host)
                _readers.submit(r)
                readers.add(r)
                return r
            }
        }

        @JvmStatic
        @Throws(MalformedURLException::class)
        fun fromUrl(url: String): RemoteReader {
            return fromHost(URL(url).host)
        }

        @JvmStatic
        @Throws(IOException::class)
        fun fetch(url: String): ByteArray {
            class BlockingReceiver : Receiver {

                private var done: Boolean = false
                private var content: ByteArray? = null
                private var errorMessage: String? = null

                override fun onContentFetched(content: ByteArray) {
                    this.content = content
                    this.done = true
                    synchronized(this) {
                        (this as java.lang.Object).notify()
                    }
                }

                override fun onError(description: ByteArray) {
                    this.errorMessage = String(description)
                    this.done = true
                    synchronized(this) {
                        (this as java.lang.Object).notify()
                    }
                }

                fun getContent(): ByteArray? {
                    return content
                }

                fun isDone(): Boolean {
                    return done
                }

                fun getErrorMessage(): String? {
                    return errorMessage
                }
            }

            val reader = fromUrl(url)
            val r = BlockingReceiver()
            val t = Task(url, r)
            reader.addFirst(t)

            try {
                synchronized(r) {
                    while (!r.isDone())
                        (r as java.lang.Object).wait()
                }
            } catch (e: InterruptedException) {
                throw IOException("Interrupted while fetching content")
            }

            val res: ByteArray? = r.getContent()

            if (res == null)
                throw IOException(r.getErrorMessage())

            return res
        }

        @JvmStatic
        fun terminateAll() {
            synchronized(readers) {
                for (r in readers) {
                    r.terminate()
                }
            }
        }
    }
}
