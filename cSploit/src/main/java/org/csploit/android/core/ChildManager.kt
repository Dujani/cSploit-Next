package org.csploit.android.core

import java.util.ArrayList
import java.util.Arrays
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import org.csploit.android.core.Child.EventReceiver
import org.csploit.android.events.ChildDied
import org.csploit.android.events.ChildEnd
import org.csploit.android.events.Event
import org.csploit.android.events.Newline
import org.csploit.android.events.StderrNewline

/**
 * a class that manage spawned commands
 *
 * it take care of handle ChildEnd, ChildDied events.
 * also give some key methods that add an extra abstraction layer between callers and the dSploitd client.
 */
open class ChildManager {

    open class ChildDiedException(signal: Int) :
        Exception("process terminated by signal " + signal)

    open class ChildNotStartedException : Exception("cannot start commands")

    companion object {

        private val children: MutableList<Child> = ArrayList(25)

        @JvmField
        var handlers: List<String>? = null

        private var eventExecutor: Executor = Executors.newCachedThreadPool()

        /**
         * wait for a child termination
         * @param c  the child to wait for
         * @return the child exit code
         * @throws InterruptedException if current thread gets interrupted while waiting
         * @throws ChildDiedException if child has been killed by a signal
         */
        @JvmStatic
        @Throws(InterruptedException::class, ChildDiedException::class)
        fun wait(c: Child?): Int {
            synchronized(children) {
                while (c!!.running)
                    (children as java.lang.Object).wait()
            }

            if (c!!.signal >= 0) {
                throw ChildDiedException(c.signal)
            }
            return c.exitValue
        }

        /**
         * execute a command
         * @param handler name of the handler
         * @param env     custom environment variables
         * @param cmd     arguments for the child
         * @param receiver the {@link org.csploit.android.core.Child.EventReceiver} that will receive child events
         * @return the process exit value
         * @throws InterruptedException if current thread get interrupted
         * @throws ChildDiedException if child get killed
         */
        @JvmStatic
        @Throws(
            InterruptedException::class,
            ChildDiedException::class,
            ChildNotStartedException::class
        )
        fun exec(
            handler: String?,
            cmd: String?,
            env: Array<String>?,
            receiver: EventReceiver?
        ): Int {
            return wait(async(handler, cmd, env, receiver))
        }

        @JvmStatic
        @Throws(
            InterruptedException::class,
            ChildDiedException::class,
            ChildNotStartedException::class
        )
        fun exec(handler: String?, cmd: String?): Int {
            return exec(handler, cmd, null, null)
        }

        // En Java era package-private; en Kotlin queda público (internal
        // manglaría el nombre en bytecode para los llamantes Java).
        @JvmStatic
        @Throws(
            InterruptedException::class,
            ChildDiedException::class,
            ChildNotStartedException::class
        )
        fun exec(cmd: String?): Int {
            return exec("blind", cmd, null, null)
        }

        /**
         * spawn a child asynchronously
         *
         * @param handler   name of the handler
         * @param cmd       arguments for the child
         * @param env       custom environment variables
         * @param receiver  receiver for events fired by the child
         * @return the spawned {@link org.csploit.android.core.Child}
         * @throws ChildNotStartedException when cannot start a child.
         */
        @JvmStatic
        @Throws(ChildNotStartedException::class)
        fun async(
            handler: String?,
            cmd: String?,
            env: Array<String>?,
            receiver: EventReceiver?
        ): Child {
            val c = Child()

            c.id = Client.StartCommand(handler, cmd, env)
            if (c.id == -1) {
                Logger.debug(String.format("{ handler='%s' } => FAILED", handler))
                throw ChildNotStartedException()
            }

            Logger.debug(String.format("{ handler='%s' } => %d", handler, c.id))

            c.running = true
            c.receiver = receiver

            if (c.receiver != null)
                c.receiver!!.onStart(cmd)

            synchronized(children) {
                children.add(c)
                (children as java.lang.Object).notifyAll()
            }

            return c
        }

        @JvmStatic
        @Throws(ChildNotStartedException::class)
        fun async(handler: String?, cmd: String?): Child {
            return async(handler, cmd, null, null)
        }

        @JvmStatic
        @Throws(ChildNotStartedException::class)
        fun async(cmd: String?): Child {
            return async("blind", cmd, null, null)
        }

        @JvmStatic
        @Throws(InterruptedException::class)
        fun join(c: Child?) {
            synchronized(children) {
                // contains(null) en Java era false: con c null no se espera.
                while (c != null && children.contains(c)) {
                    (children as java.lang.Object).wait()
                }
            }
        }

        @JvmStatic
        fun storeHandlers() {
            val result = Client.getHandlers()

            if (result == null) {
                handlers = null
                return
            }

            handlers = Arrays.asList(*result)
        }

        /**
         * get a child by it's ID
         *
         * @param childID the id of the searched child
         * @return the searched {@link org.csploit.android.core.Child}
         *
         * WARNING: you must own the {@code children} lock ( synchronized on it )
         */
        private fun getChildByID(childID: Int): Child? {
            var found: Child? = null

            for (c in children) {
                if (c.id == childID) {
                    found = c
                    break
                }
            }

            return found
        }

        private fun dispatchEvent(c: Child, event: Event?) {
            var crash = false
            var terminated = false

            if (event is ChildEnd) {
                c.exitValue = event.exit_status
                Logger.debug("Child #" + c.id + " exited ( exitValue=" + c.exitValue + " )")
                if (c.receiver != null)
                    c.receiver!!.onEnd(c.exitValue)
                terminated = true
                crash = c.exitValue > 128 && c.exitValue != 130 && c.exitValue != 137 && c.exitValue < 150
                if (crash) {
                    c.signal = c.exitValue - 128
                }
            } else if (event is ChildDied) {
                c.signal = event.signal
                Logger.debug("Child #" + c.id + " died ( signal=" + c.signal + " )")
                if (c.receiver != null)
                    c.receiver!!.onDeath(c.signal)
                terminated = true
                crash = c.signal != 2 && c.signal != 9
            } else if (event is StderrNewline) {
                if (c.receiver != null)
                    c.receiver!!.onStderr(event.line)
            } else if (c.receiver != null) {
                c.receiver!!.onEvent(event)
            }

            if (terminated) {
                synchronized(children) {
                    c.running = false
                    children.remove(c)
                    (children as java.lang.Object).notifyAll()
                }
            }

            if (crash) {
                CrashReporter.notifyChildCrashed(c.id, c.signal)
            }
        }

        /**
         * handle an incoming event from a child
         * @param childID the child that generated this event
         * @param event the generated {@link org.csploit.android.events.Event}
         *
         * this function is the main entry point for generated events.
         */
        @JvmStatic
        fun onEvent(childID: Int, event: Event?) {
            if (event !is Newline) {
                Logger.debug("received an event: " + event)
            }

            var c: Child?
            synchronized(children) {
                c = getChildByID(childID)
                while (c == null) {
                    try {
                        (children as java.lang.Object).wait()
                    } catch (e: InterruptedException) {
                        Logger.error(e.message)
                        Logger.error("event lost: " + event)
                        return
                    }
                    c = getChildByID(childID)
                }
            }

            val fc = c!!

            eventExecutor.execute {
                dispatchEvent(fc, event)
            }
        }
    }
}
