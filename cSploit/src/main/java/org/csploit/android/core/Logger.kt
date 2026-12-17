package org.csploit.android.core

import android.util.Log

open class Logger {

    companion object {
        private const val TAG = "CSPLOIT"
        private val mClassName: String = Logger::class.java.name

        private fun log(priority: Int, message: String?) {
            val els = Thread.currentThread().stackTrace
            var className: String
            var methodName: String

            className = "unknown"
            methodName = className

            for (element in els) {
                val currClassName = element.className
                if (currClassName.startsWith("org.csploit.android.") && currClassName != mClassName) {
                    className = currClassName.replace("org.csploit.android.", "")
                    methodName = element.methodName
                    break
                }
            }

            var msg = message
            if (msg == null)
                msg = "(null)"

            Log.println(priority, TAG + "[" + className + "." + methodName + "]", msg)
        }

        @JvmStatic
        fun debug(message: String?) {
            log(Log.DEBUG, message)
        }

        @JvmStatic
        fun info(message: String?) {
            log(Log.INFO, message)
        }

        @JvmStatic
        fun warning(message: String?) {
            log(Log.WARN, message)
            // Avisos y errores también al registro persistente
            // (AppLog redacta secretos y no usa Logger: sin recursión).
            AppLog.log("AVISO", message)
        }

        @JvmStatic
        fun error(message: String?) {
            log(Log.ERROR, message)
            AppLog.error(message)
        }
    }
}
