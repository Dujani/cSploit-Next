package org.csploit.android.helpers

import android.os.Looper
import java.util.concurrent.Executor
import java.util.concurrent.Executors

object ThreadHelper {
    private val executor: Executor = Executors.newCachedThreadPool()

    @JvmStatic fun getSharedExecutor(): Executor = executor

    @JvmStatic fun isOnMainThread(): Boolean =
        Looper.myLooper() == Looper.getMainLooper()
}
