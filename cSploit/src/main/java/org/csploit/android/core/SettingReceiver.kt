package org.csploit.android.core

import java.util.ArrayList

/**
 * this interface is used to notify objects about a changed property in settings
 */
abstract class SettingReceiver {

    @JvmField
    protected var mFilter: ArrayList<String>? = ArrayList()

    /**
     * return an list of preferences keys to listen on
     * @return an ArrayList containing all preference keys to listen on, null if no filter
     */
    open fun getFilter(): ArrayList<String>? {
        return mFilter
    }

    open fun setFilter(filter: ArrayList<String>?) {
        mFilter = filter
    }

    open fun addFilter(filter: String?) {
        // Java permitía añadir null a la lista; se conserva tal cual.
        @Suppress("UNCHECKED_CAST")
        (mFilter as ArrayList<String?>).add(filter)
    }

    /**
     * callback function called whence a setting has changed
     */
    abstract fun onSettingChanged(key: String?)

    @Throws(Throwable::class)
    protected fun finalize() {
        System.unregisterSettingListener(this)
    }
}
