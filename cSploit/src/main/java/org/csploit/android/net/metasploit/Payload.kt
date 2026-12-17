package org.csploit.android.net.metasploit

import org.csploit.android.core.System
import java.io.IOException
import java.util.ArrayList

/**
 * this class store MSF payload metadata
 *
 * TODO: extends MsfModule
 *
 * public abstract class MsfModule {
 *   public onRpcConnected() {
 *     refresh();
 *   }
 *   void refresh();
 * }
 */
open class Payload(name: String?) {

    private var options: ArrayList<Option> = ArrayList<Option>()
    private var mName: String? = null

    init {
        mName = name
        try {
            retrieveOptions()
        } catch (e: RPCClient.MSFException) {
            System.errorLogging(e)
        } catch (e: IOException) {
            System.errorLogging(e)
        }
    }

    @Suppress("UNCHECKED_CAST")
    @Throws(IOException::class, RPCClient.MSFException::class)
    private fun retrieveOptions() {
        val res: Any?

        res = System.getMsfRpc()!!.call("module.options", "payload", mName)

        if (res == null)
            return

        for (entry in (res as MutableMap<String, Map<String, Any>>).entries) {
            val o: Option

            try {
                o = Option(entry.key, entry.value)
            } catch (e: IllegalArgumentException) {
                System.errorLogging(e)
                continue
            }

            if (entry.key == "LHOST") {
                o.setValue(System.getNetwork()!!.getLocalAddress()!!.hostAddress)
            }

            options.add(o)
        }
    }

    open fun getOptions(): MutableCollection<Option> {
        return options
    }

    open fun getName(): String? {
        return mName
    }

    override fun toString(): String {
        return mName!!
    }
}
