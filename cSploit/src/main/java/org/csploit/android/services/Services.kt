package org.csploit.android.services

import android.content.Context

/**
 * Services provider
 */
class Services {

    companion object {
        private var context: Context? = null
        private var networkRadar: NetworkRadar? = null
        private var msfRpcdService: MsfRpcdService? = null

        @JvmStatic
        fun init(context: Context?) {
            Services.context = context
        }

        @Synchronized
        @JvmStatic
        fun getNetworkRadar(): NetworkRadar {
            if (networkRadar == null) {
                networkRadar = NetworkRadar(context)
            }
            return networkRadar!!
        }

        @Synchronized
        @JvmStatic
        fun getMsfRpcdService(): MsfRpcdService {
            if (msfRpcdService == null) {
                msfRpcdService = MsfRpcdService(context)
            }
            return msfRpcdService!!
        }
    }
}
