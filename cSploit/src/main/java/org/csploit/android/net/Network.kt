/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.DhcpInfo
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.net.RouteInfo
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import org.apache.commons.net.util.SubnetUtils
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.helpers.NetworkHelper
import java.lang.reflect.Method
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InterfaceAddress
import java.net.NetworkInterface
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.UnknownHostException
import java.util.ArrayList
import java.util.Collections
import java.util.Comparator
import java.util.Enumeration
import java.util.HashMap
import java.util.HashSet
import java.util.Locale

/**
 * Red local real (WiFi cliente, Ethernet/USB, PAN o punto de acceso
 * propio). Una interfaz de datos moviles (rmnet/ccmni/... con su
 * /30 o /32 de operador), una VPN o un tunel NO son la red local:
 * sin WiFi/LAN el constructor lanza NoRouteToHostException y la app
 * se queda sin red local en vez de inventar «Mi red local», una
 * puerta 0.0.0.0 y dispositivos que no existen.
 */
open class Network : Comparable<Network> {
    enum class Protocol {
        TCP,
        UDP,
        ICMP,
        IGMP,
        UNKNOWN;

        override fun toString(): String {
            return when (this) {
                ICMP -> "icmp"
                IGMP -> "igmp"
                TCP -> "tcp"
                UDP -> "udp"
                else -> "unknown"
            }
        }

        companion object {
            @JvmStatic
            fun fromString(protoInput: String?): Protocol {
                var proto: String? = protoInput

                if (proto != null) {
                    proto = proto.lowercase()

                    if (proto == "tcp")
                        return TCP

                    else if (proto == "udp")
                        return UDP

                    else if (proto == "icmp")
                        return ICMP

                    else if (proto == "igmp")
                        return IGMP
                }

                return UNKNOWN
            }
        }
    }

    private var mContext: Context? = null
    private var mConnectivityManager: ConnectivityManager? = null
    private var mWifiManager: WifiManager? = null
    private var mInfo: DhcpInfo? = null
    private var mWifiInfo: WifiInfo? = null
    private var mInterface: NetworkInterface? = null
    private var mGateway: IP4Address? = null
    private var mNetmask: IP4Address? = null
    private var mLocal: IP4Address? = null
    private var mBase: IP4Address? = null
    private var mPrefixLength: Int = -1
    private var mIsWifi: Boolean = false
    private var mTetheredIfacesMethod: Method? = null

    @Throws(SocketException::class, UnknownHostException::class)
    constructor(context: Context?, iface: String?) {
        mContext = context?.applicationContext
        if (mContext == null)
            mContext = context
        if (context != null) {
            mWifiManager =
                context.getSystemService(Context.WIFI_SERVICE) as WifiManager?
            mConnectivityManager =
                context.getSystemService(Context.CONNECTIVITY_SERVICE)
                        as ConnectivityManager?
        }
        if (mWifiManager != null) {
            try {
                mInfo = mWifiManager!!.dhcpInfo
            } catch (e: Exception) {
                mInfo = null
            }
            try {
                mWifiInfo = mWifiManager!!.connectionInfo
            } catch (e: Exception) {
                mWifiInfo = null
            }
        }
        mTetheredIfacesMethod = if (mConnectivityManager == null) null
        else getTetheredIfacesMethod(mConnectivityManager!!)

        if (iface != null) {
            if (initNetworkInterface(iface))
                return
        } else {
            for (ifname in getLocalLanInterfaces(context)) {
                if (initNetworkInterface(ifname)) {
                    return
                }
            }
        }

        // Solo datos moviles / VPN / sin conexion: no hay red local.
        // Nada de quedarse con la primera interfaz activa (rmnet /30)
        // ni con la puerta 0.0.0.0 que deja DhcpInfo sin WiFi.
        throw NoRouteToHostException("Not connected to any WiFi/LAN network.")
    }

    open fun initNetworkInterface(ifaceInput: String?): Boolean {
        var iface: String? = ifaceInput
        mInterface = null
        mGateway = null
        mLocal = null
        mNetmask = null
        mBase = null
        mPrefixLength = -1
        mIsWifi = false
        try {
            if (iface == null) {
                val candidates: List<String> = getLocalLanInterfaces(mContext)
                if (candidates.isEmpty())
                    return false
                iface = candidates[0]
            }

            val lanByTransport: Map<String, Boolean> =
                lanInterfacesByTransport(mContext)
            if (lanByTransport.containsKey(iface)) {
                mIsWifi = true == lanByTransport[iface]
            } else if (nonLanInterfacesByTransport(mContext).contains(iface) ||
                !isLocalLanInterfaceName(iface)
            ) {
                // Datos moviles, VPN o interfaz desconocida: no es la red
                // local aunque sea la unica activa y tenga IP.
                Logger.warning(
                    "interface " + iface +
                            " is not a WiFi/LAN interface, ignoring it"
                )
                return false
            } else {
                mIsWifi = isWifiInterfaceName(iface)
            }

            mInterface = NetworkInterface.getByName(iface)
            if (mInterface == null || !isIfaceConnected(mInterface))
                return false
            // Las interfaces moviles/tunel son punto a punto; WiFi y
            // Ethernet no. PAN Bluetooth puede serlo y ya viene
            // clasificado como LAN por transporte o nombre.
            val lower = iface!!.lowercase(Locale.US)
            if (mInterface!!.isPointToPoint &&
                !lower.startsWith("bt-pan") && !lower.startsWith("bnep")
            )
                return false

            var chosen: InterfaceAddress? = null
            var chosenScore = Integer.MAX_VALUE
            for (ia in mInterface!!.interfaceAddresses) {
                val address: InetAddress = ia.address
                val prefix: Int = ia.networkPrefixLength.toInt()
                if (!isUsableLocalAddress(address, prefix))
                    continue
                // Preferir RFC1918 frente a una direccion publica alias.
                val score = if (address.isSiteLocalAddress) 0 else 1
                if (score < chosenScore) {
                    chosenScore = score
                    chosen = ia
                }
            }
            if (chosen == null)
                return false

            mLocal = IP4Address(chosen.address)
            mPrefixLength = chosen.networkPrefixLength.toInt()
            applyNetmask()
            Logger.warning(
                "local LAN interface: " + iface + " " +
                        mLocal + "/" + mPrefixLength
            )

            updateGateway()
            return true
        } catch (e: Exception) {
            Logger.error("Error: " + e.localizedMessage)
            mInterface = null
            mGateway = null
            mLocal = null
            mNetmask = null
            mBase = null
            mPrefixLength = -1
        }
        return false
    }

    /** Mascara y base desde el prefijo real (o el ancho si WIDE_SCAN). */
    @Throws(UnknownHostException::class)
    private fun applyNetmask() {
        var prefix: Int = mPrefixLength
        try {
            if (System.getSettings().getBoolean("WIDE_SCAN", false)) {
                for (cidr in PRIVATE_NETWORKS) {
                    val privateNetwork = SubnetUtils(cidr)
                    if (privateNetwork.info.isInRange(mLocal.toString())) {
                        val widePrefix =
                            Integer.parseInt(cidr.substring(cidr.indexOf('/') + 1))
                        if (widePrefix < prefix)
                            prefix = widePrefix
                        break
                    }
                }
            }
        } catch (e: Exception) {
            Logger.warning("cannot read WIDE_SCAN: " + e.message)
        }
        mPrefixLength = prefix
        val mask: Long = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val maskBytes = byteArrayOf(
            (mask shr 24).toByte(), (mask shr 16).toByte(),
            (mask shr 8).toByte(), mask.toByte()
        )
        mNetmask = IP4Address(maskBytes)
        val localBytes: ByteArray = mLocal!!.toByteArray()
        val baseBytes = ByteArray(4)
        for (i in 0 until 4)
            baseBytes[i] = (localBytes[i].toInt() and maskBytes[i].toInt()).toByte()
        mBase = IP4Address(baseBytes)
    }

    /**
     * Puerta real o ninguna: ruta por defecto de LinkProperties,
     * DhcpInfo solo si es el WiFi cliente de esta misma direccion, y
     * la tabla de rutas como respaldo. Todo candidato pasa
     * isUsableGateway, asi que 0.0.0.0 jamas queda como puerta.
     */
    private fun updateGateway() {
        mGateway = null
        if (mInterface == null || mLocal == null)
            return
        val iface: String = mInterface!!.name

        // 1) Ruta por defecto declarada por el sistema para esta interfaz.
        if (mConnectivityManager != null) {
            try {
                for (network in mConnectivityManager!!.allNetworks) {
                    val props: LinkProperties? =
                        mConnectivityManager!!.getLinkProperties(network)
                    if (props == null || iface != props.interfaceName)
                        continue
                    for (route in props.routes) {
                        val gateway: InetAddress? = route.gateway
                        if (route.isDefaultRoute && gateway != null &&
                            isUsableGateway(
                                gateway, mLocal!!.toInetAddress(),
                                mPrefixLength
                            )
                        ) {
                            mGateway = IP4Address(gateway)
                            return
                        }
                    }
                }
            } catch (e: Exception) {
                Logger.warning(
                    "cannot read routes for " + iface + ": " + e.message
                )
            }
        }

        // 2) DHCP del WiFi cliente, solo si habla de esta direccion.
        if (mIsWifi && mInfo != null && mInfo!!.gateway != 0 &&
            mInfo!!.ipAddress != 0
        ) {
            try {
                val dhcpLocal = IP4Address(mInfo!!.ipAddress)
                val dhcpGateway = IP4Address(mInfo!!.gateway)
                if (dhcpLocal.equals(mLocal!!) &&
                    isUsableGateway(
                        dhcpGateway.toInetAddress(),
                        mLocal!!.toInetAddress(), mPrefixLength
                    )
                ) {
                    mGateway = dhcpGateway
                    return
                }
            } catch (e: UnknownHostException) {
                Logger.warning(e.message)
            }
        }

        // 3) Tabla de rutas / ip route (con Shizuku o daemon si hace falta).
        try {
            val gateway: String? = NetworkHelper.getIfaceGateway(iface)
            if (gateway != null) {
                val parsed: InetAddress = InetAddress.getByName(gateway)
                if (isUsableGateway(
                        parsed, mLocal!!.toInetAddress(), mPrefixLength
                    )
                ) {
                    mGateway = IP4Address(parsed)
                    return
                }
            }
        } catch (e: Exception) {
            Logger.warning("gateway lookup failed for " + iface + ": " + e.message)
        }
        Logger.warning("no usable gateway on " + iface + " (none invented)")
    }

    open fun onCoreAttached() {
        if (haveGateway())
            return
        updateGateway()
        if (!haveGateway())
            return
        val gateway = Target(getGatewayAddress(), getGatewayHardware())
        val ssid: String = getSSID()
        if (ssid.isNotEmpty())
            gateway.setAlias(ssid)
        System.addOrderedTarget(gateway)
    }

    open fun equals(network: Network?): Boolean {
        if (network == null || mInterface == null || network.mInterface == null ||
            mLocal == null || network.mLocal == null
        )
            return false
        return mInterface!!.name == network.mInterface!!.name &&
                mLocal!!.equals(network.mLocal!!) &&
                mPrefixLength == network.mPrefixLength
    }

    open fun isInternal(address: ByteArray?): Boolean {
        if (address == null || mLocal == null || mNetmask == null ||
            address.size != 4
        )
            return false
        val local: ByteArray = mLocal!!.toByteArray()
        val mask: ByteArray = mNetmask!!.toByteArray()
        for (i in local.indices)
            if ((local[i].toInt() and mask[i].toInt()) !=
                (address[i].toInt() and mask[i].toInt())
            )
                return false
        return true
    }

    open fun isInternal(ip: String?): Boolean {
        try {
            return ip != null && isInternal(InetAddress.getByName(ip).address)
        } catch (e: UnknownHostException) {
            Logger.error(e.message)
        }
        return false
    }

    open fun isInternal(address: InetAddress?): Boolean {
        return address != null && isInternal(address.address)
    }

    open fun isConnected(): Boolean {
        return mInterface != null && isIfaceConnected(mInterface) &&
                mLocal != null &&
                isUsableLocalAddress(mLocal!!.toInetAddress(), mPrefixLength)
    }

    /** true si esta red local es WiFi (cliente o punto de acceso). */
    open fun isWifi(): Boolean {
        return mIsWifi
    }

    /**
     * SSID solo del WiFi cliente realmente conectado con esta misma
     * direccion local; en Ethernet/hotspot/movil no hay SSID que
     * atribuir a la puerta.
     */
    open fun getSSID(): String {
        if (!mIsWifi || mWifiInfo == null || mLocal == null)
            return ""
        try {
            if (mWifiInfo!!.networkId == -1 || mWifiInfo!!.ipAddress == 0)
                return ""
            if (!IP4Address(mWifiInfo!!.ipAddress).equals(mLocal!!))
                return ""
            var res: String? = mWifiInfo!!.ssid
            if (res == null || res == "<unknown ssid>")
                return ""
            res = res.trim()
            if (res.length >= 2 && res.startsWith("\"") && res.endsWith("\""))
                res = res.substring(1, res.length - 1)
            return res
        } catch (e: Exception) {
            return ""
        }
    }

    open fun getNumberOfAddresses(): Int {
        if (mPrefixLength < 0)
            return 0
        if (mPrefixLength >= 31)
            return 2
        val hosts: Long = (1L shl (32 - mPrefixLength)) - 2
        return if (hosts > Integer.MAX_VALUE) Integer.MAX_VALUE else hosts.toInt()
    }

    open fun getStartAddress(): IP4Address? {
        return mBase
    }

    open fun getNetworkMasked(): String {
        return if (mBase == null) "" else mBase.toString()
    }

    open fun getNetworkRepresentation(): String {
        if (mBase == null || mPrefixLength < 0)
            return ""
        return mBase.toString() + "/" + mPrefixLength
    }

    open fun getInfo(): DhcpInfo? {
        return mInfo
    }

    open fun getNetmaskAddress(): InetAddress? {
        return if (mNetmask == null) null else mNetmask!!.toInetAddress()
    }

    open fun getPrefixLength(): Int {
        return mPrefixLength
    }

    open fun haveGateway(): Boolean {
        return mGateway != null && mLocal != null &&
                isUsableGateway(
                    mGateway!!.toInetAddress(),
                    mLocal!!.toInetAddress(), mPrefixLength
                )
    }

    open fun isTetheringEnabled(): Boolean {
        if (mTetheredIfacesMethod == null || mConnectivityManager == null) {
            return false
        }
        try {
            val ifaces = mTetheredIfacesMethod!!.invoke(mConnectivityManager)
                    as Array<String>?
            return ifaces != null && ifaces.isNotEmpty()
        } catch (e: Exception) {
            Logger.error("unable to retrieve tethered ifaces: " + e.message)
            return false
        }
    }

    open fun getGatewayAddress(): InetAddress? {
        return if (haveGateway()) mGateway!!.toInetAddress() else null
    }

    open fun getGatewayHardware(): ByteArray? {
        if (getSSID().isEmpty() || mWifiInfo == null)
            return null
        val bssid: String? = mWifiInfo!!.bssid
        if (bssid == null || "02:00:00:00:00:00" == bssid)
            return null
        return Endpoint.parseMacAddress(bssid)
    }

    open fun getLocalHardware(): ByteArray? {
        try {
            return if (mInterface == null) null else mInterface!!.hardwareAddress
        } catch (e: SocketException) {
            System.errorLogging(e)
        }
        return null
    }

    open fun getLocalAddressAsString(): String {
        return if (mLocal == null) "" else mLocal.toString()
    }

    open fun getLocalAddress(): InetAddress? {
        return if (mLocal == null) null else mLocal!!.toInetAddress()
    }

    override fun compareTo(other: Network): Int {
        if (mBase == null || other.mBase == null)
            return if (mBase == other.mBase) 0 else if (mBase == null) 1 else -1
        if (mBase!!.equals(other.mBase!!)) {
            return mPrefixLength - other.mPrefixLength
        }
        return mBase!!.compareTo(other.mBase!!)
    }

    open fun getInterface(): NetworkInterface? {
        return mInterface
    }

    companion object {
        /**
         * see http://en.wikipedia.org/wiki/Reserved_IP_addresses
         */
        private val PRIVATE_NETWORKS = arrayOf(
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16"
        )

        private fun getTetheredIfacesMethod(
            connectivityManager: ConnectivityManager
        ): Method? {
            return try {
                connectivityManager.javaClass.getDeclaredMethod("getTetheredIfaces")
            } catch (e: NoSuchMethodException) {
                Logger.warning(
                    "unable to get 'ConnectivityManager#getTetheredIfaces()': " +
                            e.message
                )
                null
            }
        }

        // ------------------------------------------------------------------
        // Clasificacion de interfaces: WiFi/LAN real frente a movil/VPN
        // ------------------------------------------------------------------

        /**
         * Interfaces que ConnectivityManager clasifica como LAN real
         * (WiFi, Ethernet o PAN Bluetooth), nombre -> es WiFi. El resto
         * de transportes (celular, VPN, WiFi Aware...) no cuentan.
         */
        private fun lanInterfacesByTransport(
            context: Context?
        ): Map<String, Boolean> {
            val lan: Map<String, Boolean> = HashMap()
            if (context == null)
                return lan
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE)
                    as ConnectivityManager?
            if (cm == null)
                return lan
            try {
                for (network in cm.allNetworks) {
                    val caps: NetworkCapabilities? =
                        cm.getNetworkCapabilities(network)
                    val props: LinkProperties? = cm.getLinkProperties(network)
                    if (caps == null || props == null ||
                        props.interfaceName == null
                    )
                        continue
                    val name: String = props.interfaceName!!
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    ) {
                        // Aunque el tunel vaya sobre WiFi, su interfaz no es la LAN.
                        (lan as MutableMap<String, Boolean>).remove(name)
                        continue
                    }
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
                        (lan as MutableMap<String, Boolean>)[name] = true
                    else if (caps.hasTransport(
                            NetworkCapabilities.TRANSPORT_ETHERNET
                        ) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)
                    )
                        (lan as MutableMap<String, Boolean>)[name] = false
                }
            } catch (e: Exception) {
                Logger.warning(
                    "cannot classify interfaces by transport: " + e.message
                )
            }
            return lan
        }

        /** Interfaces que ConnectivityManager clasifica como no-LAN. */
        private fun nonLanInterfacesByTransport(context: Context?): Set<String> {
            val nonLan: Set<String> = HashSet()
            if (context == null)
                return nonLan
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE)
                    as ConnectivityManager?
            if (cm == null)
                return nonLan
            try {
                for (network in cm.allNetworks) {
                    val caps: NetworkCapabilities? =
                        cm.getNetworkCapabilities(network)
                    val props: LinkProperties? = cm.getLinkProperties(network)
                    if (caps == null || props == null ||
                        props.interfaceName == null
                    )
                        continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                        (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                                !caps.hasTransport(
                                    NetworkCapabilities.TRANSPORT_ETHERNET
                                ) &&
                                !caps.hasTransport(
                                    NetworkCapabilities.TRANSPORT_BLUETOOTH
                                ))
                    )
                        (nonLan as MutableSet<String>).add(props.interfaceName!!)
                }
            } catch (e: Exception) {
                Logger.warning(
                    "cannot classify interfaces by transport: " + e.message
                )
            }
            // Si una interfaz es LAN por un transporte y no-LAN por otro
            // (p. ej. VPN sobre la misma), manda no-LAN solo para el tunel:
            // el nombre del tunel es otro, asi que aqui solo quedan fuera
            // los nombres que ningun transporte LAN reclama.
            (nonLan as MutableSet<String>).removeAll(
                lanInterfacesByTransport(context).keys
            )
            return nonLan
        }

        private fun hasNumberedPrefix(name: String, prefix: String): Boolean {
            if (!name.startsWith(prefix))
                return false
            if (name.length == prefix.length)
                return true
            val next: Char = name[prefix.length]
            return Character.isDigit(next) || next == '-' || next == '_'
        }

        /** Nombre tipico de datos moviles, tunel o interfaz virtual. */
        @JvmStatic
        fun isMobileOrVirtualInterfaceName(iface: String?): Boolean {
            if (iface == null)
                return true
            val name: String = iface.lowercase(Locale.US)
            val prefixes = arrayOf(
                "rmnet", "ccmni", "cc2mni", "ccemni", "pdp", "ppp", "tun",
                "tap", "vpn", "clat", "ipv4-", "v4-", "v6-", "srev", "radio",
                "wwan", "qmi", "mhi", "dummy", "ip6tnl", "sit", "gre",
                "lo", "ifb", "bond", "team", "veth", "docker", "virbr"
            )
            for (prefix in prefixes) {
                if (name.startsWith(prefix))
                    return true
            }
            return name.contains("rmnet") || name.contains("ccmni")
        }

        /**
         * Nombre tipico de WiFi/LAN en Android: cliente WiFi (wlan),
         * punto de acceso propio (ap/swlan, no aparece en
         * ConnectivityManager como red), WiFi Direct (p2p), Ethernet o
         * USB (eth/en/usb/rndis), puente de tethering (br) y PAN (bnep).
         * Solo se usa como respaldo cuando el transporte no clasifica la
         * interfaz; nunca convierte una interfaz movil en red local.
         */
        @JvmStatic
        fun isLocalLanInterfaceName(iface: String?): Boolean {
            if (iface == null || isMobileOrVirtualInterfaceName(iface))
                return false
            val name: String = iface.lowercase(Locale.US)
            if (name.startsWith("bt-pan") || name.startsWith("bnep"))
                return true
            val prefixes = arrayOf(
                "wlan", "swlan", "ap", "p2p", "eth", "en", "usb",
                "rndis", "br", "bridge", "wl", "wlp"
            )
            for (prefix in prefixes) {
                if (hasNumberedPrefix(name, prefix))
                    return true
            }
            return false
        }

        private fun isWifiInterfaceName(iface: String?): Boolean {
            if (iface == null)
                return false
            val name: String = iface.lowercase(Locale.US)
            return hasNumberedPrefix(name, "wlan") ||
                    hasNumberedPrefix(name, "swlan") ||
                    hasNumberedPrefix(name, "ap") ||
                    hasNumberedPrefix(name, "p2p") ||
                    hasNumberedPrefix(name, "wl") ||
                    hasNumberedPrefix(name, "wlp")
        }

        /**
         * Direccion IPv4 usable como direccion local de una LAN: unicast
         * real (ni 0.0.0.0, ni loopback, ni link-local, ni multicast) con
         * una subred de verdad. Un /32 es una ruta de host (tipico de
         * datos moviles), no una red local; un /30 solo vale si la
         * interfaz ya es WiFi/LAN por transporte o nombre.
         */
        @JvmStatic
        fun isUsableLocalAddress(address: InetAddress?, prefixLength: Int): Boolean {
            if (address !is Inet4Address || prefixLength < 8 || prefixLength > 31)
                return false
            val bytes: ByteArray = address.address
            if (bytes.size != 4 || address.isAnyLocalAddress ||
                address.isLoopbackAddress || address.isLinkLocalAddress ||
                address.isMulticastAddress
            )
                return false
            if (prefixLength <= 30) {
                val hostMask: Long = (1L shl (32 - prefixLength)) - 1
                val host: Long = ipv4ToLong(bytes) and hostMask
                if (host == 0L || host == hostMask)
                    return false // direccion de red o de broadcast, no un host
            }
            return true
        }

        /**
         * Puerta de enlace real: IPv4 unicast, distinta de la direccion
         * local y dentro de la misma subred. 0.0.0.0 (sin puerta, ruta
         * por defecto on-link de datos moviles) nunca es una puerta.
         */
        @JvmStatic
        fun isUsableGateway(
            gateway: InetAddress?,
            local: InetAddress?,
            prefixLength: Int
        ): Boolean {
            if (gateway !is Inet4Address || local !is Inet4Address ||
                prefixLength < 8 || prefixLength > 31
            )
                return false
            if (gateway.isAnyLocalAddress || gateway.isLoopbackAddress ||
                gateway.isLinkLocalAddress || gateway.isMulticastAddress ||
                gateway == local
            )
                return false
            val mask: Long = if (prefixLength == 0) 0
            else (0xFFFFFFFFL shl (32 - prefixLength)) and 0xFFFFFFFFL
            if ((ipv4ToLong(gateway.address) and mask) !=
                (ipv4ToLong(local.address) and mask)
            )
                return false
            if (prefixLength <= 30) {
                val hostMask: Long = (1L shl (32 - prefixLength)) - 1
                val host: Long = ipv4ToLong(gateway.address) and hostMask
                if (host == 0L || host == hostMask)
                    return false
            }
            return true
        }

        private fun ipv4ToLong(bytes: ByteArray): Long {
            return ((bytes[0].toLong() and 0xFFL) shl 24) or
                    ((bytes[1].toLong() and 0xFFL) shl 16) or
                    ((bytes[2].toLong() and 0xFFL) shl 8) or
                    (bytes[3].toLong() and 0xFFL)
        }

        private fun ifaceHasUsableIpv4(iface: NetworkInterface): Boolean {
            if (!isIfaceConnected(iface))
                return false
            for (ia in iface.interfaceAddresses) {
                if (isUsableLocalAddress(
                        ia.address, ia.networkPrefixLength.toInt()
                    )
                )
                    return true
            }
            return false
        }

        /**
         * Candidatas a red local en orden: la red activa si es LAN,
         * despues WiFi, despues Ethernet/PAN y por ultimo interfaces con
         * nombre de LAN que el transporte no clasifica (punto de acceso
         * propio). Las moviles/VPN quedan fuera siempre.
         */
        @JvmStatic
        fun getLocalLanInterfaces(context: Context?): List<String> {
            val result: List<String> = ArrayList()
            val lanByTransport: Map<String, Boolean> =
                lanInterfacesByTransport(context)
            val nonLan: Set<String> = nonLanInterfacesByTransport(context)

            // Red activa primero si es LAN real.
            if (context != null) {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE)
                        as ConnectivityManager?
                try {
                    if (cm != null && cm.activeNetwork != null) {
                        val props: LinkProperties? =
                            cm.getLinkProperties(cm.activeNetwork)
                        if (props != null &&
                            lanByTransport.containsKey(props.interfaceName)
                        )
                            (result as MutableList<String>).add(
                                props.interfaceName!!
                            )
                    }
                } catch (e: Exception) {
                    Logger.warning("cannot read active network: " + e.message)
                }
            }

            val wifi: List<String> = ArrayList()
            val wired: List<String> = ArrayList()
            for (entry in lanByTransport.entries) {
                if (true == entry.value)
                    (wifi as MutableList<String>).add(entry.key)
                else
                    (wired as MutableList<String>).add(entry.key)
            }
            Collections.sort(wifi)
            Collections.sort(wired)
            for (name in wifi) {
                if (!result.contains(name))
                    (result as MutableList<String>).add(name)
            }
            for (name in wired) {
                if (!result.contains(name))
                    (result as MutableList<String>).add(name)
            }

            // Respaldo por nombre (hotspot propio y similares), solo si el
            // transporte no la ha clasificado como movil/VPN y tiene una
            // IPv4 de LAN usable.
            try {
                val interfaces: Enumeration<NetworkInterface>? =
                    NetworkInterface.getNetworkInterfaces()
                val byName: List<String> = ArrayList()
                while (interfaces != null && interfaces.hasMoreElements()) {
                    val iface: NetworkInterface = interfaces.nextElement()
                    val name: String = iface.name
                    if (result.contains(name) || nonLan.contains(name) ||
                        !isLocalLanInterfaceName(name)
                    )
                        continue
                    if (ifaceHasUsableIpv4(iface))
                        (byName as MutableList<String>).add(name)
                }
                Collections.sort(byName, object : Comparator<String> {
                    override fun compare(a: String, b: String): Int {
                        val rankA = if (isWifiInterfaceName(a)) 0 else 1
                        val rankB = if (isWifiInterfaceName(b)) 0 else 1
                        return if (rankA != rankB) rankA - rankB else a.compareTo(b)
                    }
                })
                (result as MutableList<String>).addAll(byName)
            } catch (e: SocketException) {
                System.errorLogging(e)
            }
            return result
        }

        @JvmStatic
        fun isWifiConnected(context: Context?): Boolean {
            if (context == null)
                return false
            val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE)
                    as ConnectivityManager?
            if (manager == null)
                return false
            try {
                for (network in manager.allNetworks) {
                    val caps: NetworkCapabilities? =
                        manager.getNetworkCapabilities(network)
                    if (caps != null &&
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    )
                        return true
                }
                return false
            } catch (e: Exception) {
                @Suppress("DEPRECATION")
                val info: NetworkInfo? =
                    manager.getNetworkInfo(ConnectivityManager.TYPE_WIFI)
                return info != null && info.isConnected && info.isAvailable
            }
        }

        @JvmStatic
        fun isConnectivityAvailable(context: Context?): Boolean {
            if (context == null)
                return false
            val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE)
                    as ConnectivityManager?
            if (manager == null)
                return false
            @Suppress("DEPRECATION")
            val info: NetworkInfo? = manager.activeNetworkInfo
            return info != null && info.isConnected
        }

        private fun isIfaceConnected(
            networkInterface: NetworkInterface?
        ): Boolean {
            return try {
                networkInterface != null && networkInterface.isUp &&
                        !networkInterface.isLoopback &&
                        networkInterface.interfaceAddresses.isNotEmpty()
            } catch (e: SocketException) {
                false
            }
        }

        /**
         * Interfaces de red local real disponibles (WiFi/LAN), nunca
         * datos moviles ni VPN. Con contexto se clasifica por transporte;
         * sin el, por nombre y direccion usable.
         */
        @JvmStatic
        fun getAvailableInterfaces(context: Context?): List<String> {
            val candidates: List<String> = getLocalLanInterfaces(context)
            val result: List<String> = ArrayList()
            for (name in candidates) {
                try {
                    val iface: NetworkInterface? =
                        NetworkInterface.getByName(name)
                    if (iface != null && ifaceHasUsableIpv4(iface) &&
                        !result.contains(name)
                    )
                        (result as MutableList<String>).add(name)
                } catch (e: SocketException) {
                    System.errorLogging(e)
                }
            }
            return result
        }

        @JvmStatic
        fun getAvailableInterfaces(): List<String> {
            return getAvailableInterfaces(null)
        }
    }
}
