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

import android.os.StrictMode
import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.Network.Protocol
import org.csploit.android.net.metasploit.MsfExploit
import org.csploit.android.net.metasploit.Session
import org.csploit.android.net.reference.Reference
import java.io.BufferedReader
import java.net.InetAddress
import java.util.ArrayList
import java.util.LinkedList
import java.util.Locale
import java.util.regex.Matcher
import java.util.regex.Pattern

open class Target : Comparable<Target> {

    enum class Type {
        NETWORK,
        ENDPOINT,
        REMOTE;

        companion object {
            @JvmStatic
            @Throws(Exception::class)
            fun fromString(typeInput: String?): Type {
                var type: String? = typeInput
                if (type != null) {
                    type = type.trim().lowercase(Locale.US)
                    if (type == "network")
                        return NETWORK

                    else if (type == "endpoint")
                        return ENDPOINT

                    else if (type == "remote")
                        return REMOTE
                }

                throw Exception("Could not deserialize target type from string.")
            }
        }
    }

    open class Port {
        private var protocol: Protocol?
        private var number: Int
        private var service: String? = null
        private var version: String? = null

        constructor(port: Int, proto: Protocol?, service: String?, version: String?) {
            this.number = port
            this.protocol = proto
            this.service = service
            this.version = version
        }

        constructor(port: Int, proto: Protocol?, service: String?) :
                this(port, proto, service, "")

        constructor(port: Int, proto: Protocol?) :
                this(port, proto, "", "")

        override fun toString(): String {
            return String.format(
                "Port: { proto: '%s', number: %d, service: '%s', version: '%s' }",
                protocol.toString(), number,
                if (service == null) "(null)" else service,
                if (version == null) "(null)" else version
            )
        }

        open fun getNumber(): Int {
            return number
        }

        open fun getProtocol(): Protocol? {
            return protocol
        }

        open fun setService(service: String?) {
            this.service = service
        }

        open fun getService(): String? {
            return service
        }

        open fun haveService(): Boolean {
            return service != null && service!!.isNotEmpty()
        }

        open fun setVersion(version: String?) {
            this.version = version
        }

        open fun getVersion(): String? {
            return version
        }

        open fun haveVersion(): Boolean {
            return version != null && version!!.isNotEmpty()
        }

        override fun equals(other: Any?): Boolean {
            if (other == null || other.javaClass != this.javaClass)
                return false
            val p = other as Port
            return (p.number == this.number && p.protocol == this.protocol)
        }

        /**
         * merge data from this port to another
         * @param other
         */
        open fun mergeTo(other: Port) {
            // Solo pisa con datos reales: un re-escaneo sin servicio
            // no debe borrar el servicio/banner ya identificado.
            if (service != null && service!!.isNotEmpty() &&
                service != other.service
            ) {
                other.service = service
            }
            if (version != null && version!!.isNotEmpty() &&
                version != other.version
            ) {
                other.version = version
            }
        }
    }

    open class Exploit {
        @JvmField
        protected var id: String? = null
        @JvmField
        protected var name: String? = null
        @JvmField
        protected var summary: String? = null
        @JvmField
        protected var description: String? = null
        @JvmField
        protected var url: String? = null
        @JvmField
        protected var port: Port? = null
        @JvmField
        protected val references: MutableCollection<Reference> = LinkedList<Reference>()
        @JvmField
        protected var enabled: Boolean = false
        @JvmField
        protected var parent: Target? = null

        constructor()

        constructor(name: String?, url: String?, summary: String?, port: Port?) {
            this.name = name
            this.url = url
            this.summary = summary
            this.port = port
        }

        constructor(name: String?, url: String?, summary: String?) :
                this(name, url, summary, null)

        constructor(name: String?, url: String?) :
                this(name, url, name, null)

        open fun getParent(): Target? {
            return parent
        }

        open fun setParent(parent: Target?) {
            this.parent = parent
        }

        open fun setName(name: String?) {
            this.name = name
        }

        open fun getName(): String? {
            return this.name
        }

        open fun setSummary(summary: String?) {
            this.summary = summary
        }

        open fun getSummary(): String? {
            return summary
        }

        open fun setDescription(description: String?) {
            this.description = description
        }

        open fun getDescription(): String? {
            return this.description
        }

        open fun setId(id: String?) {
            this.id = id
        }

        open fun getId(): String? {
            return id
        }

        open fun setUrl(url: String?) {
            this.url = url
        }

        open fun getUrl(): String? {
            return this.url
        }

        override fun toString(): String {
            return name!!
        }

        open fun getDrawableResourceId(): Int {
            return R.drawable.ic_hex_exploit
        }

        override fun equals(other: Any?): Boolean {
            if (other == null || other.javaClass != this.javaClass)
                return false
            val otherExploit = other as Exploit
            return if (id == null) otherExploit.id == null else id == otherExploit.id
        }

        open fun addReference(ref: Reference) {
            synchronized(references) {
                val it: MutableIterator<Reference> = references.iterator()

                while (it.hasNext()) {
                    if (ref == it.next()) {
                        it.remove()
                        break
                    }
                }

                references.add(ref)
            }
        }

        open fun getReferences(): Collection<Reference> {
            return references
        }

        open fun setEnabled(enabled: Boolean) {
            this.enabled = enabled
        }

        open fun isEnabled(): Boolean {
            return enabled
        }

        open fun setPort(port: Port?) {
            this.port = port
        }
    }

    private var mNetwork: Network? = null
    private var mEndpoint: Endpoint? = null
    private var mPort: Int = 0
    private var mHostname: String? = null
    private var mType: Type? = null
    private var mAddress: InetAddress? = null
    private val mPorts: ArrayList<Port> = ArrayList()
    private var mDeviceType: String? = null
    private var mDeviceOS: String? = null
    private var mAlias: String? = null
    private var mConnected: Boolean = true
    private var mSelected: Boolean = false
    // true solo cuando un escaneo de puertos termino bien en esta
    // sesion: distingue «0 puertos» de «sin escanear». No se serializa
    // en la sesion (el estado persistente vive en DeviceState).
    private var mPortScanCompleted: Boolean = false
    private val exploits: ArrayList<Exploit> = ArrayList<Exploit>()
    private var mSessions: ArrayList<Session> = ArrayList<Session>()

    @Throws(Exception::class)
    constructor(reader: BufferedReader?) {
        mType = Type.fromString(readRequiredLine(reader, "type"))
        mDeviceType = readNullableLine(reader, "device type")
        mDeviceOS = readNullableLine(reader, "device OS")
        mAlias = readNullableLine(reader, "alias")

        if (mType == Type.NETWORK) {
            return
        } else if (mType == Type.ENDPOINT) {
            mEndpoint = Endpoint(reader!!)
        } else if (mType == Type.REMOTE) {
            mHostname = readRequiredLine(reader, "hostname")

            // Validate before any name resolution or later use as a command
            // argument: a crafted session file must not smuggle in an option
            // flag or shell metacharacters through the hostname.
            validateHostname(mHostname)

            // This is needed to avoid NetworkOnMainThreadException
            val policy = StrictMode.ThreadPolicy.Builder().permitAll().build()
            StrictMode.setThreadPolicy(policy)

            mAddress = InetAddress.getByName(mHostname)
        }

        val ports = parseIntField(
            readRequiredLine(reader, "port count"), "port count"
        )

        if (ports < 0 || ports > MAX_PORTS)
            throw Exception(
                "Invalid target: port count " + ports +
                        " is outside the allowed range 0.." + MAX_PORTS + "."
            )

        for (i in 0 until ports) {
            val key = readRequiredLine(reader, "port " + i)
            val parts = Pattern.compile("\\|").split(key, 4)

            if (parts.size < 4)
                throw Exception(
                    "Invalid target: malformed port line " + i +
                            ", expected 'protocol|number|service|version'."
                )

            val number = parseIntField(parts[1], "port number")

            if (number < 0 || number > 65535)
                throw Exception(
                    "Invalid target: port number " + number +
                            " is outside the allowed range 0..65535."
                )

            val port = Port(
                number,
                Protocol.fromString(parts[0]),
                parts[2],
                parts[3]
            )

            mPorts.add(port)
        }
    }

    constructor(net: Network?) {
        setNetwork(net)
    }

    constructor(address: InetAddress?, hardware: ByteArray?) {
        setEndpoint(address, hardware)
    }

    constructor(endpoint: Endpoint?) {
        setEndpoint(endpoint)
    }

    constructor(hostname: String?, port: Int) {
        setHostname(hostname, port)
    }

    open fun serialize(builder: StringBuilder) {
        builder.append(mType).append("\n")
        builder.append(mDeviceType).append("\n")
        builder.append(mDeviceOS).append("\n")
        builder.append(mAlias).append("\n")

        // a network can't be saved in a session file
        if (mType == Type.NETWORK) {
            return
        } else if (mType == Type.ENDPOINT) {
            mEndpoint!!.serialize(builder)
        } else if (mType == Type.REMOTE) {
            builder.append(mHostname).append("\n")
        }

        synchronized(mPorts) {
            builder.append(mPorts.size).append("\n")

            for (p in mPorts) {
                builder.append(p.getProtocol().toString())
                builder.append("|")
                builder.append(p.getNumber())
                builder.append("|")
                if (p.haveService())
                    builder.append(p.getService())
                builder.append("|")
                if (p.haveVersion())
                    builder.append(p.getVersion())
                builder.append("\n")
            }
        }
    }

    open fun setAlias(alias: String?) {
        mAlias = alias?.trim()
    }

    open fun getAlias(): String? {
        return mAlias
    }

    open fun hasAlias(): Boolean {
        return mAlias != null && mAlias!!.isNotEmpty()
    }

    override fun compareTo(other: Target): Int {
        if (mType != other.mType) {
            if (mType == Type.NETWORK) {
                return -1
            } else if (mType == Type.REMOTE) {
                return +1
            } else if (other.mType == Type.NETWORK) {
                return +1
            } else { // another is REMOTE
                return -1
            }
        }
        if (mType == Type.NETWORK) {
            return mNetwork!!.compareTo(other.mNetwork!!)
        } else if (mType == Type.REMOTE) {
            return mHostname!!.compareTo(other.mHostname!!)
        } else {
            try {
                if (mEndpoint!!.getAddress() == System.getNetwork()!!.getGatewayAddress())
                    return -1
                else if (mEndpoint!!.getAddress() ==
                    System.getNetwork()!!.getLocalAddress()
                )
                    return +1
            } catch (e: Exception) {
                System.errorLogging(e)
            }
            return mEndpoint!!.compareTo(other.mEndpoint!!)
        }
    }

    open fun getAddress(): InetAddress? {
        if (mType == Type.ENDPOINT)
            return mEndpoint!!.getAddress()

        else if (mType == Type.REMOTE)
            return mAddress

        else
            return null
    }

    open fun equals(target: Target): Boolean {
        if (mType == target.getType()) {
            if (mType == Type.NETWORK)
                return mNetwork == target.getNetwork()

            else if (mType == Type.ENDPOINT)
                return mEndpoint!!.equals(target.getEndpoint())

            else if (mType == Type.REMOTE)
                return mHostname == target.getHostname()
        }

        return false
    }

    override fun equals(other: Any?): Boolean {
        return other is Target && equals(other)
    }

    open fun getDisplayAddress(): String? {
        if (mType == Type.NETWORK)
            return mNetwork!!.getNetworkRepresentation()

        else if (mType == Type.ENDPOINT)
            return mEndpoint!!.getAddress()!!.hostAddress +
                    if (mPort == 0) "" else ":" + mPort

        else if (mType == Type.REMOTE)
            return mHostname + if (mPort == 0) "" else ":" + mPort

        else
            return "???"
    }

    override fun toString(): String {
        if (hasAlias())
            return mAlias!!

        else
            return getDisplayAddress()!!
    }

    open fun getDescription(): String? {
        if (mType == Type.NETWORK)
            return System.getContext()!!.getString(R.string.network_subnet_mask)

        else if (mType == Type.ENDPOINT) {
            val vendor: String? = System.getMacVendor(mEndpoint!!.getHardware())
            var desc: String = mEndpoint!!.getHardwareAsString()

            if (vendor != null) desc += " - " + vendor

            // Sin WiFi/LAN real no hay puerta ni direccion local que
            // atribuir a ningun objetivo.
            val network: Network? = System.getNetwork()
            if (network != null && network.haveGateway() &&
                mEndpoint!!.getAddress() == network.getGatewayAddress()
            )
                desc += "\n" + System.getContext()!!.getString(R.string.gateway_router)

            else if (network != null &&
                mEndpoint!!.getAddress() == network.getLocalAddress()
            )
                desc += System.getContext()!!.getString(R.string.this_device)

            return desc.trim()
        } else if (mType == Type.REMOTE)
            return mAddress!!.hostAddress

        return ""
    }

    open fun getCommandLineRepresentation(): String? {
        if (mType == Type.NETWORK)
            return mNetwork!!.getNetworkRepresentation()

        else if (mType == Type.ENDPOINT)
            return mEndpoint!!.getAddress()!!.hostAddress

        else if (mType == Type.REMOTE)
            return mHostname

        else
            return "???"
    }

    open fun isRouter(): Boolean {
        try {
            return (mType == Type.ENDPOINT &&
                    mEndpoint!!.getAddress() == System.getNetwork()!!.getGatewayAddress())
        } catch (e: Exception) {
            System.errorLogging(e)
        }

        return false
    }

    open fun getDrawableResourceId(): Int {
        try {
            if (mType == Type.NETWORK)
                return R.drawable.ic_hex_network

            else if (mType == Type.ENDPOINT)
                if (isRouter())
                    return R.drawable.ic_hex_router

                else if (mEndpoint!!.getAddress() ==
                    System.getNetwork()!!.getLocalAddress()
                )
                    return R.drawable.ic_hex_phone

                else
                    return R.drawable.ic_hex_computer

            else if (mType == Type.REMOTE)
                return R.drawable.ic_hex_globe
        } catch (e: Exception) {
            System.errorLogging(e)
        }

        return R.drawable.ic_hex_network
    }

    open fun setNetwork(net: Network?) {
        mNetwork = net
        mType = Type.NETWORK
    }

    open fun setEndpoint(endpoint: Endpoint?) {
        mEndpoint = endpoint
        mType = Type.ENDPOINT
    }

    open fun setEndpoint(address: InetAddress?, hardware: ByteArray?) {
        mEndpoint = Endpoint(address, hardware)
        mType = Type.ENDPOINT
    }

    open fun setHostname(hostname: String?, port: Int) {
        mHostname = hostname
        mPort = port
        mType = Type.REMOTE

        try {
            // This is needed to avoid NetworkOnMainThreadException
            val policy = StrictMode.ThreadPolicy.Builder().permitAll().build()
            StrictMode.setThreadPolicy(policy)

            mAddress = InetAddress.getByName(mHostname)
        } catch (e: Exception) {
            Logger.debug(e.toString())
        }
    }

    open fun setConneced(conneced: Boolean) {
        mConnected = conneced
    }

    open fun isConnected(): Boolean {
        return mConnected
    }

    open fun setSelected(value: Boolean) {
        mSelected = value
    }

    open fun isSelected(): Boolean {
        return mSelected
    }

    open fun setPortScanCompleted(completed: Boolean) {
        mPortScanCompleted = completed
    }

    open fun isPortScanCompleted(): Boolean {
        return mPortScanCompleted
    }

    open fun getType(): Type? {
        return mType
    }

    open fun getNetwork(): Network? {
        return mNetwork
    }

    open fun getEndpoint(): Endpoint? {
        return mEndpoint
    }

    open fun setPort(port: Int) {
        mPort = port
    }

    open fun getPort(): Int {
        return mPort
    }

    open fun getHostname(): String? {
        return mHostname
    }

    open fun addOpenPort(port: Port) {
        var notifyList = false
        synchronized(mPorts) {
            var existing: Port? = null
            for (p in mPorts) {
                if (p == port) {
                    existing = p
                    break
                }
            }

            if (existing != null) {
                port.mergeTo(existing)
            } else {
                mPorts.add(port)
                notifyList = true
            }
        }
        if (notifyList)
            System.notifyTargetListChanged(this)
    }

    open fun addOpenPort(port: Int, protocol: Protocol?) {
        addOpenPort(Port(port, protocol))
    }

    open fun addOpenPort(port: Int, protocol: Protocol?, service: String?) {
        addOpenPort(Port(port, protocol, service))
    }

    open fun getOpenPorts(): List<Port> {
        synchronized(mPorts) {
            return mPorts.clone() as List<Port>
        }
    }

    open fun hasOpenPorts(): Boolean {
        synchronized(mPorts) {
            return mPorts.isNotEmpty()
        }
    }

    open fun hasOpenPortsWithService(): Boolean {
        synchronized(mPorts) {
            if (mPorts.isNotEmpty()) {
                for (p in mPorts) {
                    if (p.getService() != null && p.getService()!!.isNotEmpty())
                        return true
                }
            }
        }

        return false
    }

    open fun hasOpenPort(port: Int): Boolean {
        synchronized(mPorts) {
            for (p in mPorts) {
                if (p.getNumber() == port)
                    return true
            }
        }

        return false
    }

    open fun setDeviceType(type: String?) {
        mDeviceType = type
    }

    open fun getDeviceType(): String? {
        return mDeviceType
    }

    open fun setDeviceOS(os: String?) {
        mDeviceOS = os
    }

    open fun getDeviceOS(): String? {
        return mDeviceOS
    }

    open fun addExploit(exploit: Exploit) {

        exploit.setParent(this)

        synchronized(exploits) {
            val it: MutableIterator<Exploit> = exploits.iterator()

            while (it.hasNext()) {
                if (exploit == it.next()) {
                    it.remove()
                    break
                }
            }

            exploits.add(exploit)
        }
    }

    open fun getExploits(): Collection<Exploit> {
        return exploits
    }

    open fun hasExploits(): Boolean {
        return exploits.size > 0
    }

    open fun hasMsfExploits(): Boolean {

        synchronized(exploits) {
            for (e in exploits) {
                if (e is MsfExploit)
                    return true
            }
        }

        return false
    }

    open fun getSessions(): ArrayList<Session> {
        return mSessions
    }

    open fun addSession(s: Session) {
        if (!mSessions.contains(s))
            mSessions.add(s)
    }

    companion object {
        private const val MAX_PORTS = 4096
        private const val MAX_LINE_LENGTH = 8192
        // Hostname or IPv4 literal: labels of 1-63 letters/digits/hyphens, never
        // starting or ending with a hyphen, dot-separated, 253 chars at most.
        // In particular this rejects a leading '-' or '.', empty labels ("a..b")
        // and shell/option metacharacters in a deserialized REMOTE target.
        private val HOSTNAME_PATTERN: Pattern = Pattern.compile(
            "^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?" +
                    "(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
        )
        private val IPV4_LIKE_PATTERN: Pattern = Pattern.compile("^[0-9.]+$")

        @JvmStatic
        fun getFromString(stringInput: String?): Target? {
            val PARSE_PATTERN: Pattern = Pattern.compile(
                "^(([a-z]+)://)?([0-9a-z\\-\\.]+)(:([\\d]+))?[0-9a-z\\-\\./]*$",
                Pattern.CASE_INSENSITIVE
            )
            val IP_PATTERN: Pattern = Pattern.compile(
                "^[\\d]{1,3}\\.[\\d]{1,3}\\.[\\d]{1,3}\\.[\\d]{1,3}$"
            )

            var matcher: Matcher
            var target: Target? = null
            var string: String? = stringInput

            try {
                if (string == null || string.trim().isEmpty())
                    return null

                string = string.trim()

                matcher = PARSE_PATTERN.matcher(string)
                if (matcher.find()) {
                    var protocol: String? = matcher.group(2)
                    val address: String? = matcher.group(3)
                    var sport: String? = matcher.group(4)

                    protocol = protocol?.lowercase(Locale.US)
                    sport = sport?.substring(1)

                    // A leading '-' would be read as an option flag by the native
                    // tools this address is later passed to; never accept it.
                    if (address != null && address.startsWith("-"))
                        return null

                    if (address != null) {
                        // attempt to get the port from the protocol or the specified one
                        var port = 0

                        if (sport != null)
                            port = Integer.parseInt(sport)

                        else if (protocol != null)
                            port = System.getPortByProtocol(protocol)

                        if (port < 0 || port > 65535)
                            return null

                        // determine if the 'address' part is an ip address or a host name
                        if (IP_PATTERN.matcher(address).find()) {
                            // internal ip address
                            if (System.getNetwork()!!.isInternal(address)) {
                                target = Target(Endpoint(address, null as String?))
                                target.setPort(port)
                            }
                            // external ip address, return as host name
                            else {
                                target = Target(address, port)
                            }
                        }
                        // found a host name
                        else
                            target = Target(address, port)
                    }
                }
            } catch (e: Exception) {
                System.errorLogging(e)
            }

            // determine if the target is reachable.
            if (target != null) {
                try {
                    // This is needed to avoid NetworkOnMainThreadException
                    val policy =
                        StrictMode.ThreadPolicy.Builder().permitAll().build()
                    StrictMode.setThreadPolicy(policy)

                    InetAddress.getByName(target.getCommandLineRepresentation())
                } catch (e: Exception) {
                    target = null
                }
            }

            return target
        }

        @Throws(Exception::class)
        private fun readRequiredLine(reader: BufferedReader?, field: String): String {
            if (reader == null)
                throw Exception("Cannot deserialize target: reader is null.")

            val line: String? = reader.readLine()

            if (line == null)
                throw Exception("Truncated target: missing " + field + " line.")

            if (line.length > MAX_LINE_LENGTH)
                throw Exception(
                    "Invalid target: " + field + " line exceeds " +
                            MAX_LINE_LENGTH + " characters."
                )

            return line
        }

        @Throws(Exception::class)
        private fun readNullableLine(reader: BufferedReader?, field: String): String? {
            val line = readRequiredLine(reader, field)
            return if (line == "null") null else line
        }

        @Throws(Exception::class)
        private fun parseIntField(value: String, field: String): Int {
            try {
                return Integer.parseInt(value.trim())
            } catch (e: NumberFormatException) {
                throw Exception(
                    "Invalid target: " + field + " is not a number: '" + value + "'."
                )
            }
        }

        @Throws(Exception::class)
        private fun validateHostname(hostname: String?) {
            if (hostname == null || hostname == "null" || hostname.isEmpty())
                throw Exception("Invalid remote target: missing hostname.")

            if (!HOSTNAME_PATTERN.matcher(hostname).matches())
                throw Exception(
                    "Invalid remote target hostname: '" + hostname + "'."
                )

            // A digits-and-dots value is an IPv4 literal, not a hostname: each
            // octet must be in range so e.g. 999.1.1.1 cannot slip through as a name.
            if (IPV4_LIKE_PATTERN.matcher(hostname).matches()) {
                val octets = Pattern.compile("\\.").split(hostname, -1)

                if (octets.size != 4)
                    throw Exception(
                        "Invalid remote target IPv4 address: '" + hostname + "'."
                    )

                for (octet in octets) {
                    if (octet.length > 3 || Integer.parseInt(octet) > 255)
                        throw Exception(
                            "Invalid remote target IPv4 address: '" + hostname + "'."
                        )
                }
            }
        }
    }
}
