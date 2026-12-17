package org.csploit.android.helpers

import org.apache.commons.compress.utils.IOUtils
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.tools.Ip
import java.io.BufferedReader
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStreamReader
import java.net.InetAddress
import java.util.regex.Pattern

/**
 * A class that provide some useful network-related static methods
 */
class NetworkHelper {
    companion object {
        /**
         * translate an OUI to it's integer representation
         * @param macAddress the 6-byte array that represent a mac address
         * @return the OUI integer
         */
        @JvmStatic
        fun getOUICode(macAddress: ByteArray): Int {
            return (macAddress[0].toInt() shl 16) or (macAddress[1].toInt() shl 8) or macAddress[2].toInt()
        }

        /**
         * translate an OUI to it's integer representation
         * @param hexOui a string that hold OUI in hexadecimal form ( e.g. "ACDE48" )
         * @return the OUI integer
         */
        @JvmStatic
        fun getOUICode(hexOui: String?): Int {
            return Integer.parseInt(hexOui, 16)
        }

        /**
         * compare two byte[] comparing their length and each of their values.
         * @return -1 if `a` is less than `b`, 0 if are equals, +1 if `a` is greater than `b`
         */
        @JvmStatic
        fun compareByteArray(a: ByteArray, b: ByteArray): Int {
            var result: Int

            result = a.size - b.size

            if (result != 0) {
                return result
            }

            for (i in a.indices) {
                result = (a[i].toShort().toInt() and 0xFF) - (b[i].toShort().toInt() and 0xFF)
                if (result != 0) {
                    return result
                }
            }

            return 0
        }

        /**
         * compare two [InetAddress]
         * @return -1 if `a` is less than `b`, 0 if are equals, +1 if `a` is greater than `b`
         */
        @JvmStatic
        fun compareInetAddresses(a: InetAddress, b: InetAddress): Int {
            return compareByteArray(a.getAddress(), b.getAddress())
        }

        @JvmStatic
        fun getIfaceGateway(iface: String?): String? {
            if (iface == null)
                return null
            val pattern = Pattern.compile(
                String.format("^%s\\t+00000000\\t+([0-9A-F]{8})", Pattern.quote(iface)),
                Pattern.CASE_INSENSITIVE
            )
            var reader: BufferedReader? = null
            var line: String?

            try {
                reader = BufferedReader(InputStreamReader(FileInputStream("/proc/net/route")))

                while (reader.readLine().also { line = it } != null) {
                    val matcher = pattern.matcher(line)
                    if (!matcher.find()) {
                        continue
                    }
                    val rawAddress = matcher.group(1)
                    val sb = StringBuilder()
                    var i = 6
                    while (true) {
                        val part = rawAddress.substring(i, i + 2)
                        sb.append(Integer.parseInt(part, 16))
                        if (i > 0) {
                            sb.append('.')
                        } else {
                            break
                        }
                        i -= 2
                    }
                    val res = sb.toString()
                    // 0.0.0.0 es una ruta por defecto on-link (tipica de datos
                    // moviles punto a punto), no una puerta de enlace.
                    if ("0.0.0.0" == res)
                        continue
                    Logger.debug("found system default gateway for interface " + iface + ": " + res)
                    return res
                }
            } catch (e: IOException) {
                System.errorLogging(e)
            } finally {
                IOUtils.closeQuietly(reader)
            }

            Logger.warning("falling back to ip")

            return getIfaceGatewayUsingIp(iface)
        }

        private fun getIfaceGatewayUsingIp(iface: String?): String? {
            if (!System.isCoreInitialized()) {
                // Sin daemon root, Shizuku (shell) si puede leer las rutas:
                // camino real del proveedor de privilegios, con la lista
                // blanca del UserService. Si Shizuku no esta activo, null.
                if (iface == null)
                    return null
                val routes = PrivilegeProvider.execShell(
                    arrayOf("ip", "route", "show", "dev", iface)
                )
                if (routes == null)
                    return null
                val matcher = Pattern.compile(
                    "^default via ([0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)",
                    Pattern.MULTILINE
                ).matcher(routes)
                if (!matcher.find() || "0.0.0.0" == matcher.group(1))
                    return null
                return matcher.group(1)
            }

            val sb = StringBuilder()

            try {
                val process = System.getTools().ip.getGatewayForIface(iface, object : Ip.GatewayReceiver() {
                    override fun onGatewayFound(gateway: String?) {
                        sb.append(gateway)
                    }
                })
                process.join()
            } catch (e: ChildManager.ChildNotStartedException) {
                System.errorLogging(e)
            } catch (e: InterruptedException) {
                System.errorLogging(e)
            }

            return if (sb.length > 0) sb.toString() else null
        }
    }
}
