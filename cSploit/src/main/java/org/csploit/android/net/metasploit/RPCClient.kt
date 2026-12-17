package org.csploit.android.net.metasploit

import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.msgpack.MessagePack
import org.msgpack.MessageTypeException
import org.msgpack.packer.Packer
import org.msgpack.type.Value
import org.msgpack.type.ValueType
import org.msgpack.unpacker.Converter
import org.msgpack.unpacker.Unpacker
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.URL
import java.net.URLConnection
import java.net.UnknownHostException
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.ArrayList
import java.util.HashMap
import java.util.StringTokenizer
import java.util.concurrent.locks.Lock
import java.util.concurrent.locks.ReentrantLock
import java.util.regex.Matcher
import java.util.regex.Pattern
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

//TODO: add license and write down that we had taken part of this code from armitage

@Suppress("UNCHECKED_CAST", "PLATFORM_CLASS_MAPPED_TO_KOTLIN")
open class RPCClient {
    private var u: URL? = null
    private var huc: URLConnection? = null
    private var token: String? = null
    private val callCache: MutableMap<Any?, Any?> = HashMap<Any?, Any?>()
    private val lock: Lock = ReentrantLock()
    private val mRemote: Boolean

    private val mLoopback: Boolean

    /**
     * Fase 2: TLS obligatorio. En loopback se acepta el certificado
     * autofirmado que msfrpcd genera por instalación (no hay CA que lo
     * firme; el riesgo residual es un proceso local que ocupe el puerto
     * antes que nuestro hijo, mitigado en MsfRpcdService conectando solo
     * tras el Ready propio y con contraseña aleatoria desconocida para
     * terceros). Fuera de loopback se usa la verificación por defecto de
     * Android: cadena válida + hostname, sin trust managers permisivos.
     */
    @Throws(IOException::class, MSFException::class)
    constructor(
        host: String,
        username: String?,
        password: String?,
        port: Int,
        ssl: Boolean
    ) {
        if (!ssl)
            throw IOException("msfrpcd without TLS is not allowed")
        mLoopback = isLoopbackHost(host)
        u = URL("https", host, port, "/api/")

        if (msgpack == null)
            msgpack = MessagePack()

        login(username, password)

        mRemote = !(host == "127.0.0.1" || System.getNetwork()!!.isInternal(host))
    }

    private var mLoopbackTls: SSLSocketFactoryHolder? = null

    // Holder perezoso para no crear el SSLContext en cada llamada.
    private class SSLSocketFactoryHolder {
        @JvmField
        val factory: javax.net.ssl.SSLSocketFactory

        @Throws(IOException::class)
        constructor() {
            try {
                val trustManagers = arrayOf<TrustManager>(
                    object : X509TrustManager {
                        @Throws(CertificateException::class)
                        override fun checkClientTrusted(
                            chain: Array<X509Certificate>?,
                            authType: String?
                        ) {
                            throw CertificateException(
                                "client certificates not accepted"
                            )
                        }

                        @Throws(CertificateException::class)
                        override fun checkServerTrusted(
                            chain: Array<X509Certificate>?,
                            authType: String?
                        ) {
                            // Solo loopback (ver constructor): msfrpcd local usa un
                            // certificado autofirmado generado en el dispositivo.
                            if (chain == null || chain.isEmpty())
                                throw CertificateException("empty certificate chain")
                        }

                        override fun getAcceptedIssuers(): Array<X509Certificate> {
return emptyArray()
                        }
                    }
                )
                val context = SSLContext.getInstance("TLS")
                context.init(null, trustManagers, SecureRandom())
                factory = context.socketFactory
            } catch (e: Exception) {
                throw IOException("cannot create loopback TLS context", e)
            }
        }
    }

    @Throws(IOException::class)
    protected open fun writeCall(methodName: String?, args: Array<Any?>) {
        huc = u!!.openConnection()
        if (huc is HttpsURLConnection && mLoopback) {
            val https = huc as HttpsURLConnection
            if (mLoopbackTls == null)
                mLoopbackTls = SSLSocketFactoryHolder()
            https.sslSocketFactory = mLoopbackTls!!.factory
            https.hostnameVerifier = object : HostnameVerifier {
                override fun verify(hostname: String?, session: SSLSession?): Boolean {
                    return isLoopbackHost(hostname)
                }
            }
        }
        // Fuera de loopback: SSLSocketFactory y HostnameVerifier por
        // defecto de Android (cadena + hostname), sin tocar.
        huc!!.doOutput = true
        huc!!.doInput = true
        huc!!.useCaches = false
        huc!!.connectTimeout = 10000
        huc!!.setRequestProperty("Content-Type", "binary/message-pack")
        huc!!.readTimeout = 0
        val os: OutputStream = huc!!.getOutputStream()
        val pk: Packer = msgpack!!.createPacker(os)
        pk.writeArrayBegin(args.size + 1)
        pk.write(methodName)
        for (arg in args)
            pk.write(arg)
        pk.writeArrayEnd()
        pk.close()
        os.close()
    }

    //IOExceptions for data connection, Runtime Exception for msgpack errors
    @Throws(IOException::class, MsgpackException::class)
    protected open fun readResp(): Value {
        val `is`: InputStream = huc!!.getInputStream()
        var unpk: Unpacker? = null
        try {
            unpk = msgpack!!.createUnpacker(`is`)
            return unpk.readValue()
        } catch (ioe: IOException) { // RuntimeExceptions for msgpack stuff.
            throw MsgpackException(ioe)
        } finally {
            if (unpk != null)
                unpk.close()
        }
    }

    @Throws(IOException::class, MsgpackException::class, MSFException::class)
    protected open fun exec(methname: String?, params: Array<Any?>): Map<Any?, Any?> {
        var response: Any? = null
        try {
            synchronized(this) {
                lock.lock()
                writeCall(methname, params)
                response = readResp()
            }
        } finally {
            lock.unlock()
        }
        response = unMsg(response as Value)
        if (response is Map<*, *>) {
            return response as Map<Any?, Any?>
        } else {
            val temp: MutableMap<Any?, Any?> = HashMap<Any?, Any?>()
            temp["response"] = response
            return temp
        }
    }

    @Throws(IOException::class, MSFException::class)
    private fun login(username: String?, password: String?) {
        try {
            /* login to msf server */
            var results: Map<Any?, Any?> =
                exec("auth.login", arrayOf<Any?>(username, password))

            /* Fase 2: el token vive solo en memoria (campo de esta
               instancia); nunca se guarda en disco ni se registra. */
            val tempToken = results["token"].toString()

            /* generate a non-expiring token and use that */
            results = exec("auth.token_generate", arrayOf<Any?>(tempToken))
            token = results["token"].toString()

            /* invalidate the temporary login token right away */
            try {
                exec("auth.logout", arrayOf<Any?>(tempToken))
            } catch (ignored: Exception) {
                // Si el servidor no soporta logout, el token temporal caduca
                // solo por inactividad; el permanente sigue en memoria.
            }
        } catch (me: MsgpackException) {
            throw IOException(me)
        }
    }

    /** Caches certain calls and checks cache for re-executing them.
     * If not cached or not cacheable, calls exec. */
    @Throws(IOException::class, MSFException::class, MsgpackException::class)
    private fun cacheExecute(methodName: String, params: Array<Any?>): Any? {
        if (methodName == "module.info" || methodName == "module.options" ||
            methodName == "module.compatible_payloads" || methodName == "core.version"
        ) {
            val keysb = StringBuilder(methodName)

            for (o in params)
                keysb.append(o.toString())

            val key = keysb.toString()
            var result: Any? = callCache[key]

            if (result != null)
                return result

            result = exec(methodName, params)
            callCache[key] = result
            return result
        }
        return exec(methodName, params)
    }

    @Throws(IOException::class, MSFException::class)
    open fun call(method: String): Any? {
        try {
            val tmp = arrayOf<Any?>(token)
            return cacheExecute(method, tmp)
        } catch (me: MsgpackException) {
            throw IOException(me)
        }
    }

    @Throws(IOException::class, MSFException::class)
    open fun call(method: String, vararg args: Any?): Any? {
        try {
            val local_array = arrayOfNulls<Any?>(args.size + 1)
            local_array[0] = token
            java.lang.System.arraycopy(args, 0, local_array, 1, args.size)
            return cacheExecute(method, local_array)
        } catch (me: MsgpackException) {
            throw IOException(me)
        }
    }

    open fun updateSessions() {
        val openSessions: MutableMap<Int, Map<String, Any>>
        val ids: Array<Int>

        try {
            openSessions = call("session.list") as MutableMap<Int, Map<String, Any>>
            ids = openSessions.keys.toTypedArray()

            val seen: MutableSet<String> = java.util.HashSet<String>()
            for (id in ids) {
                try {
                    val type = openSessions[id]!!["type"] as String?
                    val uuid = openSessions[id]!!["uuid"] as String?
                    var s: Session? = null
                    // No crear otro ShellSession (otro hilo) si la sesión
                    // ya se conoce: se reutiliza la existente.
                    for (known in org.csploit.android.core.System.getTargets()) {
                        for (existing in known.getSessions()) {
                            if (uuid != null && uuid == existing.getUuid() ||
                                uuid == null &&
                                existing.getJobId() == id
                            ) {
                                s = existing
                                break
                            }
                        }
                        if (s != null)
                            break
                    }
                    if (s != null) {
                        seen.add(
                            if (s.getUuid() != null) s.getUuid()!!
                            else "job:" + s.getJobId()
                        )
                        continue
                    }
                    if ("shell" == type) {
                        s = ShellSession(id, openSessions[id]!!)
                    } else if ("meterpreter" == type) {
                        //TODO
                        s = Session(id, openSessions[id]!!)
                    } else {
                        s = Session(id, openSessions[id]!!)
                    }
                    // La sesión pertenece a su objetivo real, no al que
                    // esté seleccionado en pantalla.
                    if (s.getTarget() != null)
                        s.getTarget().addSession(s)
                    seen.add(
                        if (s.getUuid() != null) s.getUuid()!!
                        else "job:" + s.getJobId()
                    )
                } catch (e: UnknownHostException) {
                    Logger.info(e.message)
                }
            }
            // session.list respondió: lo que ya no lista Metasploit
            // no sigue «Activo» en la app.
            for (target in org.csploit.android.core.System.getTargets()) {
                val it: MutableIterator<Session> =
                    target.getSessions().iterator()
                while (it.hasNext()) {
                    val old: Session = it.next()
                    val key = if (old.getUuid() != null) old.getUuid()!!
                    else "job:" + old.getJobId()
                    if (!seen.contains(key))
                        it.remove()
                }
            }
        } catch (e: IOException) {
            e.printStackTrace()
        } catch (e: MSFException) {
            e.printStackTrace()
        }
    }

    open fun isRemote(): Boolean {
        return mRemote
    }

    /**
     * Fase 2: cierra la sesión RPC (auth.logout si el servidor lo
     * soporta) y borra el token de memoria. Llamar al desconectar; el
     * token no debe sobrevivir a la conexión ni copiarse a disco/logs.
     */
    open fun close() {
        val current: String? = token
        token = null
        callCache.clear()
        if (current != null) {
            try {
                exec("auth.logout", arrayOf<Any?>(current))
            } catch (ignored: Exception) {
            }
        }
    }

    open fun isConnected(): Boolean {
        return try {
            exec("core.version", arrayOf<Any?>())
            true
        } catch (e: MSFException) {
            false
        } catch (e: MsgpackException) {
            false
        } catch (e: IOException) {
            false
        }
    }

    // Errors from server
    open class MSFException(message: String?) : Exception(message)

    //Errors from msgpack
    private class MsgpackException(ex: Exception?) : Exception(ex)

    /**
     * Decodes a response recursively from MessagePackObject to a normal Java object
     * @param src MessagePack response
     * @return decoded object
     */
    @Throws(MsgpackException::class, MSFException::class)
    private fun unMsg(src: Value): Any? {
        var out: Any? = src
        var i: Iterator<*>
        try {
            val conv = Converter(msgpack, src)
            when (src.type) {
                ValueType.MAP -> {
                    val hout: MutableMap<Any?, Any?> = HashMap<Any?, Any?>(conv.readMapBegin())
                    i = conv.iterator() as Iterator<Value>
                    try {
                        while (i.hasNext())
                            (hout as MutableMap<Any?, Any?>)[unMsg(i.next() as Value)] =
                                unMsg(i.next() as Value)
                    } catch (mte: MessageTypeException) {
                        //FIXME: https://github.com/muga/msgpack-java-0.7/issues/2
                    } finally {
                        conv.readMapEnd(false)
                    }
                    out = hout
                    // special snippet for msfrpcd exceptions handling
                    if (hout.containsKey("error") && hout.containsKey("error_class")) {
                        val msfex = MSFException(hout["error_message"] as String?)
                        val trace = ArrayList<StackTraceElement>()
                        var trace_a: Array<StackTraceElement>
                        var file: String
                        var filename: String
                        var func: String
                        var line: Int
                        var matcher: Matcher
                        for (str in hout["error_backtrace"] as ArrayList<String>) {
                            try {
                                val strTok = StringTokenizer(str, ":")
                                if (strTok.countTokens() != 3)
                                    throw RuntimeException("more then 2 ':'")
                                file = strTok.nextToken()
                                matcher = GET_FILENAME.matcher(file)
                                if (!matcher.find())
                                    throw RuntimeException("cannot find filename")
                                filename = matcher.group()
                                line = Integer.parseInt(strTok.nextToken())
                                func = strTok.nextToken()
                                matcher = GET_FUNC.matcher(func)
                                if (!matcher.find())
                                    throw RuntimeException("cannot find method name")
                                trace.add(
                                    StackTraceElement(
                                        filename, matcher.group(1), file, line
                                    )
                                )
                            } catch (e: Exception) {
                                Logger.warning(
                                    "cannot parse \"" + str + "\" as stack trace"
                                )
                                System.errorLogging(e)
                            }
                        }
trace_a = trace.toTypedArray()
                        msfex.stackTrace = trace_a
                        throw msfex
                    }
                }
                ValueType.ARRAY -> {
                    out = ArrayList<Any?>(conv.readArrayBegin())
                    i = conv.iterator() as Iterator<Value>
                    try {
                        while (i.hasNext())
                            (out as ArrayList<Any?>).add(unMsg(i.next() as Value))
                    } catch (mte: MessageTypeException) {
                        //FIXME: https://github.com/muga/msgpack-java-0.7/issues/2
                    } finally {
                        conv.readArrayEnd(false)
                    }
                }
                ValueType.BOOLEAN -> {
                    out = conv.readBoolean()
                }
                ValueType.FLOAT -> {
                    out = conv.readFloat()
                }
                ValueType.INTEGER -> {
                    out = conv.readInt()
                }
                ValueType.NIL -> {
                    conv.readNil()
                    out = null
                }
                ValueType.RAW -> {
                    out = conv.readString()
                }
                else -> {
                }
            }
        } catch (ioe: IOException) {
            throw MsgpackException(ioe)
        } catch (mte: MessageTypeException) {
            throw MsgpackException(mte)
        }
        return out
    }

    companion object {
        @Volatile
        private var msgpack: MessagePack? = null

        private val GET_FILENAME: Pattern = Pattern.compile("[^/]+$")
        private val GET_FUNC: Pattern = Pattern.compile("`([^']+)")

        // Package-private en Java.
        @JvmStatic
        internal fun isLoopbackHost(host: String?): Boolean {
            return "127.0.0.1" == host || "::1" == host ||
                    "localhost".equals(host, ignoreCase = true)
        }
    }
}
