package org.csploit.android.net.metasploit

import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.Target
import java.io.IOException
import java.net.UnknownHostException
import java.util.regex.Pattern

/**
 * Store info about an opened MSF session
 * References: https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/rpc/v10/rpc_session.rb#L14
 */
open class Session : Thread {

    @JvmField
    protected val mJobId: Int
    @JvmField
    protected val mType: String?
    @JvmField
    protected val mExploit: MsfExploit?
    @JvmField
    protected val mPayload: Payload?
    @JvmField
    protected val mDescription: String?
    @JvmField
    protected val mInfo: String?
    @JvmField
    protected val mHost: String?
    @JvmField
    protected val mPort: Int
    @JvmField
    protected val mTargetHost: String?
    @JvmField
    protected val mUsername: String?
    @JvmField
    protected val mUuid: String?
    @JvmField
    protected val mTarget: Target
    @JvmField
    protected var mRunning: Boolean = true
    /** Cuando la app vio la sesión por primera vez (duración). */
    @JvmField
    protected val mOpenedAt: Long = java.lang.System.currentTimeMillis()

    @Throws(UnknownHostException::class)
    constructor(id: Int?, map: Map<String, Any>) {
        val via_exploit = map["via_exploit"] as String?
        val via_payload = map["via_payload"] as String?
        var tTmp: Target?
        var eTmp: MsfExploit? = null
        var pTmp: Payload? = null

        mJobId = id!!
        mType = map["type"] as String?
        mDescription = map["desc"] as String?
        mInfo = map["info"] as String?
        mHost = map["session_host"] as String?
        mPort = map["session_port"] as Int
        mTargetHost = map["target_host"] as String?
        mUsername = map["username"] as String?
        mUuid = map["uuid"] as String?

        // Search my Target
        tTmp = System.getTargetByAddress(mTargetHost)
        if (tTmp == null)
            throw UnknownHostException("no target matches `" + mTargetHost + "'")
        mTarget = tTmp

        // Search my exploit
        if (via_exploit != null && via_exploit.isNotEmpty()) {
            for (e in mTarget.getExploits()) {
                if (e is MsfExploit && e.getName() == via_exploit) {
                    eTmp = e
                    break
                }
            }
        }
        mExploit = eTmp

        // Search my payload
        if (mExploit != null && via_payload != null && via_payload.isNotEmpty()) {
            for (p in mExploit.getPayloads())
                if (p.getName() == via_payload) {
                    pTmp = p
                    break
                }
        }
        mPayload = pTmp
    }

    open fun stopSession() {
        try {
            synchronized(this) {
                // skip if already stopped
                if (!mRunning)
                    return

                // require msfrpcd to stop the session
                val client: RPCClient? = System.getMsfRpc()
                if (client != null)
                    client.call("session.stop", mJobId)

                // interrupt myself
                if (isAlive)
                    this.interrupt()
                mRunning = false
            }
        } catch (e: RPCClient.MSFException) {
            Logger.warning("cannot stop session #" + mJobId)
            System.errorLogging(e)
        } catch (e: IOException) {
            Logger.warning("cannot stop session #" + mJobId)
            System.errorLogging(e)
        }
    }

    override fun equals(other: Any?): Boolean {
        if (other == null || other.javaClass != this.javaClass)
            return false
        val otherSession = other as Session
        if (mUuid != null && otherSession.mUuid != null)
            return mUuid == otherSession.mUuid
        return mJobId == otherSession.mJobId
    }

    open fun getJobId(): Int {
        return mJobId
    }

    open fun getHost(): String? {
        return mHost
    }

    open fun getPort(): Int {
        return mPort
    }

    open fun getTargetHost(): String? {
        return mTargetHost
    }

    open fun getUsername(): String? {
        return mUsername
    }

    open fun isRunning(): Boolean {
        return mRunning
    }

    open fun getOpenedAt(): Long {
        return mOpenedAt
    }

    override fun toString(): String {
        return mDescription!!
    }

    open fun getExploit(): MsfExploit? {
        return mExploit
    }

    open fun getPayload(): Payload? {
        return mPayload
    }

    open fun getTarget(): Target {
        return mTarget
    }

    open fun getUuid(): String? {
        return mUuid
    }

    open fun getType(): String? {
        return mType
    }

    open fun getDescription(): String? {
        return mDescription
    }

    open fun getInfo(): String? {
        return mInfo
    }

    open fun getResourceId(): Int {
        return R.drawable.ic_hex_sessions
    }

    // nothing to do here
    override fun run() {
    }

    open fun haveShell(): Boolean {
        return false
    }

    open fun isMeterpreter(): Boolean {
        return false
    }

    companion object {
        @JvmField
        val WINDOWS_HASH: Pattern =
            Pattern.compile("^[^:]+:[0-9]+:[a-f0-9]+:[a-f0-9]+:")
        @JvmField
        val WINDOWS_GET_NTLM_HASH: Pattern =
            Pattern.compile("^[^:]+:[0-9]+:[a-f0-9]+:([a-f0-9]+):")
        @JvmField
        val WINDOWS_GET_LM_HASH: Pattern =
            Pattern.compile("^[^:]+:[0-9]+:([a-f0-9]+):[a-f0-9]+:")

        @JvmField
        val LINUX_HASH: Pattern =
            Pattern.compile("^([^:]+):\\$[123456][axy]?(\\\$round=[0-9]+)?(\\$[a-zA-Z0-9]+)?\\$([^:]+):")
        @JvmField
        val LINUX_GET_HASH: Pattern =
            Pattern.compile("^[^:]+:(\\$[^:]+):")
        @JvmField
        val LINUX_GET_USERNAME: Pattern =
            Pattern.compile("^([^:]+):")
    }
}
