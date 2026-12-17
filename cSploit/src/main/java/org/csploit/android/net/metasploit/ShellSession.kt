package org.csploit.android.net.metasploit

import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.tools.Raw
import java.io.IOException
import java.net.UnknownHostException
import java.util.Stack
import java.util.UUID
import java.util.concurrent.TimeoutException

/**
 * Extends Session with some method to read and write to shell
 * part of this code is taken from armitage
 */
open class ShellSession : Session {

    abstract class RpcShellReceiver : Raw.RawReceiver() {

        abstract fun onRpcClosed()
        abstract fun onTimedOut()
    }

    protected class CmdAndReceiver(
        @JvmField val command: String,
        @JvmField val receiver: RpcShellReceiver?
    )

    @JvmField
    protected val mCommands: Stack<CmdAndReceiver> = Stack<CmdAndReceiver>()

    @Throws(UnknownHostException::class)
    constructor(id: Int?, map: Map<String, Any>) : super(id, map) {
        start()
    }

    @Suppress("UNCHECKED_CAST")
    @Throws(
        TimeoutException::class, IOException::class,
        RPCClient.MSFException::class, InterruptedException::class
    )
    protected open fun processCommand(cmd: CmdAndReceiver) {
        val token = UUID.randomUUID().toString()
        val buffer = StringBuilder()
        var tokenFound: Boolean? = false
        var newline: Int
        var timeout: Long
        val client: RPCClient? = System.getMsfRpc()

        if (client == null) {
            if (cmd.receiver != null)
                cmd.receiver.onRpcClosed()
            throw IOException("RPC Client unavailable")
        }

        // send command
        client.call(
            "session.shell_write", mJobId,
            cmd.command + "\necho\necho \"\$?" + token + "\"\n"
        )

        // read until token is found
        timeout = java.lang.System.currentTimeMillis() + TIMEOUT
        do {
            var data = ((client.call("session.shell_read", mJobId)
                    as Map<String, String>)["data"] + "")

            newline = data.indexOf('\n')
            while (newline >= 0) {
                buffer.append(data.substring(0, newline))
                tokenFound = (buffer.toString().endsWith(token))
                if (tokenFound) {
                    newline = Integer.parseInt(
                        buffer.toString().substring(0, buffer.length - token.length)
                    )
                    break
                }
                if (cmd.receiver != null)
                    cmd.receiver.onNewLine(buffer.toString())
                buffer.delete(0, buffer.length)
                // substring(start) => start is inclusive , we want remove the '\n'
                data = data.substring(newline + 1)
                newline = data.indexOf('\n')
            }
            if (tokenFound!!) {
                if (cmd.receiver != null)
                    cmd.receiver.onEnd(newline)
                return
            }
            buffer.append(data)

            Thread.sleep(100)
        } while (java.lang.System.currentTimeMillis() < timeout)

        // no token found, TIMEOUT!
        if (cmd.receiver != null)
            cmd.receiver.onTimedOut()
        throw TimeoutException("token not found")
    }

    open fun addCommand(command: String, receiver: RpcShellReceiver?) {
        synchronized(mCommands) {
            if (command.trim() == "")
                return
            mCommands.push(CmdAndReceiver(command, receiver))
            (mCommands as java.lang.Object).notify()
        }
    }

    @Throws(InterruptedException::class)
    protected open fun grabCommand(): CmdAndReceiver {
        synchronized(mCommands) {
            while (mCommands.size == 0) {
                (mCommands as java.lang.Object).wait()
            }
            return mCommands.pop()
        }
    }

    /* keep grabbing commands, acquiring locks, until everything is executed */
    override fun run() {
        try {
            //noinspection InfiniteLoopStatement
            while (true) {
                processCommand(grabCommand())
            }
        } catch (e: InterruptedException) {
            Logger.warning("interrupted")
        } catch (e: TimeoutException) {
            Logger.error("Session timed out: " + e.message)
        } catch (e: RPCClient.MSFException) {
            System.errorLogging(e)
        } catch (e: IOException) {
            System.errorLogging(e)
        } finally {
            stopSession()
        }
    }

    override fun getResourceId(): Int {
        //TODO
        return R.drawable.ic_hex_exploit_msf
    }

    override fun haveShell(): Boolean {
        return true
    }

    companion object {
        // max time to wait for command execution
        private const val TIMEOUT = 60000
    }
}
