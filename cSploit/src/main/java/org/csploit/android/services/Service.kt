package org.csploit.android.services

/**
 * Represent a service
 */
interface Service {
    fun start(): Boolean
    fun stop(): Boolean
    fun isRunning(): Boolean
}
