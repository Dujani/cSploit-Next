package org.csploit.android.helpers

import junit.framework.Assert
import junit.framework.TestCase

import java.net.InetAddress

import org.junit.Assert.*
import org.hamcrest.CoreMatchers.*

/**
 * Test NetworkHelper class
 */
class NetworkHelperTest : TestCase() {

  fun testGetOUICode() {
    val address = byteArrayOf(0x01, 0x02, 0x03)

    val fromString = NetworkHelper.getOUICode("010203")
    val fromMAC = NetworkHelper.getOUICode(address)

    Assert.assertEquals("$fromString differs from $fromMAC", fromString, fromMAC)
  }

  fun testComapreInetAddress() {
    lateinit var a: InetAddress
    lateinit var b: InetAddress

    a = InetAddress.getByAddress("127.0.0.1", byteArrayOf(127, 0, 0, 1)) // no getLocalHost(): en CI resuelve a otra IP
    b = InetAddress.getByAddress("127.0.0.1", byteArrayOf(127, 0, 0, 1))

    assertThat(a, `is`(b))

    var res = NetworkHelper.compareInetAddresses(a, b)

    assertThat(res, `is`(0))

    b = InetAddress.getByAddress(byteArrayOf(192.toByte(), 168.toByte(), 1, 1))

    assertThat(a, not(b))

    res = NetworkHelper.compareInetAddresses(a, b)

    assertThat("$a should be less than $b", res < 0, `is`(true))
  }
}
