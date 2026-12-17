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
package org.csploit.android.wifi.algorithms.helpers

import android.os.Parcel
import android.os.Parcelable
import java.util.Arrays

class AliceMagicInfo : Parcelable {

    private val alice: String?
    private val magic: IntArray?
    private val serial: String?
    private val mac: String?

    constructor(alice: String?, magic: IntArray?, serial: String?, mac: String?) {
        this.alice = alice
        this.magic = Arrays.copyOf(magic, magic!!.size)
        this.serial = serial
        this.mac = mac
    }

    private constructor(`in`: Parcel) {
        this.alice = `in`.readString()
        this.serial = `in`.readString()
        this.mac = `in`.readString()
        this.magic = `in`.createIntArray()
    }

    fun getAlice(): String? {
        return alice
    }

    fun getMagic(): IntArray? {
        return Arrays.copyOf(magic, magic!!.size)
    }

    fun getSerial(): String? {
        return serial
    }

    fun getMac(): String? {
        return mac
    }

    override fun describeContents(): Int {
        return 0
    }

    override fun writeToParcel(dest: Parcel, flags: Int) {
        dest.writeString(alice)
        dest.writeString(serial)
        dest.writeString(mac)
        dest.writeIntArray(magic)
    }

    companion object {
        @JvmField
        val CREATOR: Parcelable.Creator<AliceMagicInfo> =
            object : Parcelable.Creator<AliceMagicInfo> {
                override fun createFromParcel(`in`: Parcel): AliceMagicInfo {
                    return AliceMagicInfo(`in`)
                }

                override fun newArray(size: Int): Array<AliceMagicInfo?> {
                    return arrayOfNulls<AliceMagicInfo>(size)
                }
            }
    }
}
