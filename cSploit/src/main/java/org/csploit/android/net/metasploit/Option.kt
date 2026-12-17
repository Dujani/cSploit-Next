package org.csploit.android.net.metasploit

import org.csploit.android.core.Logger
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.ArrayList
import java.util.Arrays
import java.util.HashMap

/**
 * this class store data about MSF options.
 * options can be about both exploits and payload.
 */
@Suppress("UNCHECKED_CAST")
open class Option {

    enum class types {
        STRING,
        BOOLEAN,
        PATH,
        ADDRESS,
        INTEGER,
        PORT,
        ENUM
    }

    private var mName: String?
    private var mDesc: String?
    private var mValue: String? = null
    private var mAttributes: Map<String, Any>
    private var mType: types?
    private var mAdvanced: Boolean
    private var mRequired: Boolean
    private var mEvasion: Boolean
    private var enums: Array<String>? = null

    @Throws(IllegalArgumentException::class)
    constructor(name: String?, attrs: Map<String, Any>) {
        mName = name
        mAttributes = attrs
        // check for required data
        for (field in requiredFields)
            if (!mAttributes.containsKey(field))
                throw IllegalArgumentException("missing " + field + " field")
        // get type
        val type = mAttributes["type"] as String?
        if (!typesMap.containsKey(type))
            throw IllegalArgumentException("unknown option type: " + type)
        mType = typesMap[type]
        if (mType == types.ENUM) {
            if (!mAttributes.containsKey("enums"))
                throw IllegalArgumentException("missing enums field")
            //TODO: search if exists not string enums
            enums = Array(
                (mAttributes["enums"] as ArrayList<String>).size
            ) { "" }
            enums = (mAttributes["enums"] as ArrayList<String>).toArray(enums)
        }
        // get all other data
        mDesc = mAttributes["desc"] as String?
        mAdvanced = mAttributes["advanced"] as Boolean
        mRequired = mAttributes["required"] as Boolean
        mEvasion = mAttributes["evasion"] as Boolean
    }

    open fun getName(): String? {
        return mName
    }

    open fun getDescription(): String? {
        return mDesc
    }

    open fun getType(): types? {
        return mType
    }

    open fun isAdvanced(): Boolean {
        return mAdvanced
    }

    open fun isRequired(): Boolean {
        return mRequired
    }

    open fun isEvasion(): Boolean {
        return mEvasion
    }

    open fun getEnum(): Array<String> {
        return Arrays.copyOf(enums!!, enums!!.size)
    }

    // TODO: make more setValue methods each with the corresponding type.
    @Throws(NumberFormatException::class)
    open fun setValue(valueInput: String) {
        var value = valueInput
        when (mType) {
            types.STRING -> {
                mValue = value
            }
            types.ADDRESS -> {
                try {
                    mValue = InetAddress.getByName(value).hostAddress
                } catch (uhe: UnknownHostException) {
                    throw NumberFormatException("invalid IP address: " + value)
                }
            }
            types.PORT -> {
                val i = Integer.parseInt(value)
                if (i < 0 || i > 65535)
                    throw NumberFormatException("port must be between 0 and 65535")
            }
            types.BOOLEAN -> {
                value = value.lowercase()
                if (value == "true" || value == "false")
                    mValue = value
                else
                    throw NumberFormatException("boolean must be true or false")
            }
            types.ENUM -> {
                //TODO: handle integer enums
                val valid = (mAttributes["enums"] as ArrayList<String>)
                if (!valid.contains(value)) {
                    val validLineBuilder = StringBuilder()
                    for (v in valid) {
                        validLineBuilder.append(" ").append(v)
                    }
                    Logger.warning(
                        "expected: (" + validLineBuilder.toString() + ") got: " + value
                    )
                    throw NumberFormatException("invalid choice")
                }
                mValue = value
            }
            types.PATH -> {
                //TODO:
                mValue = value
            }
            else -> {
                // INTEGER: sin rama en el switch Java original.
            }
        }
    }

    open fun getValue(): String {
        return if (mValue != null)
            mValue!!
        else if (mAttributes.containsKey("default"))
            mAttributes["default"].toString()
        else
            ""
    }

    companion object {
        private val requiredFields =
            arrayOf("type", "required", "advanced", "evasion", "desc")
        private val typesMap: MutableMap<String, types> = HashMap<String, types>().apply {
            put("string", types.STRING)
            put("bool", types.BOOLEAN)
            put("address", types.ADDRESS)
            put("integer", types.INTEGER)
            put("port", types.PORT)
            put("path", types.PATH)
            put("enum", types.ENUM)
        }
    }
}
