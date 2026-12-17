package org.csploit.android.gui

import android.os.Bundle
import android.preference.CheckBoxPreference
import android.preference.EditTextPreference
import android.preference.ListPreference
import android.preference.Preference
import android.preference.PreferenceActivity
import android.preference.PreferenceCategory
import android.preference.PreferenceScreen
import android.text.InputType
import android.util.Patterns
import android.widget.Toast

import org.csploit.android.R
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.metasploit.MsfExploit
import org.csploit.android.net.metasploit.Option
import org.csploit.android.net.metasploit.Payload

import java.util.ArrayList

/**
 * activity fo setting exploit options.
 */

@Suppress("DEPRECATION")
open class MsfPreferences : PreferenceActivity() {

    private var options: Collection<Option>? = null
    private val listener: Preference.OnPreferenceChangeListener =
        object : Preference.OnPreferenceChangeListener {

            override fun onPreferenceChange(
                preference: Preference,
                newValue: Any?
            ): Boolean {
                var opt: Option? = null
                val key: String?

                key = preference.key

                for (o in options!!) {
                    if (o.getName() == key) {
                        opt = o
                        break
                    }
                }
                if (opt == null)
                    return false
                when (opt.getType()) {
                    Option.types.STRING,
                    Option.types.PATH,
                    Option.types.ENUM -> {
                        opt.setValue(newValue as String)
                        return true
                    }
                    Option.types.ADDRESS -> {
                        if (Patterns.IP_ADDRESS.matcher(
                                newValue as String
                            ).matches()
                        ) {
                            opt.setValue(newValue)
                            return true
                        } else
                            Toast.makeText(
                                applicationContext,
                                getString(
                                    R.string.error_invalid_address_or_port
                                ),
                                Toast.LENGTH_LONG
                            ).show()
                    }
                    Option.types.INTEGER -> {
                        try {
                            val res = Integer.parseInt(newValue as String)
                            opt.setValue("" + res)
                            return true
                        } catch (e: NumberFormatException) {
                            Toast.makeText(
                                applicationContext,
                                getString(R.string.pref_err_invalid_number),
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    }
                    Option.types.BOOLEAN -> {
                        if (newValue as Boolean)
                            opt.setValue("true")
                        else
                            opt.setValue("false")
                        return true
                    }
                    Option.types.PORT -> {
                        try {
                            val res = Integer.parseInt(newValue as String)
                            if (res <= 0 || res > 65535)
                                throw RuntimeException()
                            opt.setValue("" + res)
                            return true
                        } catch (e: NumberFormatException) {
                            Toast.makeText(
                                applicationContext,
                                getString(R.string.pref_err_invalid_number),
                                Toast.LENGTH_SHORT
                            ).show()
                        } catch (e: RuntimeException) {
                            Toast.makeText(
                                applicationContext,
                                getString(R.string.invalid_port),
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    }
                    else -> {
                    }
                }
                return false
            }
        }

    protected override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (getSharedPreferences("THEME", 0).getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        // no actionbar in preferenceactivity
        //getActionBar().setDisplayHomeAsUpEnabled(true);

        preferenceScreen = createPreferenceHierarchy()
    }

    private fun createPreferenceHierarchy(): PreferenceScreen {
        // Root
        val root = preferenceManager.createPreferenceScreen(this)

        var title: String? = null
        val cat_required = PreferenceCategory(this)
        val cat_general = PreferenceCategory(this)
        val cat_advanced = PreferenceCategory(this)
        val cat_evasion = PreferenceCategory(this)
        val required = ArrayList<Preference?>()
        val general = ArrayList<Preference?>()
        val advanced = ArrayList<Preference?>()
        val evasion = ArrayList<Preference?>()

        val payload: Payload? = System.getCurrentPayload()
        val exploit = System.getCurrentExploit() as MsfExploit?
        System.setCurrentPayload(null)
        System.setCurrentExploit(null)

        if (payload != null) {
            options = payload.getOptions()
            title = payload.toString()
        } else if (exploit != null) {
            options = exploit.getOptions()
            title = exploit.toString()
        }

        if (options == null) {
            options = ArrayList()
            title = getString(R.string.error)
            val error_message: String

            error_message = if (exploit != null)
                String.format(
                    "cannot retrieve options for '%s'",
                    exploit.getName()
                )
            else if (payload != null)
                String.format(
                    "cannot retrieve options for '%s'",
                    payload.getName()
                )
            else
                "called without Payload or MsfExploit"

            Logger.error(error_message)
        }

        setTitle(title + " > " + getString(R.string.menu_settings))
        cat_required.setTitle(R.string.required)
        cat_general.setTitle(R.string.pref_general)
        cat_advanced.setTitle(R.string.pref_advanced)
        cat_evasion.setTitle(R.string.evasion)

        for (opt in options!!) {
            var item: Preference? = null
            var inputType = 0

            when (opt.getType()) {
                Option.types.ADDRESS,
                Option.types.STRING,
                Option.types.PATH,
                Option.types.INTEGER,
                Option.types.PORT -> {
                    item = EditTextPreference(this)
                    item.title = opt.getName()
                    (item as EditTextPreference).dialogTitle =
                        opt.getName()
                    (item as EditTextPreference).dialogMessage =
                        opt.getDescription()
                    item.summary = opt.getDescription()
                    item.key = opt.getName()
                    item.setDefaultValue(opt.getValue())
                }
                Option.types.BOOLEAN -> {
                    item = CheckBoxPreference(this)
                    item.title = opt.getName()
                    item.key = opt.getName()
                    item.summary = opt.getDescription()
                    (item as CheckBoxPreference).isChecked =
                        opt.getValue() == "true"
                }
                Option.types.ENUM -> {
                    item = ListPreference(this)
                    (item as ListPreference).entries = opt.getEnum()
                    (item as ListPreference).entryValues = opt.getEnum()
                    (item as ListPreference).dialogTitle = opt.getName()
                    (item as ListPreference).value = opt.getValue()
                    item.key = opt.getName()
                    item.title = opt.getName()
                    item.summary = opt.getDescription()
                }
                else -> {
                }
            }

            when (opt.getType()) {
                Option.types.ADDRESS ->
                    inputType = InputType.TYPE_CLASS_PHONE
                Option.types.PATH,
                Option.types.STRING ->
                    inputType = InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                Option.types.PORT,
                Option.types.INTEGER ->
                    inputType = InputType.TYPE_CLASS_NUMBER
                else -> {
                }
            }

            if (inputType != 0)
                (item as EditTextPreference).editText.inputType =
                    inputType

            if (opt.isAdvanced())
                advanced.add(item)
            else if (opt.isRequired())
                required.add(item)
            else if (opt.isEvasion())
                evasion.add(item)
            else
                general.add(item)

            if (item != null) {
                item.onPreferenceChangeListener = listener
            }
        }

        if (required.size > 0) {
            root.addPreference(cat_required)
            for (i in required)
                cat_required.addPreference(i)
        }
        if (general.size > 0) {
            root.addPreference(cat_general)
            for (i in general)
                cat_general.addPreference(i)
        }
        if (advanced.size > 0) {
            root.addPreference(cat_advanced)
            for (i in advanced)
                cat_advanced.addPreference(i)
        }
        if (evasion.size > 0) {
            root.addPreference(cat_evasion)
            for (i in evasion)
                cat_evasion.addPreference(i)
        }

        return root
    }
}
