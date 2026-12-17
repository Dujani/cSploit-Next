package org.csploit.android.services

import android.app.Activity
import android.view.MenuItem

/**
 * A service that can be controlled from the main app menu.
 */
interface MenuControllableService {
    fun onMenuClick(activity: Activity, item: MenuItem)
    fun buildMenuItem(item: MenuItem)
}
