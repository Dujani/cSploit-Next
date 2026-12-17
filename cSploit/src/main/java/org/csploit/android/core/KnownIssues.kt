package org.csploit.android.core

import java.io.BufferedReader
import java.io.FileNotFoundException
import java.io.FileReader
import java.io.IOException
import java.util.ArrayList

/**
 * Keep track of known issue on this platform and apply various workarounds if needed.
 */
open class KnownIssues {

    private val foundIssues = ArrayList<Int>()

    /**
     * check for known issue using Java
     */
    open fun check() {
        //TODO
    }

    /**
     * load known issues from a file.
     * the file must contains one integer per line.
     *
     * lines stating with '#' are ignored.
     *
     * @param file path to the file to load
     */
    open fun fromFile(file: String?) {
        var line: String? = null

        var reader: BufferedReader? = null
        try {
            reader = BufferedReader(FileReader(file))

            while (reader.readLine().also { line = it } != null) {
                line = line!!.trim()

                if (line!!.isEmpty() || line!!.startsWith("#"))
                    continue

                val issue = Integer.parseInt(line)

                if (!foundIssues.contains(issue)) {
                    foundIssues.add(issue)
                    Logger.info(String.format("issue #%d loaded from file", issue))
                }
            }

        } catch (e: FileNotFoundException) {
            // ignored
        } catch (e: IOException) {
            Logger.warning(String.format("unable to read from '%s': %s", file, e.message))
        } catch (e: NumberFormatException) {
            Logger.error(String.format("unable to parse '%s' as number.", line))
        } finally {
            if (reader != null) {
                try {
                    reader.close()
                } catch (e: IOException) {
                    // Nothing else matters
                }
            }
        }
    }

    /**
     * check if {@code issue} has been found on this device
     * @param issue number of the issue to test
     * @return true if found, false if not.
     */
    open fun isIssueFound(issue: Int): Boolean {
        return foundIssues.contains(issue)
    }

    /**
     * get all found issues.
     * @return all found issues
     */
    open fun getFoundIssues(): ArrayList<Int> {
        return foundIssues
    }
}
