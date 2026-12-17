package org.csploit.android.update

import kotlin.math.max

/** Comparacion de versiones; Kotlin puro, API Java conservada. */
object VersionCompare {
    @JvmStatic fun isValid(version: String?): Boolean = parse(version) != null

    @JvmStatic fun compare(a: String?, b: String?): Int {
        val pa = parse(a); val pb = parse(b)
        if (pa == null && pb == null) return 0
        if (pa == null) return -1
        if (pb == null) return 1
        for (i in 0 until max(pa.segments.size, pb.segments.size)) {
            val sa = pa.segments.getOrElse(i) { 0L }
            val sb = pb.segments.getOrElse(i) { 0L }
            if (sa != sb) return if (sa < sb) -1 else 1
        }
        if (pa.prerelease == null && pb.prerelease == null) return 0
        if (pa.prerelease == null) return 1
        if (pb.prerelease == null) return -1
        return pa.prerelease.compareTo(pb.prerelease)
    }

    @JvmStatic fun isNewer(candidate: String?, current: String?): Boolean =
        isValid(candidate) && compare(candidate, current) > 0

    @JvmStatic fun satisfies(version: String?, constraint: String?): Boolean {
        if (constraint.isNullOrBlank()) return isValid(version)
        if (!isValid(version)) return false
        return constraint.split(",").all { raw ->
            val part = raw.trim()
            part.isNotEmpty() && satisfiesOne(version!!, part)
        }
    }

    private fun satisfiesOne(version: String, part: String): Boolean {
        if (part.endsWith(".x") || part.endsWith(".*")) {
            val wanted = parse(part.dropLast(2)) ?: return false
            val actual = parse(version) ?: return false
            return wanted.segments.indices.all { i ->
                actual.segments.getOrElse(i) { 0L } == wanted.segments[i]
            }
        }
        val two = listOf(">=", "<=", "==", "!=").firstOrNull(part::startsWith)
        val operator: String
        val target: String
        when {
            two != null -> { operator = two; target = part.substring(2).trim() }
            part.startsWith(">") || part.startsWith("<") || part.startsWith("=") -> {
                operator = part.substring(0, 1); target = part.substring(1).trim()
            }
            else -> { operator = "=="; target = part }
        }
        if (!isValid(target)) return false
        val cmp = compare(version, target)
        return when (operator) {
            ">=" -> cmp >= 0; "<=" -> cmp <= 0; ">" -> cmp > 0
            "<" -> cmp < 0; "!=" -> cmp != 0; else -> cmp == 0
        }
    }

    private class Parsed(val segments: LongArray, val prerelease: String?)

    private fun parse(version: String?): Parsed? {
        var v = version?.trim() ?: return null
        if (v.isEmpty() || v.length > 64) return null
        if (v.startsWith("v") || v.startsWith("V")) v = v.substring(1)
        v = v.substringBefore('+')
        var prerelease: String? = null
        val dash = v.indexOf('-')
        if (dash >= 0) {
            prerelease = v.substring(dash + 1)
            v = v.substring(0, dash)
            if (!prerelease.matches(Regex("[A-Za-z0-9._-]+"))) return null
        }
        if (v.isEmpty()) return null
        val parts = v.split(".")
        if (parts.isEmpty() || parts.size > 8) return null
        val segments = LongArray(parts.size)
        for ((i, part) in parts.withIndex()) {
            if (!part.matches(Regex("[0-9]{1,10}"))) return null
            segments[i] = part.toLongOrNull() ?: return null
        }
        return Parsed(segments, prerelease)
    }
}
