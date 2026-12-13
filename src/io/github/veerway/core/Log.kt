package io.github.veerway.core

import java.util.ArrayList

/** Shared log: used by both the tunnel and the UI. */
object Log {
    private val lines = ArrayList<String>()

    @JvmStatic
    fun log(m: String) {
        synchronized(lines) {
            lines.add(m)
            if (lines.size > 300) lines.removeAt(0)
        }
        println("[veerway] $m")
    }

    @JvmStatic
    fun dump(): String {
        synchronized(lines) {
            val sb = StringBuilder()
            for (s in lines) sb.append(s).append('\n')
            return sb.toString()
        }
    }
}
