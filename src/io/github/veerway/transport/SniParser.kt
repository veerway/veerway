package io.github.veerway.transport

import java.nio.charset.StandardCharsets

/**
 * Extracts SNI (server_name) from the TLS ClientHello.
 * The logic is the same as in tor-relay.py / tpws-relay.py on the server.
 *
 * serverNameExt() returns the index of the server_name extension header
 * (2 type bytes + 2 length bytes) or -1 - it is needed to rewrite the SNI
 * (BuiltinClientHello.withSni), not only to read it.
 */
object SniParser {

    @JvmStatic
    fun parse(data: ByteArray?): String? {
        if (data == null) return null
        val ext = serverNameExt(data)
        // qva-46vy: serverNameExt only guarantees ext + 4 <= data.size, so a hello cut
        // right after the server_name header has no name-length field at ext + 7.
        if (ext < 0 || ext + 9 > data.size) return null
        val extLen = u16(data, ext + 2)
        val nameLen = u16(data, ext + 7)
        // the name must fit both in the extension and in the bytes we actually have
        if (nameLen <= 0 || ext + 9 + nameLen > minOf(data.size, ext + 4 + extLen)) return null
        return String(data, ext + 9, nameLen, StandardCharsets.US_ASCII).lowercase()
    }

    /** Index of the server_name extension header, or -1 if the hello has no SNI. */
    // shortcut: internal = the old package-private visibility; BuiltinClientHello.kt
    // is the only caller. If a .java in this package ever needs it, drop `internal`.
    internal fun serverNameExt(data: ByteArray?): Int {
        if (data == null || data.size < 9) return -1
        if ((data[0].toInt() and 0xff) != 0x16) return -1            // TLS Handshake record
        val recLen = u16(data, 3)
        var end = 5 + recLen
        if (end > data.size) end = data.size
        var pos = 5
        if (pos >= end || (data[pos].toInt() and 0xff) != 0x01) return -1 // ClientHello
        pos += 4            // handshake type + 3-byte message length
        pos += 2            // client version
        pos += 32           // random
        if (pos >= end) return -1
        val sidLen = data[pos].toInt() and 0xff
        pos += 1 + sidLen
        if (pos + 2 > end) return -1
        val csLen = u16(data, pos)
        pos += 2 + csLen
        if (pos >= end) return -1
        val compLen = data[pos].toInt() and 0xff
        pos += 1 + compLen
        if (pos + 2 > end) return -1
        val extTotal = u16(data, pos)
        pos += 2
        val extEnd = minOf(end, pos + extTotal)
        while (pos + 4 <= extEnd) {
            val type = u16(data, pos)
            val len = u16(data, pos + 2)
            if (type == 0x0000) return pos                 // server_name
            pos += 4 + len
        }
        return -1
    }

    /** Index of the 2-byte "extensions total length" field, or -1. */
    internal fun extensionsLengthPos(data: ByteArray?): Int {
        if (data == null || data.size < 11) return -1
        // qva-xkld: bounds agree with serverNameExt - the TLS record ends at
        // min(5 + recLen, size), so never walk past the declared record end even
        // when the buffer carries trailing bytes beyond the record.
        val end = minOf(data.size, 5 + u16(data, 3))
        var pos = 5 + 4 + 2 + 32
        if (pos >= end) return -1
        val sidLen = data[pos].toInt() and 0xff
        pos += 1 + sidLen
        if (pos + 2 > end) return -1
        val csLen = u16(data, pos)
        pos += 2 + csLen
        if (pos >= end) return -1
        val compLen = data[pos].toInt() and 0xff
        pos += 1 + compLen
        return if (pos + 2 <= end) pos else -1
    }

    private fun u16(b: ByteArray, i: Int): Int = ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
}
