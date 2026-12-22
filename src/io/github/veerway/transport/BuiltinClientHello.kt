package io.github.veerway.transport

import java.nio.charset.StandardCharsets

/**
 * Real TLS ClientHello (1594 B, captured from a live connection through the relay).
 * Needed for tpws-path diagnostics: TSPU cuts the small JVM ClientHello
 * (442 B), so we test "like the app" - with a real hello.
 */
object BuiltinClientHello {
    private const val B64 =
        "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"

    @JvmStatic
    fun get(): ByteArray {
        val hello = try {
            base64Decode(B64)
        } catch (e: Exception) {
            // a malformed constant must not surface as ArrayIndexOutOfBoundsException
            throw IllegalStateException("built-in ClientHello constant is corrupt: base64 decode failed: " + e.message)
        }
        // The old 7-byte fallback made a corrupt constant look like a network FAIL.
        // A hello the relay would reject is a build/config error, and runHeavy logs it as one.
        if (SniParser.parse(hello) == null)
            throw IllegalStateException("built-in ClientHello constant is corrupt: " + hello.size + " B, no SNI")
        return hello
    }

    /**
     * A copy of the captured ClientHello with a different SNI. The same cipher
     * suites and the same byte order (useful against TSPU, which cuts
     * the small JVM hello), but server_name = the desired host. The name length,
     * extension length, handshake message length and TLS record length
     * are recomputed - otherwise the hello is structurally invalid and the relay rejects it.
     * A hello that carries no SNI, or whose server_name body is truncated or too
     * small to hold a name entry, is returned unchanged - withSni never throws
     * on malformed input.
     */
    @JvmStatic
    fun withSni(hello: ByteArray, sni: String): ByteArray {
        val ext = SniParser.serverNameExt(hello)
        if (ext < 0) return hello
        val oldLen = ((hello[ext + 2].toInt() and 0xff) shl 8) or (hello[ext + 3].toInt() and 0xff)
        // serverNameExt only guarantees the 4-byte header (ext + 4 <= hello.size):
        // a hello cut inside or right after the server_name body, or a body shorter
        // than list_len(2) + type(1) + name_len(2), must not reach the rewrite below.
        if (oldLen < 5 || ext + 4 + oldLen > hello.size) return hello
        val name = sni.lowercase().toByteArray(StandardCharsets.US_ASCII)
        val newLen = 5 + name.size               // list_len(2)+type(1)+name_len(2)+name
        val delta = newLen - oldLen
        val out = ByteArray(hello.size + delta)
        System.arraycopy(hello, 0, out, 0, ext + 4)
        out[ext + 2] = (newLen shr 8).toByte()
        out[ext + 3] = newLen.toByte()
        val d = ext + 4
        val listLen = 3 + name.size
        out[d] = (listLen shr 8).toByte()
        out[d + 1] = listLen.toByte()
        out[d + 2] = 0                            // name entry type = host name
        out[d + 3] = (name.size shr 8).toByte()
        out[d + 4] = name.size.toByte()
        System.arraycopy(name, 0, out, d + 5, name.size)
        System.arraycopy(hello, ext + 4 + oldLen, out, d + newLen, hello.size - (ext + 4 + oldLen))

        val extPos = SniParser.extensionsLengthPos(out)
        if (extPos >= 0) {
            val total = (((out[extPos].toInt() and 0xff) shl 8) or (out[extPos + 1].toInt() and 0xff)) + delta
            out[extPos] = (total shr 8).toByte()
            out[extPos + 1] = total.toByte()
        }
        val msgLen = (((out[6].toInt() and 0xff) shl 16) or ((out[7].toInt() and 0xff) shl 8) or (out[8].toInt() and 0xff)) + delta
        out[6] = (msgLen shr 16).toByte()
        out[7] = (msgLen shr 8).toByte()
        out[8] = msgLen.toByte()
        val recLen = ((out[3].toInt() and 0xff) shl 8 or (out[4].toInt() and 0xff)) + delta
        out[3] = (recLen shr 8).toByte()
        out[4] = recLen.toByte()
        return out
    }

    /** own decoder: java.util.Base64 exists only since API 26, and our minimum is 24 */
    private fun base64Decode(s: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        var out = (s.length / 4) * 3
        if (s.endsWith("==")) out -= 2 else if (s.endsWith("=")) out -= 1
        val r = ByteArray(out)
        var acc = 0
        var bits = 0
        var i = 0
        for (k in 0 until s.length) {
            val v = alphabet.indexOf(s[k])
            if (v < 0) continue
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                r[i++] = ((acc shr bits) and 0xff).toByte()
            }
        }
        return r
    }
}
