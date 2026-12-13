package io.github.veerway.core

/**
 * Parsing/building IPv4 + TCP/UDP for the TUN thread (VpnService).
 * IPv4 only: IPv6 packets are dropped (the phone does not need it through this tunnel,
 * the server dnsmasq also filter-AAAA).
 */
object Ip {

    @JvmStatic
    fun ip(p: ByteArray, off: Int): Int =
        ((p[off].toInt() and 0xff) shl 24) or ((p[off + 1].toInt() and 0xff) shl 16) or
            ((p[off + 2].toInt() and 0xff) shl 8) or (p[off + 3].toInt() and 0xff)

    @JvmStatic
    fun ipStr(a: Int): String =
        "${(a shr 24) and 0xff}.${(a shr 16) and 0xff}.${(a shr 8) and 0xff}.${a and 0xff}"

    @JvmStatic
    fun ipHeaderLen(p: ByteArray): Int = (p[0].toInt() and 0x0f) * 4

    @JvmStatic
    fun isTcp(p: ByteArray): Boolean = p.size > 20 && (p[9].toInt() and 0xff) == 6

    @JvmStatic
    fun isUdp(p: ByteArray): Boolean = p.size > 20 && (p[9].toInt() and 0xff) == 17

    @JvmStatic
    fun srcPort(p: ByteArray): Int {
        val o = ipHeaderLen(p)
        return ((p[o].toInt() and 0xff) shl 8) or (p[o + 1].toInt() and 0xff)
    }

    @JvmStatic
    fun dstPort(p: ByteArray): Int {
        val o = ipHeaderLen(p)
        return ((p[o + 2].toInt() and 0xff) shl 8) or (p[o + 3].toInt() and 0xff)
    }

    @JvmStatic
    fun transportHeaderLen(p: ByteArray): Int {
        val o = ipHeaderLen(p)
        if (isTcp(p)) return (((p[o + 12].toInt() and 0xff) shr 4) and 0x0f) * 4
        return 8
    }

    @JvmStatic
    fun payloadOffset(p: ByteArray): Int = ipHeaderLen(p) + transportHeaderLen(p)

    /** RFC 1071 checksum over bytes [off, off+len). */
    @JvmStatic
    fun checksum(data: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        for (i in 0 until len step 2) {
            sum += if (i + 1 < len)
                (data[off + i].toInt() and 0xff) shl 8 or (data[off + i + 1].toInt() and 0xff)
            else
                (data[off + i].toInt() and 0xff) shl 8
        }
        return fold(sum)
    }

    private fun pseudoSum(src: Int, dst: Int, proto: Int, len: Int): Int {
        var sum = 0L
        sum += ((src shr 24) and 0xff) shl 8 or ((src shr 16) and 0xff)
        sum += ((src shr 8) and 0xff) shl 8 or (src and 0xff)
        sum += ((dst shr 24) and 0xff) shl 8 or ((dst shr 16) and 0xff)
        sum += ((dst shr 8) and 0xff) shl 8 or (dst and 0xff)
        sum += proto
        sum += len
        return sum.toInt()
    }

    private fun fold(sum: Long): Int {
        var s = sum
        while ((s shr 16) != 0L) s = (s and 0xffff) + (s shr 16)
        return s.inv().toInt() and 0xffff
    }

    @JvmStatic
    fun tcpPacket(src: Int, dst: Int, sport: Int, dport: Int, payload: ByteArray,
                  flags: Int, seq: Long, ack: Long): ByteArray =
        tcpPacketWin(src, dst, sport, dport, payload, flags, seq, ack, 64240, null)

    @JvmStatic
    fun tcpPacketWin(src: Int, dst: Int, sport: Int, dport: Int, payload: ByteArray,
                     flags: Int, seq: Long, ack: Long, win: Int): ByteArray =
        tcpPacketWin(src, dst, sport, dport, payload, flags, seq, ack, win, null)

    /** Same, but with TCP options (needed for MSS in SYN-ACK: without it the client cuts
     *  segments to 536 bytes and downloads run several times slower). */
    @JvmStatic
    fun tcpPacketOpt(src: Int, dst: Int, sport: Int, dport: Int, payload: ByteArray,
                     flags: Int, seq: Long, ack: Long, opts: ByteArray): ByteArray =
        tcpPacketWin(src, dst, sport, dport, payload, flags, seq, ack, 64240, opts)

    @JvmStatic
    fun tcpPacketWin(src: Int, dst: Int, sport: Int, dport: Int, payload: ByteArray,
                     flags: Int, seq: Long, ack: Long, win: Int, opts: ByteArray?): ByteArray {
        val ipLen = 20
        val optLen = if (opts == null) 0 else ((opts.size + 3) / 4) * 4
        val tcpLen = 20 + optLen
        val p = ByteArray(ipLen + tcpLen + payload.size)
        p[0] = 0x45
        val tot = ipLen + tcpLen + payload.size
        p[2] = (tot shr 8).toByte(); p[3] = tot.toByte()
        p[6] = 0x40
        // TTL and protocol used NOT to be filled in (TTL=0, proto=0) - the kernel silently
        // dropped all injected packets, so TCP connections did not
        // open, even though app requests reached the handler.
        p[8] = 64   // TTL (without it the kernel drops the packet)
        // IPv4: src is bytes 12..15, dst is 16..19 (earlier written to 7..14, i.e. into TTL/proto/checksum)
        p[12] = (src shr 24).toByte(); p[13] = (src shr 16).toByte()
        p[14] = (src shr 8).toByte(); p[15] = src.toByte()
        p[16] = (dst shr 24).toByte(); p[17] = (dst shr 16).toByte()
        p[18] = (dst shr 8).toByte(); p[19] = dst.toByte()
        p[9] = 6   // TCP
        val t = ipLen
        p[t] = (sport shr 8).toByte(); p[t + 1] = sport.toByte()
        p[t + 2] = (dport shr 8).toByte(); p[t + 3] = dport.toByte()
        p[t + 4] = (seq shr 24).toByte(); p[t + 5] = (seq shr 16).toByte()
        p[t + 6] = (seq shr 8).toByte(); p[t + 7] = seq.toByte()
        p[t + 8] = (ack shr 24).toByte(); p[t + 9] = (ack shr 16).toByte()
        p[t + 10] = (ack shr 8).toByte(); p[t + 11] = ack.toByte()
        // data offset in 32-bit words: 20 bytes = 5 -> 0x50.
        // It was (tcpLen << 4) = 0x140 -> 0x40 (offset=4, 16 bytes) - the client kernel
        // considered the segment broken and silently dropped EVERY one of our TCP packets.
        p[t + 12] = (((tcpLen / 4) and 0x0f) shl 4).toByte()
        p[t + 13] = flags.toByte()
        val w = win.coerceIn(0, 65535)
        p[t + 14] = (w shr 8).toByte(); p[t + 15] = w.toByte()
        if (opts != null) System.arraycopy(opts, 0, p, t + 20, opts.size)
        System.arraycopy(payload, 0, p, t + tcpLen, payload.size)
        p[10] = 0; p[11] = 0
        val ipChk = checksum(p, 0, ipLen)
        p[10] = (ipChk shr 8).toByte(); p[11] = ipChk.toByte()
        var acc = pseudoSum(src, dst, 6, tcpLen + payload.size)
        for (i in 0 until tcpLen + payload.size step 2) {
            acc += if (i + 1 < tcpLen + payload.size)
                (p[t + i].toInt() and 0xff) shl 8 or (p[t + i + 1].toInt() and 0xff)
            else
                (p[t + i].toInt() and 0xff) shl 8
        }
        val ck = fold(acc.toLong())
        p[t + 16] = (ck shr 8).toByte(); p[t + 17] = ck.toByte()
        return p
    }

    /** ICMP destination unreachable (type 3): we tell the app that the route is closed,
     *  so it does not wait for a timeout and falls back to TCP. */
    @JvmStatic
    fun icmpUnreachable(src: Int, dst: Int, original: ByteArray): ByteArray {
        val copy = minOf(original.size, 28)
        val p = ByteArray(20 + 8 + copy)
        p[0] = 0x45
        val tot = p.size
        p[2] = (tot shr 8).toByte(); p[3] = tot.toByte()
        p[8] = 64; p[9] = 1
        p[12] = (src shr 24).toByte(); p[13] = (src shr 16).toByte()
        p[14] = (src shr 8).toByte(); p[15] = src.toByte()
        p[16] = (dst shr 24).toByte(); p[17] = (dst shr 16).toByte()
        p[18] = (dst shr 8).toByte(); p[19] = dst.toByte()
        val o = 20
        p[o] = 3          // destination unreachable
        p[o + 1] = 13     // administratively prohibited
        System.arraycopy(original, 0, p, o + 8, copy)
        val ck = checksum(p, o, 8 + copy)
        p[o + 2] = (ck shr 8).toByte(); p[o + 3] = ck.toByte()
        val ipCk = checksum(p, 0, 20)
        p[10] = (ipCk shr 8).toByte(); p[11] = ipCk.toByte()
        return p
    }

    /** ICMPv6 destination unreachable (type 1, code 1): honest IPv6 blocking. */
    @JvmStatic
    fun icmpv6Unreachable(src: ByteArray, dst: ByteArray, original: ByteArray): ByteArray {
        val copy = minOf(original.size, 1232)
        val p = ByteArray(40 + 8 + copy)
        p[0] = 0x60                       // version 6
        val plen = 8 + copy
        p[4] = (plen shr 8).toByte(); p[5] = plen.toByte()
        p[6] = 58                         // ICMPv6
        p[7] = 64
        System.arraycopy(src, 0, p, 8, 16)
        System.arraycopy(dst, 0, p, 24, 16)
        val o = 40
        p[o] = 1                          // destination unreachable
        p[o + 1] = 1                      // administratively prohibited
        System.arraycopy(original, 0, p, o + 8, copy)
        val ck = icmp6Checksum(src, dst, p, o, 8 + copy)
        p[o + 2] = (ck shr 8).toByte(); p[o + 3] = ck.toByte()
        return p
    }

    private fun icmp6Checksum(src: ByteArray, dst: ByteArray, p: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) sum += (src[i].toInt() and 0xff) shl 8 or (src[i + 1].toInt() and 0xff)
        for (i in 0 until 16 step 2) sum += (dst[i].toInt() and 0xff) shl 8 or (dst[i + 1].toInt() and 0xff)
        sum += (58 shl 8)
        sum += len
        for (i in 0 until len step 2) {
            sum += if (i + 1 < len) (p[off + i].toInt() and 0xff) shl 8 or (p[off + i + 1].toInt() and 0xff)
            else (p[off + i].toInt() and 0xff) shl 8
        }
        while ((sum shr 16) != 0L) sum = (sum and 0xffff) + (sum shr 16)
        return sum.inv().toInt() and 0xffff
    }

    @JvmStatic
    fun udpPacket(src: Int, dst: Int, sport: Int, dport: Int, payload: ByteArray): ByteArray {
        val ipLen = 20; val udpLen = 8
        val p = ByteArray(ipLen + udpLen + payload.size)
        p[0] = 0x45
        val tot = ipLen + udpLen + payload.size
        p[2] = (tot shr 8).toByte(); p[3] = tot.toByte()
        p[6] = 0x40
        // IPv4: src is bytes 12..15, dst is 16..19 (earlier written to 7..14, i.e. into TTL/proto/checksum)
        p[12] = (src shr 24).toByte(); p[13] = (src shr 16).toByte()
        p[14] = (src shr 8).toByte(); p[15] = src.toByte()
        p[16] = (dst shr 24).toByte(); p[17] = (dst shr 16).toByte()
        p[18] = (dst shr 8).toByte(); p[19] = dst.toByte()
        p[9] = 17  // UDP
        val u = ipLen
        p[u] = (sport shr 8).toByte(); p[u + 1] = sport.toByte()
        p[u + 2] = (dport shr 8).toByte(); p[u + 3] = dport.toByte()
        val ulen = udpLen + payload.size
        p[u + 4] = (ulen shr 8).toByte(); p[u + 5] = ulen.toByte()
        System.arraycopy(payload, 0, p, u + udpLen, payload.size)
        p[10] = 0; p[11] = 0
        val ipChk = checksum(p, 0, ipLen)
        p[10] = (ipChk shr 8).toByte(); p[11] = ipChk.toByte()
        var acc = pseudoSum(src, dst, 17, ulen)
        for (i in 0 until ulen step 2) {
            acc += if (i + 1 < ulen) (p[u + i].toInt() and 0xff) shl 8 or (p[u + i + 1].toInt() and 0xff)
            else (p[u + i].toInt() and 0xff) shl 8
        }
        val ck = fold(acc.toLong())
        p[u + 6] = (ck shr 8).toByte(); p[u + 7] = ck.toByte()
        return p
    }
}
