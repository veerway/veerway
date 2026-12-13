package io.github.veerway.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.regex.Pattern
import java.util.zip.CRC32

/**
 * DNS helpers used by the tunnel: stub tables from assets/stubs.json (the
 * anti-poisoning analog of dnsmasq `address=` lines) and plain UDP queries
 * against tor's DNSPort. The live answer path is FlowHandler.handleDns;
 * this class only builds/parses packets and holds the stubs.
 *   - TOR      -> Tor DNSPort 5353: DNS leaves through Tor, so provider
 *                 poisoning cannot work
 *   - TPWS/DIRECT -> the phone's own DNS (desync works at TCP/TLS level)
 */
class DnsResolver {

    private val stubs = ConcurrentHashMap<String, String>()

    private fun setStub(host: String, ip: String) { stubs[host.lowercase()] = ip }

    /** Stub from assets/stubs.json (the analogue of address= in dnsmasq on the server). */
    fun stubFor(host: String?): String? {
        if (host == null) return null
        val h = host.lowercase()
        stubs[h]?.let { return it }
        stubs["." + h]?.let { return it }
        // .example.com must cover subdomains, like in dnsmasq
        for ((k, v) in stubs) {
            if (k.startsWith(".") && h.endsWith(k)) return v
        }
        return null
    }

    fun stubCount(): Int = stubs.size

    /** stubs.json: {"discord.com":"162.159.136.232", ...} */
    fun loadStubs(json: String) {
        val m = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([0-9.]+)\"").matcher(json)
        while (m.find()) setStub(m.group(1)!!, m.group(2)!!)
    }

    companion object {

        /** Extracting the name from a DNS query. */
        @JvmStatic
        fun queryName(q: ByteArray): String? {
            if (q.size < 12) return null
            var p = 12
            val name = StringBuilder()
            while (p < q.size && q[p] != 0.toByte()) {
                val lab = q[p].toInt() and 0xff
                if (lab > 63 || (lab and 0xc0) != 0) return null
                if (name.isNotEmpty()) name.append('.')
                for (i in 1..lab) {
                    if (p + i >= q.size) break
                    name.append(q[p + i].toInt().toChar())
                }
                p += 1 + lab
            }
            return if (name.isEmpty()) null else name.toString()
        }

        /** A minimal DNS query (without EDNS/OPT): tor DNSPort reliably answers
         *  simple queries, but is often silent on "rich" ones from Chrome/Optimistic-DNS. */
        @JvmStatic
        fun buildQuery(name: String, type: Int, id: Int): ByteArray {
            // empty labels (a trailing dot, "a..b") are not on the wire: the length
            // must be computed over the labels the write loop actually emits
            val labels = name.split(".").filter { it.isNotEmpty() }
            var len = 12 + 1
            for (l in labels) len += 1 + l.length
            len += 4
            val q = ByteArray(len)
            q[0] = (id shr 8).toByte(); q[1] = id.toByte()
            q[2] = 0x01; q[3] = 0x00              // RD=1
            q[5] = 0x01                           // QDCOUNT=1
            var p = 12
            for (l in labels) {
                if (l.isEmpty()) continue
                val b = l.toByteArray(StandardCharsets.ISO_8859_1)
                q[p++] = b.size.toByte()
                System.arraycopy(b, 0, q, p, b.size)
                p += b.size
            }
            q[p++] = 0
            q[p] = (type shr 8).toByte(); p++
            q[p] = type.toByte(); p++
            q[p++] = 0x00; q[p] = 0x01            // IN
            return q
        }

        /** Question type (A=1, AAAA=28, HTTPS=65...). */
        @JvmStatic
        fun queryType(q: ByteArray): Int {
            var p = 12
            while (p < q.size && q[p] != 0.toByte()) p += 1 + (q[p].toInt() and 0xff)
            p += 1
            if (p + 1 >= q.size) return -1
            return ((q[p].toInt() and 0xff) shl 8) or (q[p + 1].toInt() and 0xff)
        }

        /** SERVFAIL (rcode=2): a quick "retry" signal instead of silence. */
        @JvmStatic
        fun servFail(query: ByteArray): ByteArray = copyHeader(query, 0x82)

        /** Empty NOERROR answer: this is how we filter AAAA so apps go over IPv4
         *  (our tunnel is IPv4-only; an IPv6 route past the tunnel breaks connections). */
        @JvmStatic
        fun emptyReply(query: ByteArray): ByteArray = copyHeader(query, 0x80)

        // shortcut: servFail/emptyReply differ only in the flags byte (QR|RA|rcode);
        // a new rcode means passing it, not growing this helper.
        private fun copyHeader(query: ByteArray, flags: Int): ByteArray {
            if (query.size < 12) return ByteArray(0)   // not a DNS query: no header to echo
            var qEnd = 12
            while (qEnd < query.size && query[qEnd] != 0.toByte()) qEnd += 1 + (query[qEnd].toInt() and 0xff)
            qEnd += 5
            if (qEnd > query.size) qEnd = query.size
            val reply = ByteArray(qEnd)
            System.arraycopy(query, 0, reply, 0, qEnd)
            reply[2] = (query[2].toInt() or 0x80).toByte()  // QR=1
            reply[3] = (query[3].toInt() or flags).toByte()  // RA=1 (+ RCODE=2 for SERVFAIL)
            reply[6] = 0; reply[7] = 0                      // ANCOUNT=0
            return reply
        }

        /** Build a DNS answer (1 A record) based on the original query. */
        @JvmStatic
        fun buildReply(query: ByteArray, ip: String): ByteArray {
            var qEnd = 12
            while (qEnd < query.size && query[qEnd] != 0.toByte()) qEnd += 1 + (query[qEnd].toInt() and 0xff)
            qEnd += 5 // terminator + type(2) + class(2)
            if (qEnd > query.size) qEnd = query.size

            // Answer: query(qEnd) + RR(12: pointer+type+class+TTL+rdlen) + rdata(4) = qEnd + 16.
            // Earlier qEnd + 14 was allocated - writing the last two bytes of the IP crashed the method
            // with ArrayIndexOutOfBoundsException.
            val reply = ByteArray(qEnd + 16)
            System.arraycopy(query, 0, reply, 0, qEnd)
            reply[3] = (query[3].toInt() or 0x80).toByte()   // QR=1
            reply[6] = 0; reply[7] = 1                      // ANCOUNT = 1
            val a = qEnd
            reply[a] = 0xC0.toByte(); reply[a + 1] = 0x0C   // name via pointer to the query
            reply[a + 2] = 0; reply[a + 3] = 1              // type A
            reply[a + 4] = 0; reply[a + 5] = 1              // class IN
            reply[a + 6] = 0; reply[a + 7] = 0; reply[a + 8] = 0; reply[a + 9] = 60 // TTL 60
            reply[a + 10] = 0; reply[a + 11] = 4
            val parts = ip.split(".")
            for (i in 0 until 4) reply[a + 12 + i] = parts[i].toInt().toByte()
            return reply
        }

        /** Plain UDP DNS query (type A), no encryption. */
        @JvmStatic
        fun queryDns(server: String, port: Int, host: String): String? {
            try {
                val crc = CRC32()
                crc.update(host.toByteArray(StandardCharsets.US_ASCII))
                val id = (crc.value and 0xffffL).toInt()

                val name = host.toByteArray(StandardCharsets.US_ASCII)
                // 12 header + name + 1 length-byte per label + terminator + 4 (type/class)
                var labels = 1
                for (b in name) if (b == 0x2e.toByte()) labels++
                val q = ByteArray(12 + name.size + labels + 1 + 4)
                q[0] = (id shr 8).toByte(); q[1] = id.toByte()
                q[5] = 1                       // QDCOUNT = 1
                q[11] = 0; q[12] = 0           // (placeholder)
                var p = 12
                var i = 0
                while (i < name.size) {
                    var j = i
                    while (j < name.size && name[j] != 0x2e.toByte()) j++
                    val lab = j - i
                    if (lab > 63) return null
                    q[p++] = lab.toByte()
                    for (k in i until j) q[p++] = name[k]
                    i = j + 1
                }
                q[p++] = 0
                q[p++] = 0; q[p++] = 1         // type A
                q[p++] = 0; q[p++] = 1         // class IN

                val sock = DatagramSocket()
                sock.setSoTimeout(8000)
                sock.send(DatagramPacket(q, p, InetAddress.getByName(server), port))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                sock.close()
                return parseARecord(resp.data, resp.length)
            } catch (e: Exception) {
                return null
            }
        }

        /** First A address from the DNS answer. */
        @JvmStatic
        fun parseARecord(msg: ByteArray, len: Int): String? {
            if (len < 12) return null
            val answers = ((msg[6].toInt() and 0xff) shl 8) or (msg[7].toInt() and 0xff)
            if (answers == 0) return null
            var p = 12
            while (p < len && msg[p] != 0.toByte()) {
                val lab = msg[p].toInt() and 0xff
                if (lab > 63 || (lab and 0xc0) == 0xc0) {
                    p += 2
                    break
                }
                p += 1 + lab
            }
            p += 1 + 4
            for (i in 0 until answers) {
                if (p + 10 > len) return null
                if ((msg[p].toInt() and 0xc0) == 0xc0) p += 2   // compressed name (pointer)
                if (p + 10 > len) return null
                val type = ((msg[p].toInt() and 0xff) shl 8) or (msg[p + 1].toInt() and 0xff)
                val rdlen = ((msg[p + 8].toInt() and 0xff) shl 8) or (msg[p + 9].toInt() and 0xff)
                p += 10
                if (type == 1 && rdlen == 4 && p + 4 <= len) {
                    return "${msg[p].toInt() and 0xff}.${msg[p + 1].toInt() and 0xff}." +
                        "${msg[p + 2].toInt() and 0xff}.${msg[p + 3].toInt() and 0xff}"
                }
                p += rdlen
            }
            return null
        }
    }
}
