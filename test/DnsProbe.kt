package io.github.veerway

import io.github.veerway.core.DnsResolver
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/** qva-7ndu: interactive probe (never an oracle gate) - hand-built DNS A query to the
 *  local DNSPort, hex dump + parse through the shipped reader. From DnsProbe.java. */
object DnsProbe {
    @JvmStatic
    fun main(a: Array<String>) {
        val host = "claude.ai"
        val name = host.toByteArray()
        var labels = 1
        for (b in name) if (b == '.'.code.toByte()) labels++
        val q = ByteArray(12 + name.size + labels + 1 + 4)
        q[5] = 1
        var p = 12
        var i = 0
        while (i < name.size) {
            var j = i
            while (j < name.size && name[j] != '.'.code.toByte()) j++
            q[p++] = (j - i).toByte()
            for (k in i until j) q[p++] = name[k]
            i = j + 1
        }
        q[p++] = 0; q[p++] = 0; q[p++] = 1; q[p++] = 0; q[p++] = 1
        val s = DatagramSocket()
        s.soTimeout = 10000
        s.send(DatagramPacket(q, p, InetAddress.getByName("127.0.0.1"), 5353))
        val buf = ByteArray(2048)
        val r = DatagramPacket(buf, buf.size)
        s.receive(r)
        println("len=" + r.length)
        val sb = StringBuilder()
        for (k in 0 until r.length) sb.append(String.format("%02x", buf[k]))
        println(sb)
        println("parsed=" + DnsResolver.parseARecord(buf, r.length))
    }
}