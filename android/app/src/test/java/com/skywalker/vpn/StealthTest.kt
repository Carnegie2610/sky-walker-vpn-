package com.skywalker.vpn

import com.wireguard.config.InetNetwork
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest

class StealthTest {

    private fun net(s: String) = InetNetwork.parse(s)
    private fun ip(s: String) = InetAddress.getByName(s)

    @Test
    fun excludeOneAddressFromDefaultRoute() {
        val out = StealthRelay.excludeRoutes(listOf(net("0.0.0.0/0")), listOf(ip("203.0.113.7")))
        assertEquals(32, out.size)
        // Covers everything except the excluded /32: sizes sum to 2^32 - 1.
        val total = out.sumOf { 1L shl (32 - it.mask) }
        assertEquals((1L shl 32) - 1, total)
        assertFalse(out.any { covers(it, ip("203.0.113.7")) })
        listOf("203.0.113.6", "203.0.113.8", "1.1.1.1", "10.8.0.1", "255.255.255.255", "0.0.0.0")
            .forEach { a -> assertEquals(a, 1, out.count { covers(it, ip(a)) }) }
    }

    @Test
    fun otherFamilyAndNonContainingPrefixesUntouched() {
        val allowed = listOf(net("10.0.0.0/8"), net("::/0"))
        assertEquals(allowed, StealthRelay.excludeRoutes(allowed, listOf(ip("192.168.1.137"))))
        val v6 = StealthRelay.excludeRoutes(listOf(net("::/0")), listOf(ip("2001:db8::1")))
        assertEquals(128, v6.size)
    }

    @Test
    fun base64MatchesRfc4648() {
        mapOf("" to "", "f" to "Zg==", "fo" to "Zm8=", "foo" to "Zm9v", "foobar" to "Zm9vYmFy")
            .forEach { (k, v) -> assertEquals(v, WsConnection.base64(k.toByteArray())) }
        // RFC 6455 example handshake
        val accept = WsConnection.base64(MessageDigest.getInstance("SHA-1")
            .digest("dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11".toByteArray()))
        assertEquals("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept)
    }

    /**
     * End to end against a running bridge whose -wg target is a UDP echo server:
     *   BRIDGE_TEST_URL=wss://127.0.0.1:18443/ws BRIDGE_TEST_CA=/path/cert.pem ./gradlew test
     * Skipped when those aren't set.
     */
    @Test
    fun relayRoundTripThroughBridge() {
        val url = System.getenv("BRIDGE_TEST_URL")
        val ca = System.getenv("BRIDGE_TEST_CA")
        assumeTrue("bridge not configured", url != null && ca != null)
        val pem = File(ca!!).readText()
        val variants = listOf(
            Transport(url!!, sni = "", caPem = pem, prelude = ""),
            Transport(url, sni = "www.example.com", caPem = pem, prelude = ""),
            Transport(url, sni = "www.example.com", caPem = pem,
                prelude = "GET / HTTP/1.1\r\nHost: zero.example.net\r\n\r\n"),
        )
        for (t in variants) {
            val relay = StealthRelay.start(t)
            try {
                DatagramSocket(InetSocketAddress(ip("127.0.0.1"), 0)).use { wg ->
                    wg.soTimeout = 15_000
                    val to = InetSocketAddress(ip("127.0.0.1"), relay.localPort)
                    for (size in listOf(1, 148, 1420, 9000)) {
                        val payload = ByteArray(size) { (it * 31 + size).toByte() }
                        // The relay drops packets until it is connected; retry like WireGuard would.
                        val back = DatagramPacket(ByteArray(65535), 65535)
                        var ok = false
                        for (attempt in 1..30) {
                            wg.send(DatagramPacket(payload, size, to))
                            wg.soTimeout = 500
                            ok = runCatching { wg.receive(back) }.isSuccess
                            if (ok) break
                        }
                        assert(ok) { "no echo for size $size via $t" }
                        assertArrayEquals(payload, back.data.copyOf(back.length))
                    }
                }
                assertEquals("connected", relay.status.value)
            } finally {
                relay.stop()
            }
        }
    }

    private fun covers(n: InetNetwork, a: InetAddress): Boolean {
        val x = a.address; val p = n.address.address
        if (x.size != p.size) return false
        return (0 until n.mask).all { i -> (x[i / 8].toInt() shr (7 - i % 8) and 1) == (p[i / 8].toInt() shr (7 - i % 8) and 1) }
    }
}
