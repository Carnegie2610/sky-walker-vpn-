package com.skywalker.vpn

import com.wireguard.config.InetNetwork
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.net.InetAddress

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

    // The relay itself (TLS pinning, prelude, WebSocket, reconnects) is Go now:
    // see go/stealth/relay_test.go, which runs it against the real bridge code.

    private fun covers(n: InetNetwork, a: InetAddress): Boolean {
        val x = a.address; val p = n.address.address
        if (x.size != p.size) return false
        return (0 until n.mask).all { i -> (x[i / 8].toInt() shr (7 - i % 8) and 1) == (p[i / 8].toInt() shr (7 - i % 8) and 1) }
    }
}
