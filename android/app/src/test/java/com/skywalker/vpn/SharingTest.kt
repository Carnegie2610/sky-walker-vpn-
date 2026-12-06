package com.skywalker.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import kotlin.concurrent.thread

class SharingTest {

    private val issued = """
        # Sky Walker VPN - issued by backend
        [Interface]
        PrivateKey = aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=
        Address = 10.8.0.7/32
        DNS = 1.1.1.1

        [Peer]
        PublicKey = c2VydmVyLXNlcnZlci1zZXJ2ZXItc2VydmVyLTEyMzQ=
        Endpoint = 203.0.113.9:51820
        AllowedIPs = 0.0.0.0/0
        PersistentKeepalive = 25
    """.trimIndent()

    @Test
    fun renderPointsDeviceAtPhoneAndLowersMtu() {
        val out = SharedDevices.render(issued, "192.168.43.1")
        assertTrue(out, out.contains("Endpoint = 192.168.43.1:51821\n"))
        assertFalse(out.contains("203.0.113.9"))
        // MTU lands in [Interface], before [Peer]
        assertTrue(out.indexOf("MTU = 1200") in out.indexOf("[Interface]")..out.indexOf("[Peer]"))
        assertEquals(1, Regex("MTU =").findAll(out).count())
        assertTrue(out.contains("PrivateKey = aGVsbG8t"))
        // still a valid config for WireGuard's own parser
        val cfg = ConfigStore.parse(out)
        assertEquals(1200, cfg.`interface`.mtu.get())
        assertEquals("192.168.43.1", cfg.peers.single().endpoint.get().host)
    }

    @Test
    fun renderReplacesExistingMtu() {
        val withMtu = issued.replace("DNS = 1.1.1.1", "DNS = 1.1.1.1\nMTU = 1420")
        val out = SharedDevices.render(withMtu, "10.0.0.5")
        assertEquals(1, Regex("MTU =").findAll(out).count())
        assertTrue(out.contains("MTU = 1200"))
    }

    @Test
    fun fileNamesWireGuardAccepts() {
        assertEquals("sky-Lea-s-laptop".take(15), SharedDevices.fileName("Lea's laptop"))
        assertEquals("sky-device", SharedDevices.fileName("ééé"))
        assertTrue(SharedDevices.fileName("x".repeat(100)).length <= 15)
    }

    @Test
    fun deviceStoreRoundTrip() {
        val dir = Files.createTempDirectory("devices").toFile()
        val store = SharedDevices(dir)
        assertTrue(store.list().isEmpty())
        val a = store.add("Laptop", "10.8.0.7", issued, "10.8.0.1:51820")
        store.add("Tablet", "10.8.0.8", issued, null) // keeps the known target
        assertEquals("10.8.0.1:51820", store.relayTarget())
        assertEquals(24, a.id.length)
        store.rename(a.id, "Work laptop")
        assertEquals(listOf("Work laptop", "Tablet"), SharedDevices(dir).list().map { it.name })
        store.remove(a.id)
        assertEquals(listOf("10.8.0.8"), store.list().map { it.ip })
        assertNull(store.find(a.id))
        dir.deleteRecursively()
    }

    @Test
    fun parseRelayTarget() {
        assertEquals(InetSocketAddress("10.8.0.1", 51820), WgShareRelay.parseTarget("10.8.0.1:51820"))
        assertNull(WgShareRelay.parseTarget("10.8.0.1"))
        assertNull(WgShareRelay.parseTarget("10.8.0.1:0"))
        assertNull(WgShareRelay.parseTarget(null))
    }

    @Test
    fun wgRelayForwardsBothWays() {
        // Fake server: echoes every datagram back, reversed.
        val server = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        thread(isDaemon = true) {
            val buf = ByteArray(65535)
            val p = DatagramPacket(buf, buf.size)
            while (!server.isClosed) {
                try {
                    p.setData(buf); server.receive(p)
                    val back = p.data.copyOfRange(p.offset, p.offset + p.length).reversedArray()
                    server.send(DatagramPacket(back, back.size, p.socketAddress))
                } catch (e: Exception) { break }
            }
        }
        val relay = WgShareRelay(0, InetSocketAddress(InetAddress.getByName("127.0.0.1"), server.localPort))
        relay.start()
        val port = relay.localPort
        try {
            val devices = List(2) { DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0)) }
            for ((i, dev) in devices.withIndex()) {
                dev.soTimeout = 2_000
                val payload = ByteArray(148 + i) { (it + i).toByte() }
                dev.send(DatagramPacket(payload, payload.size, InetAddress.getByName("127.0.0.1"), port))
                val back = DatagramPacket(ByteArray(65535), 65535)
                dev.receive(back)
                assertArrayEquals(payload.reversedArray(), back.data.copyOf(back.length))
            }
            assertEquals(2, relay.deviceCount)
            devices.forEach { it.close() }
        } finally {
            relay.stop()
            server.close()
        }
    }

    @Test
    fun pacSendsEverythingThroughThePhone() {
        val pac = SharePages.pac("192.168.43.1", 8899)
        assertTrue(pac.contains("function FindProxyForURL(url, host)"))
        assertTrue(pac.contains("return \"PROXY 192.168.43.1:8899; SOCKS5 192.168.43.1:8899\";"))
        // no silent fallback to a direct connection for Internet hosts
        assertEquals(1, Regex("DIRECT").findAll(pac).count())
    }

    @Test
    fun pagesServeHelpPacAndConfigs() {
        val id = "0123456789abcdef01234567"
        val pages = SharePages(8899, { "Sky<Walker>" }) { want, host ->
            if (want == id) "sky-laptop" to "conf for $host" else null
        }
        val help = String(pages.get("/", "192.168.43.1").body)
        assertTrue(help.contains("http://192.168.43.1:8899/proxy.pac"))
        assertTrue(help.contains("Sky&lt;Walker&gt;")) // escaped
        val pac = pages.get("/proxy.pac", "192.168.43.1")
        assertEquals("application/x-ns-proxy-autoconfig", pac.contentType)
        assertEquals(200, pages.get("/wpad.dat", "h").status)
        val conf = pages.get("/d/$id.conf", "192.168.43.1")
        assertEquals("sky-laptop.conf", conf.fileName)
        assertEquals("conf for 192.168.43.1", String(conf.body))
        assertEquals(404, pages.get("/d/ffffffffffffffffffffffff.conf", "h").status)
        assertEquals(404, pages.get("/d/../../etc.conf", "h").status)
        assertEquals(404, pages.get("/nope", "h").status)
    }

    @Test
    fun proxyPortServesPagesAndStillProxies() {
        val pages = SharePages(0, { null }) { _, _ -> null }
        val port = java.net.ServerSocket(0).use { it.localPort }
        val proxy = ShareProxy(port, pages = pages)
        proxy.start()
        try {
            val res = http(port, "GET /proxy.pac HTTP/1.1\r\nHost: x\r\n\r\n")
            assertTrue(res, res.startsWith("HTTP/1.1 200 OK"))
            assertTrue(res.contains("PROXY 127.0.0.1:0"))
            assertTrue(http(port, "POST / HTTP/1.1\r\nHost: x\r\n\r\n").startsWith("HTTP/1.1 405"))
            // A proxy request for something unreachable still gets the proxy's answer.
            assertTrue(http(port, "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\n\r\n").startsWith("HTTP/1.1 502"))
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun wifiQrEscaping() {
        assertEquals("WIFI:T:WPA;S:Sky\\;Net;P:pa\\:ss;;", OwnHotspot.wifiQrText("Sky;Net", "pa:ss"))
        assertEquals("WIFI:T:nopass;S:Open;;", OwnHotspot.wifiQrText("Open", ""))
    }

    private fun http(port: Int, request: String): String =
        Socket("127.0.0.1", port).use { s ->
            s.soTimeout = 15_000
            s.getOutputStream().write(request.toByteArray())
            val out = ByteArrayOutputStream()
            s.getInputStream().copyTo(out)
            out.toString("ISO-8859-1")
        }
}
