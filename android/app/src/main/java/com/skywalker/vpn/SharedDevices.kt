package com.skywalker.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

/**
 * Devices this phone shares its tunnel with over WireGuard ("Add a device").
 *
 * Each device gets its own peer on the server (POST /provision). Its config does
 * not point at the server but at this phone ([WgShareRelay] on [RELAY_PORT]),
 * which forwards the packets through the phone's own tunnel. So the device:
 *  - needs no Internet of its own, only this phone's Wi-Fi or hotspot;
 *  - gets the phone's stealth link and kill switch for free;
 *  - works for every app (games, calls), unlike the proxy.
 *
 * Stored in noBackupFilesDir: the configs contain private keys.
 */
class SharedDevices(dir: File) {

    data class Device(
        /** Random, unguessable; also the download link name. */
        val id: String,
        val name: String,
        /** Tunnel address on the server, e.g. "10.8.0.7". */
        val ip: String,
        /** The config exactly as the server issued it. */
        val config: String,
    )

    private val file = File(dir, "devices.json")

    @Synchronized
    fun list(): List<Device> = read().first

    /** Where [WgShareRelay] forwards device packets, as "host:port"; null if unknown yet. */
    @Synchronized
    fun relayTarget(): String? = read().second

    @Synchronized
    fun add(name: String, ip: String, config: String, relayTarget: String?): Device {
        val (devices, target) = read()
        require(devices.size < MAX_DEVICES) { "You have reached $MAX_DEVICES devices. Delete one to add another." }
        val d = Device(newId(), name, ip, config)
        write(devices + d, relayTarget ?: target)
        return d
    }

    @Synchronized
    fun rename(id: String, name: String) {
        val (devices, target) = read()
        write(devices.map { if (it.id == id) it.copy(name = name) else it }, target)
    }

    @Synchronized
    fun remove(id: String) {
        val (devices, target) = read()
        write(devices.filterNot { it.id == id }, target)
    }

    fun find(id: String): Device? = list().firstOrNull { it.id == id }

    private fun read(): Pair<List<Device>, String?> {
        if (!file.exists()) return emptyList<Device>() to null
        return try {
            val o = JSONObject(file.readText())
            val arr = o.optJSONArray("devices") ?: JSONArray()
            val list = (0 until arr.length()).map { i ->
                val d = arr.getJSONObject(i)
                Device(d.getString("id"), d.getString("name"), d.getString("ip"), d.getString("config"))
            }
            list to o.optString("relay_target").takeIf { it.isNotBlank() }
        } catch (e: Exception) {
            emptyList<Device>() to null
        }
    }

    private fun write(devices: List<Device>, relayTarget: String?) {
        val arr = JSONArray()
        devices.forEach {
            arr.put(JSONObject().put("id", it.id).put("name", it.name).put("ip", it.ip).put("config", it.config))
        }
        val o = JSONObject().put("devices", arr)
        if (relayTarget != null) o.put("relay_target", relayTarget)
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(o.toString())
        if (!tmp.renameTo(file)) {
            tmp.delete()
            error("could not save devices")
        }
    }

    companion object {
        const val RELAY_PORT = 51821
        const val MAX_DEVICES = 64
        /** Room for the phone's own WireGuard header around the device's packets. */
        const val DEVICE_MTU = 1200

        private fun newId(): String {
            val b = ByteArray(12).also { SecureRandom().nextBytes(it) }
            return b.joinToString("") { "%02x".format(it) }
        }

        /**
         * The device's config as it should be imported now: Endpoint = this phone
         * ([phoneHost]:[RELAY_PORT]), MTU lowered for the double encapsulation, and
         * a file name hint. Pure text rewrite so comments and order survive.
         */
        fun render(config: String, phoneHost: String, port: Int = RELAY_PORT): String {
            val out = StringBuilder()
            var section = ""
            var sawMtu = false
            val lines = config.replace("\r\n", "\n").trimEnd().lines()
            for ((i, line) in lines.withIndex()) {
                val t = line.trim()
                if (t.startsWith("[")) {
                    if (section == "interface" && !sawMtu) out.append("MTU = $DEVICE_MTU\n")
                    section = t.trim('[', ']').lowercase()
                }
                val key = t.substringBefore('=').trim().lowercase()
                when {
                    section == "peer" && key == "endpoint" -> out.append("Endpoint = $phoneHost:$port\n")
                    section == "interface" && key == "mtu" -> { sawMtu = true; out.append("MTU = $DEVICE_MTU\n") }
                    else -> out.append(line).append('\n')
                }
                if (i == lines.lastIndex && section == "interface" && !sawMtu) out.append("MTU = $DEVICE_MTU\n")
            }
            return out.toString()
        }

        /** A file name WireGuard accepts: letters, digits, - and _ only, max 15 chars. */
        fun fileName(name: String): String {
            val base = name.map { if (it.isLetterOrDigit() && it.code < 128) it else '-' }
                .joinToString("").trim('-').ifEmpty { "device" }
            return "sky-" + base.take(11)
        }
    }
}
