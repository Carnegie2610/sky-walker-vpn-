package com.skywalker.vpn

import android.content.Context
import com.wireguard.config.Config
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.StringReader

/**
 * Keeps this device's own profile in app-private storage: the WireGuard config
 * (tunnel.conf) and, if the backend offered one, the stealth transport
 * (transport.json).
 *
 * Stored under noBackupFilesDir so the private key never leaves the phone via
 * Android cloud backup.
 */
class ConfigStore(context: Context) {

    /** A WireGuard config plus how to carry it; [transport] null = plain UDP. */
    data class Profile(val config: Config, val transport: Transport?)

    private val file = File(context.noBackupFilesDir, "tunnel.conf")
    private val transportFile = File(context.noBackupFilesDir, "transport.json")

    /** The saved profile, or null if there is none (or it is unreadable). */
    fun load(): Profile? {
        if (!file.exists()) return null
        val cfg = try {
            parse(file.readText())
        } catch (e: Exception) {
            file.delete() // corrupt: forget it so a fresh profile can be fetched
            transportFile.delete()
            return null
        }
        val transport = try {
            if (transportFile.exists()) Transport.fromJson(JSONObject(transportFile.readText())) else null
        } catch (e: Exception) {
            transportFile.delete() // unreadable: fall back to plain UDP
            null
        }
        return Profile(cfg, transport)
    }

    /**
     * Validates [text] as a WireGuard config, then saves it with [transport]
     * (null removes any previous one). Throws if invalid.
     */
    fun save(text: String, transport: Transport?): Profile {
        val cfg = parse(text)
        writeAtomically(file, text)
        if (transport != null) writeAtomically(transportFile, transport.toJson().toString())
        else transportFile.delete()
        return Profile(cfg, transport)
    }

    private fun writeAtomically(target: File, text: String) {
        val tmp = File(target.parentFile, target.name + ".tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(target)) {
            tmp.delete()
            error("could not save profile")
        }
    }

    companion object {
        fun parse(text: String): Config =
            BufferedReader(StringReader(text)).use { Config.parse(it) }

        /** Human-readable tunnel address, e.g. "10.8.0.3". */
        fun describe(cfg: Config): String =
            cfg.`interface`.addresses.joinToString { it.address.hostAddress ?: it.toString() }
    }
}
