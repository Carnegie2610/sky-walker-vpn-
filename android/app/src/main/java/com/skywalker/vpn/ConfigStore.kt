package com.skywalker.vpn

import android.content.Context
import com.wireguard.config.Config
import java.io.BufferedReader
import java.io.File
import java.io.StringReader

/**
 * Keeps this device's own WireGuard profile in app-private storage.
 *
 * Stored under noBackupFilesDir so the private key never leaves the phone via
 * Android cloud backup.
 */
class ConfigStore(context: Context) {

    private val file = File(context.noBackupFilesDir, "tunnel.conf")

    /** The saved profile, or null if there is none (or it is unreadable). */
    fun load(): Config? {
        if (!file.exists()) return null
        return try {
            parse(file.readText())
        } catch (e: Exception) {
            file.delete() // corrupt: forget it so a fresh profile can be fetched
            null
        }
    }

    /** Validates [text] as a WireGuard config, then saves it. Throws if invalid. */
    fun save(text: String): Config {
        val cfg = parse(text)
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(file)) {
            tmp.delete()
            error("could not save profile")
        }
        return cfg
    }

    companion object {
        fun parse(text: String): Config =
            BufferedReader(StringReader(text)).use { Config.parse(it) }

        /** Human-readable tunnel address, e.g. "10.8.0.3". */
        fun describe(cfg: Config): String =
            cfg.`interface`.addresses.joinToString { it.address.hostAddress ?: it.toString() }
    }
}
