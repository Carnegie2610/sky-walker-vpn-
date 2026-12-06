package com.skywalker.vpn

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.app.NotificationChannelCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Foreground service that shares the tunnel while the VPN is up:
 *  - [ShareProxy] on :8899: HTTP + SOCKS5 proxy, plus the help page and PAC file
 *  - [WgShareRelay] on :51821: WireGuard for devices added in Devices
 *  - optionally [OwnHotspot]: Sky Walker's own Wi-Fi for the devices to join
 * It stops itself the moment the tunnel goes down, so shared devices can never
 * fall back to the phone's plain connection.
 */
class ShareService : Service() {

    data class Info(
        val addresses: List<String>,
        val port: Int,
        val connections: Int,
        /** WireGuard devices currently talking through the relay. */
        val wgDevices: Int = 0,
        /** False if the WireGuard relay could not start (e.g. no relay target yet). */
        val wgReady: Boolean = false,
        val ownWifi: Boolean = false,
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var proxy: ShareProxy? = null
    private var wgRelay: WgShareRelay? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (proxy != null) return START_NOT_STICKY

        // Must go foreground promptly after startForegroundService(), even if we bail out.
        ServiceCompat.startForeground(
            this, NOTIFICATION_ID, buildNotification(),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        if (Vpn.state.value != Tunnel.State.UP) {
            stopSelf()
            return START_NOT_STICKY
        }
        val ownWifi = intent?.getBooleanExtra(EXTRA_OWN_WIFI, false) == true
        val devices = SharedDevices(noBackupFilesDir)
        val hs = hotspot(this)
        val pages = SharePages(
            ShareProxy.DEFAULT_PORT,
            wifiName = { (hs.state.value as? OwnHotspot.State.On)?.ssid },
            deviceConfig = { id, host ->
                devices.find(id)?.let { SharedDevices.fileName(it.name) to SharedDevices.render(it.config, host) }
            },
        )
        val p = ShareProxy(ShareProxy.DEFAULT_PORT, { n -> _info.update { it?.copy(connections = n) } }, pages)
        try {
            p.start()
        } catch (e: Exception) {
            _error.value = "Couldn't open port ${ShareProxy.DEFAULT_PORT}: ${e.message}"
            stopSelf()
            return START_NOT_STICKY
        }
        proxy = p

        startWgRelay(devices)
        _error.value = null
        _info.value = Info(lanAddresses(), ShareProxy.DEFAULT_PORT, 0, 0, wgRelay != null, ownWifi)
        if (ownWifi) hs.start()

        // Kill switch: tunnel down -> sharing off.
        scope.launch {
            Vpn.state.collect { if (it != Tunnel.State.UP) stopSelf() }
        }
        // Addresses change when the hotspot / Sky Walker Wi-Fi comes and goes.
        scope.launch {
            while (isActive) {
                if (wgRelay == null) startWgRelay(devices) // relay target learned after a device was added
                val addrs = lanAddresses()
                val wg = wgRelay?.deviceCount ?: 0
                _info.update { it?.copy(addresses = addrs, wgDevices = wg, wgReady = wgRelay != null) }
                NotificationManagerCompat.from(this@ShareService).let {
                    if (it.areNotificationsEnabled()) runCatching { it.notify(NOTIFICATION_ID, buildNotification()) }
                }
                delay(3_000)
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        proxy?.stop()
        proxy = null
        wgRelay?.stop()
        wgRelay = null
        hotspot(this).stop()
        _info.value = null
        super.onDestroy()
    }

    /** WireGuard relay: needs to know where the server listens inside the tunnel. */
    private fun startWgRelay(devices: SharedDevices) {
        val target = WgShareRelay.parseTarget(devices.relayTarget() ?: defaultRelayTarget()) ?: return
        wgRelay = try {
            WgShareRelay(SharedDevices.RELAY_PORT, target).also { it.start() }
        } catch (e: Exception) {
            if (_error.value == null) {
                _error.value = "WireGuard sharing could not start on port ${SharedDevices.RELAY_PORT}: ${e.message}"
            }
            null
        }
    }

    /** Server's tunnel address (x.y.z.1 of the phone's /24) and WireGuard's usual port. */
    private fun defaultRelayTarget(): String? {
        val addr = ConfigStore(this).load()?.config?.`interface`?.addresses?.firstOrNull()?.address
            as? Inet4Address ?: return null
        val b = addr.address
        return "${b[0].toInt() and 255}.${b[1].toInt() and 255}.${b[2].toInt() and 255}.1:51820"
    }

    private fun buildNotification(): Notification {
        NotificationManagerCompat.from(this).createNotificationChannel(
            NotificationChannelCompat.Builder(CHANNEL, NotificationManagerCompat.IMPORTANCE_LOW)
                .setName(getString(R.string.share_channel))
                .build()
        )
        val stop = PendingIntent.getService(
            this, 0, Intent(this, ShareService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val i = _info.value
        val where = lanAddresses().joinToString { "$it:${ShareProxy.DEFAULT_PORT}" }
            .ifEmpty { "port ${ShareProxy.DEFAULT_PORT}" }
        val text = buildString {
            append(getString(R.string.share_proxy_at, where))
            if (i != null && i.wgDevices > 0) append(" · ${i.wgDevices} WireGuard")
            (hotspot(this@ShareService).state.value as? OwnHotspot.State.On)?.let { append(" · Wi-Fi ${it.ssid}") }
        }
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(getString(R.string.share_notification_title))
            .setContentText(text)
            .setContentIntent(open)
            .addAction(0, getString(R.string.stop), stop)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    companion object {
        private const val CHANNEL = "share"
        private const val NOTIFICATION_ID = 4
        private const val ACTION_STOP = "com.skywalker.vpn.STOP_SHARING"
        private const val EXTRA_OWN_WIFI = "own_wifi"

        private val _info = MutableStateFlow<Info?>(null)
        /** Non-null while sharing is running. */
        val info: StateFlow<Info?> = _info

        private val _error = MutableStateFlow<String?>(null)
        val error: StateFlow<String?> = _error

        @Volatile private var hotspot: OwnHotspot? = null

        /** The process-wide Sky Walker Wi-Fi (state is observed by the UI). */
        fun hotspot(context: Context): OwnHotspot =
            hotspot ?: synchronized(this) { hotspot ?: OwnHotspot(context).also { hotspot = it } }

        fun start(context: Context, ownWifi: Boolean) = ContextCompat.startForegroundService(
            context, Intent(context, ShareService::class.java).putExtra(EXTRA_OWN_WIFI, ownWifi),
        )

        fun stop(context: Context) =
            context.startService(Intent(context, ShareService::class.java).setAction(ACTION_STOP))

        /** IPv4 addresses other devices can reach: Wi-Fi, hotspot, USB tether. */
        fun lanAddresses(): List<String> = try {
            NetworkInterface.getNetworkInterfaces().toList()
                .filter { it.isUp && !it.isLoopback && SKIP_IFACES.none { p -> it.name.startsWith(p) } }
                .flatMap { it.inetAddresses.toList() }
                .filterIsInstance<Inet4Address>()
                .filter { it.isSiteLocalAddress }
                .mapNotNull { it.hostAddress }
                .distinct()
        } catch (e: Exception) {
            emptyList()
        }

        // tun = our VPN, rmnet/ccmni/v4- = mobile data (not reachable by nearby devices)
        private val SKIP_IFACES = listOf("tun", "rmnet", "ccmni", "v4-", "dummy")
    }
}
