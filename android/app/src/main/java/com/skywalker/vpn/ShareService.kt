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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Foreground service that runs [ShareProxy] while the VPN is up (Milestone 4).
 * It stops itself the moment the tunnel goes down, so shared devices can never
 * fall back to the phone's plain connection.
 */
class ShareService : Service() {

    data class Info(val addresses: List<String>, val port: Int, val connections: Int)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var proxy: ShareProxy? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (proxy != null) return START_NOT_STICKY

        // Must go foreground promptly after startForegroundService(), even if we bail out.
        ServiceCompat.startForeground(
            this, NOTIFICATION_ID, buildNotification(lanAddresses()),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        if (Vpn.state.value != Tunnel.State.UP) {
            stopSelf()
            return START_NOT_STICKY
        }
        val p = ShareProxy(ShareProxy.DEFAULT_PORT) { n ->
            _info.update { it?.copy(connections = n) }
        }
        try {
            p.start()
        } catch (e: Exception) {
            _error.value = "Couldn't open port ${ShareProxy.DEFAULT_PORT}: ${e.message}"
            stopSelf()
            return START_NOT_STICKY
        }
        proxy = p
        _error.value = null
        _info.value = Info(lanAddresses(), ShareProxy.DEFAULT_PORT, 0)

        // Kill switch: tunnel down -> sharing off.
        scope.launch {
            Vpn.state.collect { if (it != Tunnel.State.UP) stopSelf() }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        proxy?.stop()
        proxy = null
        _info.value = null
        super.onDestroy()
    }

    private fun buildNotification(addresses: List<String>): Notification {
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
        val where = addresses.joinToString { "$it:${ShareProxy.DEFAULT_PORT}" }
            .ifEmpty { "port ${ShareProxy.DEFAULT_PORT}" }
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(getString(R.string.share_notification_title))
            .setContentText(getString(R.string.share_proxy_at, where))
            .setContentIntent(open)
            .addAction(0, getString(R.string.stop), stop)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL = "share"
        private const val NOTIFICATION_ID = 4
        private const val ACTION_STOP = "com.skywalker.vpn.STOP_SHARING"

        private val _info = MutableStateFlow<Info?>(null)
        /** Non-null while sharing is running. */
        val info: StateFlow<Info?> = _info

        private val _error = MutableStateFlow<String?>(null)
        val error: StateFlow<String?> = _error

        fun start(context: Context) =
            ContextCompat.startForegroundService(context, Intent(context, ShareService::class.java))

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
