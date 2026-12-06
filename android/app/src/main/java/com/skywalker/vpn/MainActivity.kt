package com.skywalker.vpn

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.text.format.Formatter
import android.view.View
import android.net.Uri
import android.os.Build
import android.net.VpnService
import android.os.Bundle
import android.text.InputType
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.skywalker.vpn.databinding.ActivityMainBinding
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Sky Walker VPN — single-button WireGuard client.
 *
 * Flow:
 *   1. Each phone gets its own profile: on first launch the app asks the backend
 *      (POST /provision) for fresh keys + a tunnel IP and saves them (ConfigStore).
 *      Fallback: import a .conf by pasting it or picking a file.
 *   2. Ask Android for VPN consent (VpnService.prepare)
 *   3. GoBackend (owned by [Vpn]) brings the tunnel UP/DOWN on a background thread.
 *      With stealth on (and a profile that has a transport), WireGuard is carried
 *      over WebSocket/TLS through [StealthRelay] so it looks like HTTPS on the wire.
 *   4. Optional: share the tunnel with nearby devices via [ShareService]: proxy + help
 *      page + PAC on :8899, WireGuard relay for [DevicesActivity] on :51821, and
 *      optionally Sky Walker's own Wi-Fi ([OwnHotspot]).
 *   Also: pick Wi-Fi / mobile data for the tunnel, live speed, connection check,
 *   connect when the phone starts ([BootReceiver]).
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var store: ConfigStore
    private lateinit var prefs: Prefs

    @Volatile private var desiredUp = false
    private var profile: ConfigStore.Profile? = null
    private var busy = false

    // Android VPN consent dialog result
    private val vpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                applyState(Tunnel.State.UP)
            } else {
                setStatus("VPN permission denied")
            }
        }

    // Sharing shows an ongoing notification and, for Sky Walker Wi-Fi, needs Wi-Fi
    // permissions. Notifications are optional; the Wi-Fi permission is not.
    private val sharePermissions =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
            val wifiPerm = wifiPermission()
            if (prefs.ownWifi && wifiPerm != null && granted[wifiPerm] != true &&
                ContextCompat.checkSelfPermission(this, wifiPerm) != PackageManager.PERMISSION_GRANTED
            ) {
                toast(getString(R.string.wifi_permission_needed))
            } else {
                ShareService.start(this, prefs.ownWifi)
            }
            binding.shareSwitch.isChecked = ShareService.info.value != null
        }

    // "Import → Choose file"
    private val pickFile =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri != null) importFromUri(uri)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        store = ConfigStore(applicationContext)
        prefs = Prefs(applicationContext)

        binding.connectButton.setOnClickListener { toggle() }
        binding.newProfileButton.setOnClickListener { confirmNewProfile() }
        binding.importButton.setOnClickListener { showImportOptions() }
        binding.shareSwitch.setOnClickListener { toggleSharing() }
        binding.checkButton.setOnClickListener { runCheck() }
        binding.devicesButton.setOnClickListener { startActivity(Intent(this, DevicesActivity::class.java)) }
        binding.stealthSwitch.isChecked = prefs.stealth
        binding.stealthSwitch.setOnCheckedChangeListener { _, on -> prefs.stealth = on }
        binding.bootSwitch.isChecked = prefs.connectOnBoot
        binding.bootSwitch.setOnCheckedChangeListener { _, on -> prefs.connectOnBoot = on }

        binding.networkGroup.check(
            when (prefs.network) {
                NetworkChoice.AUTO -> R.id.netAuto
                NetworkChoice.WIFI -> R.id.netWifi
                NetworkChoice.MOBILE -> R.id.netMobile
            }
        )
        binding.networkGroup.addOnButtonCheckedListener { _, id, checked ->
            if (!checked) return@addOnButtonCheckedListener
            prefs.network = when (id) {
                R.id.netWifi -> NetworkChoice.WIFI
                R.id.netMobile -> NetworkChoice.MOBILE
                else -> NetworkChoice.AUTO
            }
        }
        binding.shareModeGroup.check(if (prefs.ownWifi) R.id.modeOwn else R.id.modeMine)
        binding.shareModeGroup.addOnButtonCheckedListener { _, id, checked ->
            if (checked) prefs.ownWifi = id == R.id.modeOwn
        }

        setStatus("Disconnected")
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { Vpn.state.collect { reflectState(it) } }
                launch { Vpn.stealth.collect { showConnectedStatus() } }
                launch { Vpn.via.collect { showConnectedStatus() } }
                launch { Vpn.traffic.collect { showTraffic(it) } }
                launch { ShareService.info.collect { reflectSharing() } }
                launch { ShareService.hotspot(applicationContext).state.collect { reflectSharing() } }
                launch { ShareService.error.collect { if (it != null) toast(it) } }
            }
        }
        lifecycleScope.launch {
            profile = withContext(Dispatchers.IO) { store.load() }
            showProfile()
            if (profile == null) fetchProfile(connectAfter = false)
        }
    }

    // ---- connect / disconnect ------------------------------------------------

    private fun toggle() {
        if (busy) return
        if (desiredUp) {
            applyState(Tunnel.State.DOWN)
        } else if (profile == null) {
            // No profile yet (e.g. backend was unreachable at launch): get one, then connect.
            fetchProfile(connectAfter = true)
        } else {
            requestConsentAndConnect()
        }
    }

    private fun requestConsentAndConnect() {
        // Request consent first; if already granted, prepare() returns null.
        val prepare = VpnService.prepare(this)
        if (prepare != null) vpnPermission.launch(prepare)
        else applyState(Tunnel.State.UP)
    }

    /** setState touches the network, so it must run off the main thread. */
    private fun applyState(target: Tunnel.State) {
        val prof = profile
        if (target == Tunnel.State.UP && prof == null) {
            setStatus("No profile yet")
            return
        }
        setStatus(if (target == Tunnel.State.UP) "Connecting…" else "Disconnecting…")
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    Vpn.setState(applicationContext, target, prof, prefs.stealth, prefs.network)
                }
            } catch (t: Throwable) {
                setStatus("Error: ${t.message}")
                toast(t.message ?: "failed")
            }
        }
    }

    private fun reflectState(state: Tunnel.State) {
        desiredUp = state == Tunnel.State.UP
        showConnectedStatus()
        binding.connectButton.text =
            getString(if (desiredUp) R.string.disconnect else R.string.connect)
        updateControls()
    }

    // ---- sharing (M4) ----------------------------------------------------------

    private fun toggleSharing() {
        if (ShareService.info.value != null) {
            ShareService.stop(this)
        } else if (desiredUp) {
            val needed = buildList {
                if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
                if (prefs.ownWifi) wifiPermission()?.let { add(it) }
            }.filter { ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED }
            if (needed.isEmpty()) ShareService.start(this, prefs.ownWifi)
            else sharePermissions.launch(needed.toTypedArray())
        }
        // The switch follows the real service state, not the tap.
        binding.shareSwitch.isChecked = ShareService.info.value != null
    }

    /** Permission Android requires to create a local-only hotspot, or null if none. */
    private fun wifiPermission(): String? = when {
        Build.VERSION.SDK_INT >= 33 -> Manifest.permission.NEARBY_WIFI_DEVICES
        Build.VERSION.SDK_INT >= 26 -> Manifest.permission.ACCESS_FINE_LOCATION
        else -> null
    }

    private fun reflectSharing() {
        val info = ShareService.info.value
        binding.shareSwitch.isChecked = info != null
        val hs = ShareService.hotspot(applicationContext).state.value
        val parts = mutableListOf<String>()
        var wifiQr: android.graphics.Bitmap? = null
        if (info == null) {
            parts += getString(R.string.share_hint)
        } else {
            if (info.ownWifi) when (hs) {
                is OwnHotspot.State.On -> {
                    parts += getString(R.string.share_wifi_on, hs.ssid, hs.password)
                    wifiQr = runCatching { QrCodes.bitmap(OwnHotspot.wifiQrText(hs.ssid, hs.password), 480) }.getOrNull()
                }
                OwnHotspot.State.Starting, OwnHotspot.State.Off -> parts += getString(R.string.share_wifi_starting)
                is OwnHotspot.State.Failed -> parts += getString(R.string.share_wifi_failed, hs.reason)
            } else {
                parts += getString(R.string.share_hotspot_note)
            }
            val host = info.addresses.firstOrNull()
            parts += if (host == null) getString(R.string.share_no_lan, info.port)
            else getString(
                R.string.share_on, host, info.port,
                info.addresses.joinToString(", ") { "$it:${info.port}" },
                info.connections, info.wgDevices,
            )
        }
        binding.shareText.text = parts.joinToString("\n\n")
        binding.wifiQr.visibility = if (wifiQr != null) View.VISIBLE else View.GONE
        binding.wifiQr.setImageBitmap(wifiQr)
        updateControls()
    }

    // ---- live traffic / connection check ---------------------------------------

    private fun showTraffic(t: Vpn.Traffic) {
        binding.trafficBox.visibility = if (desiredUp && t.connectedSinceMs > 0) View.VISIBLE else View.GONE
        if (!desiredUp) return
        binding.speedText.text = getString(R.string.speed_line, rate(t.rxPerSec), rate(t.txPerSec))
        binding.speedChart.setData(t.history)
        val secs = (System.currentTimeMillis() - t.connectedSinceMs) / 1000
        val hs = if (t.handshakeAgeSec < 0) getString(R.string.handshake_none) else duration(t.handshakeAgeSec) + " ago"
        binding.trafficDetails.text = getString(
            R.string.traffic_details,
            Formatter.formatShortFileSize(this, t.rxTotal),
            Formatter.formatShortFileSize(this, t.txTotal),
            duration(secs), hs,
        )
    }

    private fun rate(bytesPerSec: Long) = Formatter.formatShortFileSize(this, bytesPerSec) + "/s"

    private fun duration(secs: Long) = when {
        secs < 60 -> "${secs}s"
        secs < 3600 -> "${secs / 60}m ${secs % 60}s"
        else -> "${secs / 3600}h ${secs % 3600 / 60}m"
    }

    private fun runCheck() {
        binding.checkButton.isEnabled = false
        binding.checkButton.text = getString(R.string.checking)
        lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) { ConnectionCheck.run(applicationContext) }
            binding.checkButton.isEnabled = true
            binding.checkButton.text = getString(R.string.check_connection)
            AlertDialog.Builder(this@MainActivity)
                .setTitle(r.headline)
                .setMessage(r.lines.joinToString("\n"))
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(R.string.copy_summary) { _, _ ->
                    getSystemService(ClipboardManager::class.java)
                        .setPrimaryClip(ClipData.newPlainText("Sky Walker check", r.summary))
                    toast(getString(R.string.copied))
                }
                .show()
        }
    }

    // ---- profile: fetch from backend ----------------------------------------

    private fun confirmNewProfile() {
        AlertDialog.Builder(this)
            .setTitle(R.string.new_profile)
            .setMessage(R.string.new_profile_confirm)
            .setPositiveButton(R.string.new_profile) { _, _ -> fetchProfile(connectAfter = false) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun fetchProfile(connectAfter: Boolean) {
        if (busy) return
        setBusy(true)
        setStatus("Getting your profile…")
        lifecycleScope.launch {
            try {
                val issued = withContext(Dispatchers.IO) {
                    Provisioner.provision(BuildConfig.BACKEND_URL, BuildConfig.BACKEND_TOKEN)
                }
                profile = withContext(Dispatchers.IO) { store.save(issued.config, issued.transport) }
                showProfile()
                setStatus("Disconnected")
                if (connectAfter) requestConsentAndConnect()
            } catch (t: Throwable) {
                android.util.Log.e("SkyWalker", "provision failed for ${BuildConfig.BACKEND_URL}", t)
                setStatus("Couldn't get a profile — tap Import to add one manually")
                toast("${t.javaClass.simpleName}: ${t.message ?: "no detail"}")
            } finally {
                setBusy(false)
            }
        }
    }

    // ---- profile: manual import (fallback) -----------------------------------

    private fun showImportOptions() {
        AlertDialog.Builder(this)
            .setTitle(R.string.import_profile)
            .setItems(arrayOf(getString(R.string.paste_config), getString(R.string.choose_file))) { _, which ->
                if (which == 0) showPasteDialog() else pickFile.launch(arrayOf("*/*"))
            }
            .show()
    }

    private fun showPasteDialog() {
        val input = EditText(this).apply {
            hint = "[Interface]\nPrivateKey = …"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 6
            typeface = android.graphics.Typeface.MONOSPACE
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.paste_config)
            .setView(input)
            .setPositiveButton(R.string.save) { _, _ -> importText(input.text.toString()) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun importFromUri(uri: Uri) {
        lifecycleScope.launch {
            val text = try {
                withContext(Dispatchers.IO) {
                    contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                }
            } catch (t: Throwable) { null }
            if (text == null) toast("Couldn't read that file") else importText(text)
        }
    }

    private fun importText(text: String) {
        lifecycleScope.launch {
            try {
                // A pasted .conf carries no transport: it connects over plain UDP.
                profile = withContext(Dispatchers.IO) { store.save(text.trim() + "\n", null) }
                showProfile()
                toast("Profile imported")
            } catch (t: Throwable) {
                toast("Not a valid WireGuard config: ${t.message}")
            }
        }
    }

    // ---- UI helpers ------------------------------------------------------------

    private fun showProfile() {
        binding.profileText.text = profile?.let { getString(R.string.profile_ip, ConfigStore.describe(it.config)) }
            ?: getString(R.string.no_profile)
        updateControls()
    }

    private fun showConnectedStatus() {
        if (!desiredUp) {
            setStatus("Disconnected")
            return
        }
        val link = Vpn.stealth.value
        val via = Vpn.via.value?.let { " via $it" } ?: ""
        setStatus(if (link == null) "Connected$via" else "Connected$via · stealth $link")
    }

    private fun setBusy(value: Boolean) {
        busy = value
        updateControls()
    }

    /** Profile can't be swapped mid-connection or while a fetch is running. */
    private fun updateControls() {
        binding.connectButton.isEnabled = !busy
        binding.newProfileButton.isEnabled = !busy && !desiredUp
        binding.importButton.isEnabled = !busy && !desiredUp
        binding.shareSwitch.isEnabled = desiredUp
        // The network and sharing mode are fixed while they are in use.
        val sharing = ShareService.info.value != null
        for (i in 0 until binding.networkGroup.childCount) binding.networkGroup.getChildAt(i).isEnabled = !desiredUp && !busy
        for (i in 0 until binding.shareModeGroup.childCount) binding.shareModeGroup.getChildAt(i).isEnabled = !sharing
        // Stealth needs a transport from the backend; it can't change mid-connection.
        binding.stealthSwitch.isEnabled = !busy && !desiredUp && profile?.transport != null
    }

    private fun setStatus(text: String) {
        binding.statusText.text = text
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
