package com.skywalker.vpn

import android.Manifest
import android.content.pm.PackageManager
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
 *   4. Optional: share the tunnel with nearby devices via [ShareService] (proxy on :8899)
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var store: ConfigStore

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

    // Sharing shows an ongoing notification; ask once, but share either way.
    private val notifPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { ShareService.start(this) }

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

        binding.connectButton.setOnClickListener { toggle() }
        binding.newProfileButton.setOnClickListener { confirmNewProfile() }
        binding.importButton.setOnClickListener { showImportOptions() }
        binding.shareSwitch.setOnClickListener { toggleSharing() }
        binding.stealthSwitch.isChecked = stealthPref
        binding.stealthSwitch.setOnCheckedChangeListener { _, on -> stealthPref = on }

        setStatus("Disconnected")
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { Vpn.state.collect { reflectState(it) } }
                launch { Vpn.stealth.collect { showConnectedStatus() } }
                launch { ShareService.info.collect { reflectSharing(it) } }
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
                    Vpn.setState(applicationContext, target, prof, stealthPref)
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
            if (Build.VERSION.SDK_INT >= 33 &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                ShareService.start(this)
            }
        }
        // The switch follows the real service state, not the tap.
        binding.shareSwitch.isChecked = ShareService.info.value != null
    }

    private fun reflectSharing(info: ShareService.Info?) {
        binding.shareSwitch.isChecked = info != null
        binding.shareText.text = when {
            info == null -> getString(R.string.share_hint)
            info.addresses.isEmpty() -> getString(R.string.share_no_lan, info.port)
            else -> getString(
                R.string.share_on,
                info.addresses.joinToString("\n") { "$it:${info.port}" },
                info.connections,
            )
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
        setStatus(if (link == null) "Connected" else "Connected · stealth $link")
    }

    private var stealthPref: Boolean
        get() = getPreferences(MODE_PRIVATE).getBoolean("stealth", true)
        set(value) = getPreferences(MODE_PRIVATE).edit().putBoolean("stealth", value).apply()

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
        // Stealth needs a transport from the backend; it can't change mid-connection.
        binding.stealthSwitch.isEnabled = !busy && !desiredUp && profile?.transport != null
    }

    private fun setStatus(text: String) {
        binding.statusText.text = text
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
