package com.skywalker.vpn

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "Devices": WireGuard profiles for devices that share this phone's tunnel.
 * Add one, show its QR code / download link, rename or delete it.
 */
class DevicesActivity : AppCompatActivity() {

    private lateinit var store: SharedDevices
    private lateinit var list: LinearLayout
    private lateinit var status: TextView
    private lateinit var addButton: Button
    private var busy = false

    private val dp get() = resources.displayMetrics.density

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = getString(R.string.devices_title)
        store = SharedDevices(noBackupFilesDir)

        val pad = (20 * dp).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        root.addView(TextView(this).apply {
            text = getString(R.string.devices_intro)
            alpha = 0.8f
        })
        status = TextView(this).apply { setPadding(0, pad / 2, 0, 0) }
        root.addView(status)
        addButton = Button(this).apply {
            text = getString(R.string.add_device)
            setOnClickListener { askName(null) }
        }
        root.addView(addButton, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
            topMargin = pad / 2
            gravity = Gravity.CENTER_HORIZONTAL
        })
        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(list)
        setContentView(ScrollView(this).apply { addView(root) })

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                ShareService.info.collect { showStatus(it) }
            }
        }
        refresh()
    }

    private fun showStatus(info: ShareService.Info?) {
        status.text = when {
            info == null -> getString(R.string.devices_sharing_off)
            !info.wgReady -> getString(R.string.devices_relay_not_ready)
            info.addresses.isEmpty() -> getString(R.string.devices_no_lan)
            else -> getString(R.string.devices_sharing_on, info.wgDevices)
        }
    }

    private fun refresh() {
        lifecycleScope.launch {
            val devices = withContext(Dispatchers.IO) { store.list() }
            list.removeAllViews()
            if (devices.isEmpty()) {
                list.addView(TextView(this@DevicesActivity).apply {
                    text = getString(R.string.no_devices)
                    alpha = 0.6f
                    setPadding(0, (16 * dp).toInt(), 0, 0)
                })
            }
            for (d in devices) list.addView(row(d))
        }
    }

    private fun row(d: SharedDevices.Device): LinearLayout {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, (16 * dp).toInt(), 0, 0)
        }
        box.addView(TextView(this).apply {
            text = d.name
            textSize = 18f
        })
        box.addView(TextView(this).apply {
            text = d.ip
            alpha = 0.6f
            typeface = android.graphics.Typeface.MONOSPACE
        })
        val buttons = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        fun b(label: Int, action: () -> Unit) = buttons.addView(
            Button(this, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
                text = getString(label)
                setOnClickListener { if (!busy) action() }
            }
        )
        b(R.string.show_config) { showConfig(d) }
        b(R.string.rename) { askName(d) }
        b(R.string.delete) { confirmDelete(d) }
        box.addView(buttons)
        return box
    }

    // ---- add / rename -----------------------------------------------------------

    private fun askName(existing: SharedDevices.Device?) {
        val input = EditText(this).apply {
            hint = getString(R.string.device_name_hint)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            setText(existing?.name.orEmpty())
            setSingleLine()
        }
        AlertDialog.Builder(this)
            .setTitle(if (existing == null) R.string.add_device else R.string.rename)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val name = input.text.toString().trim().take(40).ifEmpty { "Device" }
                if (existing == null) add(name) else rename(existing, name)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun add(name: String) {
        setBusy(true)
        toast(getString(R.string.creating_config))
        lifecycleScope.launch {
            try {
                val d = withContext(Dispatchers.IO) {
                    val phoneIp = ConfigStore(applicationContext).load()?.let { ConfigStore.describe(it.config) }.orEmpty()
                    val issued = Provisioner.provision(
                        BuildConfig.BACKEND_URL, BuildConfig.BACKEND_TOKEN, name = name, sharedBy = phoneIp,
                    )
                    store.add(name, issued.ip, issued.config, issued.relayTarget)
                }
                refresh()
                showConfig(d)
            } catch (t: Throwable) {
                toast(getString(R.string.add_device_failed, t.message ?: t.javaClass.simpleName))
            } finally {
                setBusy(false)
            }
        }
    }

    private fun rename(d: SharedDevices.Device, name: String) {
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { store.rename(d.id, name) }
            refresh()
        }
    }

    private fun confirmDelete(d: SharedDevices.Device) {
        AlertDialog.Builder(this)
            .setTitle(getString(R.string.delete_device_title, d.name))
            .setMessage(R.string.delete_device_message)
            .setPositiveButton(R.string.delete) { _, _ ->
                setBusy(true)
                lifecycleScope.launch {
                    try {
                        withContext(Dispatchers.IO) {
                            Provisioner.delete(BuildConfig.BACKEND_URL, BuildConfig.BACKEND_TOKEN, d.ip)
                            store.remove(d.id)
                        }
                        refresh()
                    } catch (t: Throwable) {
                        toast(getString(R.string.delete_device_failed, t.message ?: t.javaClass.simpleName))
                    } finally {
                        setBusy(false)
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    // ---- show QR / link -----------------------------------------------------------

    private fun showConfig(d: SharedDevices.Device) {
        val addrs = ShareService.info.value?.addresses.orEmpty().ifEmpty { ShareService.lanAddresses() }
        when {
            addrs.isEmpty() -> AlertDialog.Builder(this)
                .setTitle(d.name)
                .setMessage(R.string.devices_no_lan)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            addrs.size == 1 -> showConfigFor(d, addrs.single())
            else -> AlertDialog.Builder(this)
                .setTitle(R.string.which_network)
                .setItems(addrs.toTypedArray()) { _, i -> showConfigFor(d, addrs[i]) }
                .show()
        }
    }

    private fun showConfigFor(d: SharedDevices.Device, host: String) {
        val conf = SharedDevices.render(d.config, host)
        val link = "http://$host:${ShareProxy.DEFAULT_PORT}/d/${d.id}.conf"
        val pad = (16 * dp).toInt()
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, 0)
        }
        try {
            box.addView(ImageView(this).apply {
                setImageBitmap(QrCodes.bitmap(conf))
                adjustViewBounds = true
                contentDescription = getString(R.string.qr_description, d.name)
            }, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        } catch (e: Exception) {
            box.addView(TextView(this).apply { text = getString(R.string.qr_failed) })
        }
        box.addView(TextView(this).apply {
            text = getString(R.string.device_steps, link)
            setTextIsSelectable(true)
            setPadding(0, pad / 2, 0, 0)
        })
        if (ShareService.info.value == null) {
            box.addView(TextView(this).apply {
                text = getString(R.string.devices_sharing_off)
                setPadding(0, pad / 2, 0, 0)
            })
        }
        AlertDialog.Builder(this)
            .setTitle(d.name)
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton(R.string.copy_config) { _, _ -> copy(d.name, conf) }
            .setNeutralButton(R.string.copy_link) { _, _ -> copy(d.name, link) }
            .setNegativeButton(R.string.close, null)
            .show()
    }

    private fun copy(label: String, text: String) {
        getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(label, text))
        toast(getString(R.string.copied))
    }

    private fun setBusy(value: Boolean) {
        busy = value
        addButton.isEnabled = !value
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
