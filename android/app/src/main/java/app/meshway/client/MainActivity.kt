package app.meshway.client

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.text.InputType
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.util.Base64
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.config.Interface
import com.wireguard.config.Peer
import com.wireguard.crypto.KeyPair
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val heartbeatWorker = Executors.newSingleThreadScheduledExecutor()
    private val prefs by lazy { getSharedPreferences("meshway", MODE_PRIVATE) }
    private val backend by lazy { GoBackend(applicationContext) }
    private var heartbeatTask: ScheduledFuture<*>? = null
    private var isConnected = false
    private val tunnel = object : Tunnel {
        override fun getName() = "Meshway"
        override fun onStateChange(newState: Tunnel.State) {
            isConnected = newState == Tunnel.State.UP
            if (isConnected) startHeartbeat() else stopHeartbeat()
            runOnUiThread { status.text = if (isConnected) "Tunnel is connected." else "Tunnel is disconnected." }
        }
    }
    private lateinit var serverInput: EditText
    private lateinit var nameInput: EditText
    private lateinit var passwordInput: EditText
    private lateinit var enrollmentInput: EditText
    private lateinit var status: TextView
    private lateinit var exits: Spinner
    private lateinit var loginButton: Button
    private lateinit var enrollButton: Button
    private lateinit var connectButton: Button
    private var exitNodes = emptyList<Node>()
    private var pendingConfig: Config? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        showScreen()
    }

    private fun showScreen() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(24, 20, 24, 20) }
        val scroll = ScrollView(this).apply { addView(root) }
        val title = TextView(this).apply { text = "Meshway"; textSize = 24f; setTextColor(0xff176b57.toInt()) }
        root.addView(title, matchWrap())
        serverInput = field("HTTPS control server", prefs.getString("server", "https://de.ikunhome.dpdns.org:9443") ?: "")
        nameInput = field("Username", prefs.getString("user", "") ?: "")
        passwordInput = field("Password", "", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        loginButton = button("Sign in") { signIn() }
        root.addView(serverInput); root.addView(nameInput); root.addView(passwordInput); root.addView(loginButton)
        root.addView(button("Create account") { register() })
        root.addView(divider())
        enrollmentInput = field("One-time client enrollment code", "")
        enrollButton = button("Enroll this device") { enroll() }
        root.addView(enrollmentInput); root.addView(enrollButton)
        exits = Spinner(this)
        root.addView(label("Online exit node")); root.addView(exits)
        connectButton = button("Connect globally") { connect() }
        root.addView(connectButton)
        root.addView(button("Disconnect") { disconnect() })
        status = TextView(this).apply { text = "Sign in to continue."; textSize = 14f; setPadding(0, 16, 0, 0) }
        root.addView(status)
        setContentView(scroll)
        if (secretPref("token").isNotBlank()) refreshExits()
    }

    private fun signIn() {
        val base = serverInput.text.toString().trim().trimEnd('/')
        val name = nameInput.text.toString().trim()
        val password = passwordInput.text.toString()
        if (!base.startsWith("https://") || name.isBlank() || password.isBlank()) { status.text = "Enter an HTTPS server, username, and password."; return }
        busy(true)
        worker.execute {
            try {
                val result = request(base, "POST", "/api/v1/auth/login", null, JSONObject().put("name", name).put("password", password))
                val user = result.getJSONObject("user")
                val token = result.getString("access_token")
                if (user.optBoolean("must_change_password")) {
                    runOnUiThread { busy(false); changePassword(base, token, password) }
                    return@execute
                }
                prefs.edit().putString("server", base).putString("user", name).apply()
                putSecret("token", token)
                runOnUiThread { busy(false); status.text = "Signed in as $name."; refreshExits() }
            } catch (error: Exception) { runOnUiThread { busy(false); status.text = error.message } }
        }
    }

    private fun changePassword(base: String, token: String, current: String) {
        val input = EditText(this).apply { inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD; hint = "New password (12-128 characters)" }
        AlertDialog.Builder(this).setTitle("Change temporary password").setView(input)
            .setPositiveButton("Update") { _, _ ->
                val next = input.text.toString()
                if (next.length < 12) { status.text = "Use at least 12 characters."; return@setPositiveButton }
                worker.execute {
                    try {
                        request(base, "POST", "/api/v1/auth/change-password", token, JSONObject().put("current", current).put("new", next))
                        runOnUiThread { status.text = "Password updated. Sign in again."; passwordInput.text.clear() }
                    } catch (error: Exception) { runOnUiThread { status.text = error.message } }
                }
            }.setNegativeButton("Cancel", null).show()
    }

    private fun register() {
        val base = serverInput.text.toString().trim().trimEnd('/')
        val name = nameInput.text.toString().trim()
        val password = passwordInput.text.toString()
        if (!base.startsWith("https://") || name.isBlank() || password.length < 12) { status.text = "Enter an HTTPS server, username, and a 12-character password."; return }
        worker.execute {
            try {
                request(base, "POST", "/api/v1/auth/register", null, JSONObject().put("name", name).put("password", password))
                runOnUiThread { status.text = "Account created. Sign in." }
            } catch (error: Exception) { runOnUiThread { status.text = error.message } }
        }
    }

    private fun enroll() {
        val code = enrollmentInput.text.toString().trim()
        val base = prefs.getString("server", "").orEmpty()
        val token = secretPref("token")
        if (code.isBlank() || token.isBlank()) { status.text = "Sign in and enter a one-time code."; return }
        busy(true)
        worker.execute {
            try {
                val keys = KeyPair()
                val result = request(base, "POST", "/api/v1/nodes/enroll", null,
                    JSONObject().put("token", code).put("name", android.os.Build.MODEL).put("public_key", keys.publicKey.toBase64()).put("endpoint", ""))
                val node = result.getJSONObject("node")
                prefs.edit().putLong("node_id", node.getLong("id")).putString("node_name", node.getString("name"))
                    .putString("address", node.getString("address")).putString("address6", node.getString("address6"))
                    .putString("public_key", keys.publicKey.toBase64()).putString("role", node.getString("role")).apply()
                putSecret("private_key", keys.privateKey.toBase64())
                putSecret("device_token", result.getString("device_token"))
                runOnUiThread { busy(false); enrollmentInput.text.clear(); status.text = "Device enrolled."; refreshExits() }
            } catch (error: Exception) { runOnUiThread { busy(false); status.text = error.message } }
        }
    }

    private fun refreshExits() {
        val base = prefs.getString("server", "").orEmpty()
        val token = secretPref("token")
        if (base.isBlank() || token.isBlank()) return
        worker.execute {
            try {
                val nodes = request(base, "GET", "/api/v1/nodes", token, null).getJSONArray("__array")
                val available = mutableListOf<Node>()
                for (index in 0 until nodes.length()) {
                    val item = nodes.getJSONObject(index)
                    if (item.optString("role") == "exit" && item.optBoolean("approved") && item.optBoolean("online"))
                        available.add(Node(item.getLong("id"), item.getString("name")))
                }
                runOnUiThread {
                    exitNodes = available
                    exits.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, available.map { it.name })
                    status.text = if (available.isEmpty()) "No approved online exit is available." else "${available.size} exit node(s) available."
                }
            } catch (error: Exception) { runOnUiThread { status.text = error.message } }
        }
    }

    private fun connect() {
        val id = prefs.getLong("node_id", 0)
        val token = secretPref("token")
        val base = prefs.getString("server", "").orEmpty()
        if (id <= 0 || prefs.getString("role", "") != "client") { status.text = "Enroll this device as a client first."; return }
        if (exitNodes.isEmpty() || exits.selectedItemPosition < 0) { status.text = "No approved online exit is available."; return }
        val selected = exitNodes[exits.selectedItemPosition]
        busy(true)
        worker.execute {
            try {
                val result = request(base, "POST", "/api/v1/connect", token, JSONObject().put("client_id", id).put("exit_id", selected.id))
                val exit = result.getJSONObject("exit")
                val config = Config.Builder().setInterface(Interface.Builder()
                    .parsePrivateKey(secretPref("private_key"))
                    .parseAddresses(result.getString("client_address") + "/32, " + result.getString("client_address6") + "/128")
                    .parseDnsServers("1.1.1.1, 2606:4700:4700::1111").setMtu(1380).build())
                    .addPeer(Peer.Builder().parsePublicKey(exit.getString("public_key"))
                        .parseAllowedIPs("0.0.0.0/0, ::/0").parseEndpoint(exit.getString("endpoint"))
                        .setPersistentKeepalive(25).build()).build()
                runOnUiThread {
                    busy(false)
                    pendingConfig = config
                    val permission = VpnService.prepare(this)
                    if (permission != null) startActivityForResult(permission, VPN_PERMISSION)
                    else startTunnel(config, selected.name)
                }
            } catch (error: Exception) { runOnUiThread { busy(false); status.text = error.message } }
        }
    }

    @Deprecated("Use the result to honor explicit user consent for the VPN")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_PERMISSION) {
            val config = pendingConfig
            pendingConfig = null
            if (resultCode == RESULT_OK && config != null) startTunnel(config, "selected exit")
            else status.text = "VPN permission was not granted."
        }
    }

    private fun startTunnel(config: Config, exitName: String) {
        worker.execute {
            try {
                backend.setState(tunnel, Tunnel.State.UP, config)
                runOnUiThread { status.text = "Connected globally through $exitName." }
            } catch (error: Exception) { runOnUiThread { status.text = error.message } }
        }
    }

    private fun disconnect() {
        worker.execute {
            try { backend.setState(tunnel, Tunnel.State.DOWN, null); runOnUiThread { status.text = "Disconnected." } }
            catch (error: Exception) { runOnUiThread { status.text = error.message } }
        }
    }

    private fun startHeartbeat() {
        if (heartbeatTask?.isCancelled == false) return
        heartbeatTask = heartbeatWorker.scheduleAtFixedRate({
            val base = prefs.getString("server", "").orEmpty()
            val token = secretPref("device_token")
            val id = prefs.getLong("node_id", 0)
            if (base.isNotBlank() && token.isNotBlank() && id > 0) {
                try { request(base, "POST", "/api/v1/nodes/heartbeat", token, JSONObject().put("node_id", id)) } catch (_: Exception) { }
            }
        }, 0, 15, TimeUnit.SECONDS)
    }

    private fun stopHeartbeat() {
        heartbeatTask?.cancel(false)
        heartbeatTask = null
    }

    private fun secretPref(name: String): String {
        val value = prefs.getString(name, "").orEmpty()
        if (!value.startsWith("enc:")) return value
        val bytes = Base64.decode(value.removePrefix("enc:"), Base64.NO_WRAP)
        val ivSize = 12
        if (bytes.size <= ivSize) throw IllegalStateException("Stored Meshway credential is invalid.")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, profileKey(), GCMParameterSpec(128, bytes.copyOfRange(0, ivSize)))
        return String(cipher.doFinal(bytes.copyOfRange(ivSize, bytes.size)), Charsets.UTF_8)
    }

    private fun putSecret(name: String, value: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, profileKey())
        val sealed = cipher.iv + cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        prefs.edit().putString(name, "enc:" + Base64.encodeToString(sealed, Base64.NO_WRAP)).apply()
    }

    private fun profileKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = "meshway-profile-v1"
        val existing = store.getKey(alias, null)
        if (existing is SecretKey) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build())
        return generator.generateKey()
    }

    private fun request(base: String, method: String, path: String, token: String?, body: JSONObject?): JSONObject {
        val connection = URL(base + path).openConnection() as HttpURLConnection
        connection.requestMethod = method
        connection.connectTimeout = 10_000
        connection.readTimeout = 15_000
        connection.setRequestProperty("Accept", "application/json")
        if (!token.isNullOrBlank()) connection.setRequestProperty("Authorization", "Bearer $token")
        if (body != null) {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
        }
        val code = connection.responseCode
        val text = (if (code in 200..299) connection.inputStream else connection.errorStream).bufferedReader().use { it.readText() }
        connection.disconnect()
        if (code !in 200..299) throw IllegalStateException(JSONObject(text).optString("error", "Request failed ($code)"))
        return if (text.trimStart().startsWith("[")) JSONObject().put("__array", JSONArray(text)) else JSONObject(text)
    }

    private fun field(hintText: String, value: String, type: Int = InputType.TYPE_CLASS_TEXT) = EditText(this).apply { hint = hintText; setText(value); inputType = type }
    private fun label(text: String) = TextView(this).apply { this.text = text; setPadding(0, 12, 0, 3) }
    private fun button(text: String, click: () -> Unit) = Button(this).apply { this.text = text; setOnClickListener { click() } }
    private fun divider() = View(this).apply { setBackgroundColor(0xffdce3e0.toInt()); layoutParams = LinearLayout.LayoutParams(-1, 1).apply { topMargin = 16; bottomMargin = 8 } }
    private fun matchWrap() = LinearLayout.LayoutParams(-1, -2)
    private fun busy(value: Boolean) { loginButton.isEnabled = !value; enrollButton.isEnabled = !value; connectButton.isEnabled = !value }

    override fun onDestroy() {
        worker.shutdownNow()
        if (!isConnected) heartbeatWorker.shutdownNow()
        super.onDestroy()
    }

    private data class Node(val id: Long, val name: String)

    companion object { private const val VPN_PERMISSION = 1001 }
}
