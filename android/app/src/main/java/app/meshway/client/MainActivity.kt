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

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.os.Handler
import android.os.Looper

// The service outlives the Activity. Never keep an Activity reference here.
private object Network : Tunnel {
    lateinit var backend: GoBackend
    val worker = Executors.newSingleThreadExecutor()
    @Volatile var bridge: RelayBridge? = null
    @Volatile var up = false
    @Volatile var busy = false
    override fun getName() = "Meshway"
    override fun onStateChange(newState: Tunnel.State) {
        up = newState == Tunnel.State.UP
        if (!up) { bridge?.close(); bridge = null }
    }
    fun init(context: android.content.Context) {
        if (!::backend.isInitialized) backend = GoBackend(context.applicationContext)
    }
}
private class Expired : Exception("登录已失效，请重新登录")
private class ApiError(val status: Int, message: String) : IllegalStateException(message)

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("meshway", MODE_PRIVATE) }
    private val server get() = prefs.getString("server", "").orEmpty()
    private val user get() = prefs.getString("user", "").orEmpty()
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var root: LinearLayout
    private lateinit var status: TextView
    private lateinit var action: Button
    private lateinit var picker: Button
    private lateinit var title: TextView
    private var nodes = emptyList<Pair<Long,String>>()
    private var selected = 0L
    private var home = false
    private val green = "#006B58"
    private val ink = "#102E2B"
    private fun dp(x: Int) = (x * resources.displayMetrics.density).toInt()
    private fun panel(color: String, radius: Int) = GradientDrawable().apply {
        cornerRadius = dp(radius).toFloat(); setColor(Color.parseColor(color))
    }
    private fun <T: View> add(v: T, gap: Int = 12, height: Int = -2): T {
        root.addView(v, LinearLayout.LayoutParams(-1, if (height < 0) height else dp(height)).apply { topMargin = dp(gap) })
        return v
    }
    private fun label(value: String, size: Int = 14, color: String = "#506B66") = add(TextView(this).apply {
        text = value; textSize = size.toFloat(); setTextColor(Color.parseColor(color))
        if (size >= 20) setTypeface(typeface, android.graphics.Typeface.BOLD)
    })
    private fun button(value: String, primary: Boolean = false, click: () -> Unit) = add(Button(this).apply {
        isAllCaps = false; text = value; textSize = 16f; setTextColor(Color.parseColor(if (primary) "#FFFFFF" else green))
        background = panel(if (primary) green else "#DDEFE9", 16)
        setOnClickListener { if (!Network.busy) click() }
    }, 14, 56)
    private fun field(h: String, value: String = "", password: Boolean = false) = add(EditText(this).apply {
        hint = h; setText(value); setSingleLine(); textSize = 16f; setPadding(dp(16),0,dp(16),0)
        inputType = InputType.TYPE_CLASS_TEXT or if (password) InputType.TYPE_TEXT_VARIATION_PASSWORD else InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        background = panel("#FFFFFF", 14)
    }, 12, 56)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Network.init(this)
        show(prefs.contains("session"))
    }
    private fun show(signedIn: Boolean) {
        home = signedIn
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(24),dp(45),dp(24),dp(48))
        }
        setContentView(ScrollView(this).apply { setBackgroundColor(Color.parseColor("#F2F7F5")); addView(root) })
        label("Meshway", 24, green)
        if (!home) {
            label("登录到你的网络", 29, ink)
            label("只需登录一次，下次打开即可选择出口。")
            val address = field("服务器地址（域名:端口）", server)
            val name = field("用户名", user)
            val password = field("密码", password = true)
            action = button("登录", true) {
                val base = address.text.toString().trim().trimEnd('/').let { if (it.contains("://")) it else "https://$it" }
                signIn(base, name.text.toString().trim(), password.text.toString())
            }
            button("注册 / 修改密码  ↗") {
                val url = android.net.Uri.parse("https://" + address.text.toString().trim().removePrefix("https://"))
                if (url.host.isNullOrEmpty() || url.userInfo != null) status.text = "请填写服务器地址"
                else runCatching { startActivity(Intent(Intent.ACTION_VIEW, url)) }.onFailure { status.text = "请在浏览器打开服务器地址" }
            }
        } else {
            label("$user   ·   ${server.removePrefix("https://")}")
            title = label("未连接", 34, ink)
            label("全局模式   /   IPv4 + IPv6", 14, green)
            label("出口节点")
            selected = prefs.getLong("last", 0)
            picker = button(prefs.getString("label", "正在获取节点…").orEmpty()) {
                if (nodes.isEmpty()) refresh() else AlertDialog.Builder(this).setTitle("选择在线出口")
                    .setItems(nodes.map { it.second }.toTypedArray()) { _, i -> select(nodes[i]) }.show()
            }
            action = button(if (Network.up) "断开连接" else "连接", true) {
                if (Network.up) stop() else if (selected == 0L) refresh() else {
                    val permission = VpnService.prepare(this)
                    if (permission == null) connect() else startActivityForResult(permission, 1001)
                }
            }
            button("刷新节点") { if (!Network.up) refresh() else status.text = "断开后可切换出口" }
            button("退出账号") { stop(true) }
        }
        status = label("")
        if (home && !Network.up && !Network.busy) refresh()
    }
    private fun select(item: Pair<Long,String>?) {
        selected = item?.first ?: 0
        picker.text = item?.second ?: "暂无在线出口，点此刷新"
    }
    private fun work(message: String, job: () -> Unit) {
        if (Network.busy) return
        Network.busy = true; action.isEnabled = false; status.text = message
        Network.worker.execute {
            try { job() } catch (e: Exception) {
                runOnUiThread {
                    if (e is Expired && !Network.up) { clear(); show(false) }
                    status.text = e.message ?: "操作失败，请重试"
                }
            } finally {
                Network.busy = false
                runOnUiThread {
                    action.isEnabled = true
                    if (home && nodes.isEmpty() && !Network.up && prefs.contains("session")) refresh()
                }
            }
        }
    }
    private fun clear() {
        val edit = prefs.edit().putString("server", server).putString("user", user).remove("session")
        edit.apply()
    }
    private fun signIn(base: String, name: String, password: String) = work("正在登录…") {
        val uri = java.net.URI(base)
        require(uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.rawPath.isEmpty() && uri.query == null && uri.fragment == null) { "请填写 HTTPS 服务器地址" }
        require(name.isNotEmpty() && password.isNotEmpty()) { "请填写用户名和密码" }
        val login = request(base,"POST","/api/v1/auth/login",null,JSONObject().put("name",name).put("password",password))
        check(!login.getJSONObject("user").optBoolean("must_change_password")) { "请先在服务器网页修改临时密码" }
        val accountToken = login.getString("access_token")
        val oldNode = prefs.getLong("node", 0)
        val oldPrivate = runCatching { secretPref("private_key") }.getOrDefault("")
        val oldPublic = prefs.getString("public_key", "").orEmpty()
        val oldDevice = runCatching { secretPref("device_token") }.getOrDefault("")
        var keys: KeyPair? = if (oldNode > 0 && oldPrivate.isNotBlank() && oldPublic.isNotBlank() && oldDevice.isNotBlank()) null else KeyPair()
        var publicKey = keys?.publicKey?.toBase64() ?: oldPublic
        fun enrollmentBody(): JSONObject {
            val body = JSONObject().put("name",android.os.Build.MODEL).put("public_key",publicKey)
            if (keys == null) body.put("node_id",oldNode).put("device_token",oldDevice)
            return body
        }
        // A revoked device answers 409. Drop the cached identity and enroll a fresh key once.
        val result = try { request(base,"POST","/api/v1/client",accountToken,enrollmentBody()) } catch (e: ApiError) {
            if (keys != null || e.status != 409) throw e
            val fresh = KeyPair(); keys = fresh; publicKey = fresh.publicKey.toBase64()
            request(base,"POST","/api/v1/client",accountToken,enrollmentBody())
        }
        prefs.edit().putString("server",base).putString("user",name).putLong("node",result.getJSONObject("node").getLong("id")).putString("public_key",publicKey).apply()
        keys?.let { putSecret("private_key",it.privateKey.toBase64()) }
        putSecret("device_token",result.getString("device_token"));putSecret("session",result.getString("access_token"))
        handler.post { show(true); if (!Network.busy && nodes.isEmpty() && status.text.isEmpty()) refresh() }
    }
    private fun api(path: String, body: JSONObject? = null) = request(server, if (body == null) "GET" else "POST", "/api/v1/$path",secretPref("session"),body)
    private fun refresh() = work("正在更新出口…") {
        val list = api("exits").getJSONArray("__array")
        nodes = (0 until list.length()).map { i ->
            val n = list.getJSONObject(i)
            n.getLong("id") to "${n.optString("note").ifBlank { n.getString("name") }}   ·   ${n.optInt("load")} 在线"
        }
        runOnUiThread { select(nodes.find { it.first == selected } ?: nodes.firstOrNull()); status.text = "" }
    }
    @Deprecated("System VPN consent")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode,resultCode,data)
        if (requestCode == 1001 && resultCode == RESULT_OK && home && selected > 0) connect()
    }
    private fun connect() {
        val id = selected; val caption = picker.text.toString()
        work("正在建立加密隧道…") {
            val result = api("connect",JSONObject().put("client_id",prefs.getLong("node",0)).put("exit_id",id))
            try {
                val relay = result.getJSONObject("relay")
                val bridge = RelayBridge(URL(server).host,relay.getInt("port"),relay.getString("key"))
                Network.bridge = bridge
                val config = Config.Builder().setInterface(Interface.Builder().excludeApplication(packageName)
                    .parsePrivateKey(secretPref("private_key"))
                    .parseAddresses(result.getString("client_address") + "/32, " + result.getString("client_address6") + "/128")
                    .parseDnsServers("1.1.1.1, 2606:4700:4700::1111").setMtu(1280).build())
                    .addPeer(Peer.Builder().parsePublicKey(result.getJSONObject("exit").getString("public_key"))
                        .parseAllowedIPs("0.0.0.0/0, ::/0").parseEndpoint("127.0.0.1:${bridge.localPort}")
                        .setPersistentKeepalive(15).build()).build()
                bridge.start()
                Network.backend.setState(Network,Tunnel.State.UP,config)
                prefs.edit().putLong("last",id).putString("label",caption).apply()
                runOnUiThread { status.text = "" }
            } catch (e: Exception) {
                Network.bridge?.close(); Network.bridge = null
                runCatching { api("disconnect",JSONObject()) }; throw e
            }
        }
    }
    private fun stop(logout: Boolean = false) = work("正在断开…") {
        if (Network.up) Network.backend.setState(Network,Tunnel.State.DOWN,null)
        val ok = runCatching { api(if (logout) "auth/logout" else "disconnect",JSONObject()) }.isSuccess
        if (logout) clear()
        runOnUiThread {
            if (logout) show(false)
            status.text = if (ok) "" else "本机已断开，服务器未确认，请稍后检查设备列表"
        }
    }
    private val update = object : Runnable {
        override fun run() {
            if (home && !Network.busy) {
                val up = Network.up
                val ready = up && Network.bridge?.ready == true && runCatching {
                    val stats = Network.backend.getStatistics(Network)
                    stats.peers().any { (stats.peer(it)?.latestHandshakeEpochMillis() ?: 0L) > System.currentTimeMillis() - 180000 }
                }.getOrDefault(false)
                title.text = if (!up) "未连接" else if (ready) "已连接" else "等待线路响应"
                action.text = if (up) "断开连接" else "连接"
                picker.isEnabled = !up
                if (up) status.text = if (ready) "流量正通过所选出口转发" else "隧道已保留，断开可恢复普通网络"
            }
            handler.postDelayed(this,1000)
        }
    }
    override fun onResume() { super.onResume(); handler.post(update) }
    override fun onPause() { handler.removeCallbacks(update); super.onPause() }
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
        connection.instanceFollowRedirects = false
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
        if (code == 401 && token != null) throw Expired()
        if (code !in 200..299) throw ApiError(code, JSONObject(text).optString("error", "Request failed ($code)"))
        return if (text.trimStart().startsWith("[")) JSONObject().put("__array", JSONArray(text)) else JSONObject(text)
    }

}
