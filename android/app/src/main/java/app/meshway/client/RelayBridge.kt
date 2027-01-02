package app.meshway.client

import android.os.SystemClock.elapsedRealtime
import android.util.Base64
import java.io.*
import java.net.*
import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/** Loopback transports only encrypted WireGuard datagrams. The outer framing
 * matches internal/relay/protocol.go. Never accept a destination from a frame. */
class RelayBridge(host: String, port: Int, encodedKey: String) : Closeable {
    private val key = Base64.decode(encodedKey, Base64.DEFAULT).also { require(it.size == 32) }
    private val id = MessageDigest.getInstance("SHA-256").digest(key).copyOf(16)
    private val remote = InetSocketAddress(host, port).also { require(!it.isUnresolved) }
    private val udp = DatagramSocket()
    private val local = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
    val localPort get() = local.localPort
    @Volatile private var target: SocketAddress? = null
    @Volatile private var tls: SSLSocket? = null
    @Volatile private var lastUDP = -10000L
    @Volatile private var lastPeer = -10000L
    val ready get() = !local.isClosed && elapsedRealtime() - lastPeer < 10000
    private var seq = 0L
    private var high = 0L
    private var bits = 0L

    private fun mac(b: ByteArray, direction: Byte): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256")); update(direction)
        update(b, 0, 24); update(b, 56, b.size - 56); doFinal()
    }
    private fun frame(payload: ByteArray): ByteArray {
        val b = ByteBuffer.allocate(56 + payload.size).put(id).putLong(++seq).apply { position(56); put(payload) }.array()
        mac(b, 0).copyInto(b, 24)
        return b
    }
    @Synchronized private fun send(payload: ByteArray = byteArrayOf()) {
        val stream = tls
        if (payload.isEmpty() || stream == null) {
            val b = frame(payload)
            try { udp.send(DatagramPacket(b, b.size, remote)) } catch (_: IOException) { }
        }
        if (stream != null) try {
            val b = frame(payload)
            DataOutputStream(stream.outputStream).apply { writeShort(b.size); write(b); flush() }
        } catch (_: IOException) { runCatching { stream.close() } }
    }
    @Synchronized private fun receive(b: ByteArray, datagram: Boolean) {
        if (b.size !in 56..2048 || !id.contentEquals(b.copyOf(16)) ||
            !MessageDigest.isEqual(mac(b, 1), b.copyOfRange(24, 56))) return
        val n = ByteBuffer.wrap(b).getLong(16)
        if (n <= 0 || high - n >= 64) return
        if (n > high) {
            bits = if (n - high >= 64) 0L else bits shl (n - high).toInt()
            high = n
        }
        val mask = 1L shl (high - n).toInt()
        if (bits and mask != 0L) return
        bits = bits or mask
        if (datagram) {
            lastUDP = elapsedRealtime()
            runCatching { tls?.close() }
            tls = null
        }
        if (b.size > 57 || b.size == 57 && b[56].toInt() == 1) lastPeer = elapsedRealtime()
        if (b.size > 57) target?.let { local.send(DatagramPacket(b, 56, b.size - 56, it)) }
    }
    private fun pump(socket: DatagramSocket) = thread(isDaemon = true) {
        val buf = ByteArray(2049)
        while (!socket.isClosed) try {
            val p = DatagramPacket(buf, buf.size)
            socket.receive(p)
            if (socket === local) {
                if (!p.address.isLoopbackAddress || p.length > 1992) continue
                target = p.socketAddress
                send(buf.copyOf(p.length))
            } else if (p.socketAddress == remote) receive(buf.copyOf(p.length), true)
        } catch (_: IOException) { if (!socket.isClosed) Thread.sleep(100) }
    }
    fun start() {
        pump(local); pump(udp)
        thread(isDaemon = true) {
            while (!local.isClosed) { send(); Thread.sleep(2000) }
        }
        thread(isDaemon = true) {
            while (!local.isClosed) {
                Thread.sleep(2000)
                if (local.isClosed || elapsedRealtime() - lastUDP < 5000) continue
                try {
                    Socket().use { raw ->
                        raw.connect(remote, 6000)
                        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        (factory.createSocket(raw, remote.hostString, remote.port, true) as SSLSocket).use { s ->
                            s.soTimeout = 15000
                            s.sslParameters = s.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                            s.startHandshake()
                            if (local.isClosed || elapsedRealtime() - lastUDP < 5000) return@use
                            tls = s
                            send()
                            val input = DataInputStream(s.inputStream)
                            while (!local.isClosed) {
                                val len = input.readUnsignedShort()
                                if (len !in 56..2048) break
                                receive(ByteArray(len).also { input.readFully(it) }, false)
                            }
                        }
                    }
                } catch (_: IOException) { /* reconnect with backoff */ } finally { tls = null }
            }
        }
    }
    override fun close() {
        local.close(); udp.close(); runCatching { tls?.close() }
    }
}
