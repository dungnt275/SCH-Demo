// Complete MainActivity.kt with all necessary classes
@file:OptIn(ExperimentalMaterial3Api::class)

package com.bank.tabletclient

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import android.graphics.BitmapFactory
import android.util.Base64
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import coil.compose.rememberAsyncImagePainter
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import okhttp3.*
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.util.*
import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import android.util.Log
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// Data Models
data class DiscoveredServer(
    val username: String,
    val deviceName: String,
    val ip: String,
    val port: Int,
    val capabilities: List<String>,
    val lastSeen: Long
)

data class RegistrationState(
    val isRegistered: Boolean = false,
    val qrCodeUrl: String? = null,
    val registrationCode: String? = null,
    val message: String? = null
)

sealed class ConnectionState {
    object Disconnected : ConnectionState()
    object Connecting : ConnectionState()
    object Authenticating : ConnectionState()
    object Connected : ConnectionState()
    data class Error(val message: String) : ConnectionState()
}

// Secure Storage Manager
class SecureStorage(context: Context) {
    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val sharedPreferences = EncryptedSharedPreferences.create(
        context,
        "secure_prefs",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    fun saveSessionToken(token: String) {
        sharedPreferences.edit().putString("session_token", token).apply()
    }

    fun getSessionToken(): String? {
        return sharedPreferences.getString("session_token", null)
    }

    fun saveDeviceId(deviceId: String) {
        sharedPreferences.edit().putString("device_id", deviceId).apply()
    }

    fun getDeviceId(): String {
        var deviceId = sharedPreferences.getString("device_id", null)
        if (deviceId == null) {
            deviceId = UUID.randomUUID().toString()
            saveDeviceId(deviceId)
        }
        return deviceId
    }

    fun clearSession() {
        sharedPreferences.edit().clear().apply()
    }
}

// WebSocket Manager
class WebSocketManager(
    private val secureStorage: SecureStorage,
    private val onConnectionStateChanged: (ConnectionState) -> Unit,
    private val onMessageReceived: (JSONObject) -> Unit
) {
    private var webSocket: WebSocket? = null
    private var currentServer: DiscoveredServer? = null
    private var isConnecting = false

    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .build()

    fun connect(server: DiscoveredServer) {
        if (isConnecting) {
            Log.w(TAG, "Already connecting, ignoring duplicate request")
            return
        }

        currentServer = server
        isConnecting = true
        onConnectionStateChanged(ConnectionState.Connecting)

        Log.d(TAG, "Connecting to ws://${server.ip}:${server.port}")

        val request = Request.Builder()
            .url("ws://${server.ip}:${server.port}")
            .build()

        webSocket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                Log.d(TAG, "✓ WebSocket connection opened")
                Log.d(TAG, "Response code: ${response.code}")
                isConnecting = false

                // Wait for server's connection_ready message before proceeding
                // The server will send this immediately after connection
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                Log.d(TAG, "📨 Received: $text")
                handleMessage(webSocket, text)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                Log.e(TAG, "❌ Connection failed: ${t.message}", t)
                isConnecting = false
                onConnectionStateChanged(ConnectionState.Error(t.message ?: "Connection failed"))
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                Log.d(TAG, "Connection closing: $code - $reason")
                isConnecting = false
                onConnectionStateChanged(ConnectionState.Disconnected)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                Log.d(TAG, "Connection closed: $code - $reason")
                isConnecting = false
                onConnectionStateChanged(ConnectionState.Disconnected)
            }
        })
    }

    private fun handleMessage(ws: WebSocket, text: String) {
        try {
            val json = JSONObject(text)
            val type = json.getString("type")

            Log.d(TAG, "Message type: $type")

            when (type) {
                "connection_ready", "connected" -> {
                    Log.d(TAG, "✓ Server is ready, starting auth flow...")
                    val sessionToken = secureStorage.getSessionToken()

                    if (sessionToken != null) {
                        Log.d(TAG, "Found existing session, attempting authentication...")
                        authenticate(ws, sessionToken)
                    } else {
                        Log.d(TAG, "No session found, initiating registration...")
                        initiateRegistration(ws)
                    }
                }

                "registration_pending" -> {
                    Log.d(TAG, "✓ Registration pending - QR code received")
                    // Change state to Connected so UI shows registration screen
                    onConnectionStateChanged(ConnectionState.Connected)
                    onMessageReceived(json)
                }

                "registration_complete" -> {
                    Log.d(TAG, "✓ Registration complete!")
                    val sessionToken = json.getString("sessionToken")
                    secureStorage.saveSessionToken(sessionToken)
                    onConnectionStateChanged(ConnectionState.Connected)
                    onMessageReceived(json)
                }

                "challenge" -> {
                    Log.d(TAG, "✓ Received authentication challenge")
                    val nonce = json.getString("nonce")
                    respondToChallenge(ws, nonce)
                }

                "auth_success" -> {
                    Log.d(TAG, "✓ Authentication successful!")
                    onConnectionStateChanged(ConnectionState.Connected)
                    onMessageReceived(json)
                }

                "error" -> {
                    val errorMsg = json.getString("message")
                    Log.e(TAG, "❌ Server error: $errorMsg")
                    onConnectionStateChanged(ConnectionState.Error(errorMsg))

                    // Clear session if authentication failed
                    if (errorMsg.contains("expired") ||
                        errorMsg.contains("invalid") ||
                        errorMsg.contains("not registered")) {
                        Log.d(TAG, "Clearing invalid session")
                        secureStorage.clearSession()
                    }
                }

                "pong" -> {
                    Log.d(TAG, "🏓 Received pong")
                }

                else -> {
                    Log.d(TAG, "📬 Other message type: $type")
                    onMessageReceived(json)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error handling message", e)
            onConnectionStateChanged(ConnectionState.Error("Message handling error: ${e.message}"))
        }
    }

    private fun initiateRegistration(ws: WebSocket) {
        try {
            val message = JSONObject().apply {
                put("type", "register")
                put("deviceId", secureStorage.getDeviceId())
                put("deviceName", android.os.Build.MODEL)
                put("timestamp", System.currentTimeMillis())
            }

            Log.d(TAG, "📤 Sending registration request: ${message}")
            val success = ws.send(message.toString())
            Log.d(TAG, "Send result: $success")

            if (!success) {
                Log.e(TAG, "Failed to send registration message")
                onConnectionStateChanged(ConnectionState.Error("Failed to send registration"))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error initiating registration", e)
            onConnectionStateChanged(ConnectionState.Error("Registration error: ${e.message}"))
        }
    }

    private fun authenticate(ws: WebSocket, sessionToken: String) {
        try {
            onConnectionStateChanged(ConnectionState.Authenticating)

            val message = JSONObject().apply {
                put("type", "auth")
                put("deviceId", secureStorage.getDeviceId())
                put("sessionToken", sessionToken)
            }

            Log.d(TAG, "📤 Sending auth request (step 1)")
            val success = ws.send(message.toString())
            Log.d(TAG, "Send result: $success")

            if (!success) {
                Log.e(TAG, "Failed to send auth message")
                onConnectionStateChanged(ConnectionState.Error("Failed to send authentication"))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error authenticating", e)
            onConnectionStateChanged(ConnectionState.Error("Auth error: ${e.message}"))
        }
    }

    private fun respondToChallenge(ws: WebSocket, nonce: String) {
        try {
            val sessionToken = secureStorage.getSessionToken()
            if (sessionToken == null) {
                Log.e(TAG, "No session token for challenge response")
                return
            }

            Log.d(TAG, "Creating HMAC signature for nonce")

            // Create HMAC-SHA256 signature
            val signature = try {
                val mac = Mac.getInstance("HmacSHA256")
                val secretKey = SecretKeySpec(sessionToken.toByteArray(), "HmacSHA256")
                mac.init(secretKey)
                val hash = mac.doFinal(nonce.toByteArray())
                hash.joinToString("") { "%02x".format(it) }
            } catch (e: Exception) {
                Log.e(TAG, "Error creating signature", e)
                onConnectionStateChanged(ConnectionState.Error("Signature error: ${e.message}"))
                return
            }

            val response = JSONObject().apply {
                put("type", "auth")
                put("deviceId", secureStorage.getDeviceId())
                put("sessionToken", sessionToken)
                put("nonce", nonce)
                put("signature", signature)
            }

            Log.d(TAG, "📤 Sending challenge response (step 2)")
            val success = ws.send(response.toString())
            Log.d(TAG, "Send result: $success")

            if (!success) {
                Log.e(TAG, "Failed to send challenge response")
                onConnectionStateChanged(ConnectionState.Error("Failed to send challenge response"))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error responding to challenge", e)
            onConnectionStateChanged(ConnectionState.Error("Challenge error: ${e.message}"))
        }
    }

    fun verifyRegistration(registrationCode: String) {
        try {
            val message = JSONObject().apply {
                put("type", "verify_registration")
                put("deviceId", secureStorage.getDeviceId())
                put("deviceName", android.os.Build.MODEL)
                put("registrationCode", registrationCode)
            }

            Log.d(TAG, "📤 Sending registration verification")
            val success = webSocket?.send(message.toString()) ?: false
            Log.d(TAG, "Send result: $success")

            if (!success) {
                Log.e(TAG, "Failed to send verification")
                onConnectionStateChanged(ConnectionState.Error("Failed to verify registration"))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error verifying registration", e)
            onConnectionStateChanged(ConnectionState.Error("Verification error: ${e.message}"))
        }
    }

    fun sendMessage(message: JSONObject) {
        try {
            val success = webSocket?.send(message.toString()) ?: false
            Log.d(TAG, "Message send result: $success")
            if (!success) {
                Log.e(TAG, "Failed to send message")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error sending message", e)
        }
    }

    fun disconnect() {
        Log.d(TAG, "Disconnecting...")
        webSocket?.close(1000, "User initiated")
        webSocket = null
        isConnecting = false
    }

    companion object {
        private const val TAG = "WebSocketManager"
    }
}

// Discovery Manager
class DiscoveryManager(
    private val onServerDiscovered: (DiscoveredServer) -> Unit
) {
    private var socket: DatagramSocket? = null
    private var isRunning = false
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    fun startDiscovery() {
        if (isRunning) return
        isRunning = true

        scope.launch {
            try {
                socket = DatagramSocket(41234)
                socket?.broadcast = true
                Log.d("Discovery", "✓ Started listening on port 41234")

                val buffer = ByteArray(2048)

                while (isRunning) {
                    val packet = DatagramPacket(buffer, buffer.size)
                    socket?.receive(packet)

                    val json = String(packet.data, 0, packet.length)
                    Log.d("Discovery", "Received broadcast: $json")

                    val data = JSONObject(json)

                    if (data.getString("type") == "discovery_broadcast") {
                        val server = DiscoveredServer(
                            username = data.getString("username"),
                            deviceName = data.getString("deviceName"),
                            ip = packet.address.hostAddress ?: "",
                            port = data.getInt("port"),
                            capabilities = data.getJSONArray("capabilities").let {
                                (0 until it.length()).map { i -> it.getString(i) }
                            },
                            lastSeen = System.currentTimeMillis()
                        )

                        Log.d("Discovery", "Discovered server: ${server.username} at ${server.ip}")
                        onServerDiscovered(server)
                    }
                }
            } catch (e: Exception) {
                if (isRunning) {
                    Log.e("Discovery", "Discovery error", e)
                }
            }
        }
    }

    fun stopDiscovery() {
        isRunning = false
        socket?.close()
        socket = null
    }
}

// ViewModel Factory
class WebSocketViewModelFactory(private val context: Context) : ViewModelProvider.Factory {
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        if (modelClass.isAssignableFrom(WebSocketViewModel::class.java)) {
            @Suppress("UNCHECKED_CAST")
            return WebSocketViewModel(context) as T
        }
        throw IllegalArgumentException("Unknown ViewModel class")
    }
}

// ViewModel
class WebSocketViewModel(private val context: Context) : ViewModel() {
    private val secureStorage = SecureStorage(context)

    private val _servers = MutableStateFlow<List<DiscoveredServer>>(emptyList())
    val servers: StateFlow<List<DiscoveredServer>> = _servers

    private val _connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    val connectionState: StateFlow<ConnectionState> = _connectionState

    private val _registrationState = MutableStateFlow(RegistrationState())
    val registrationState: StateFlow<RegistrationState> = _registrationState

    private val _messages = MutableStateFlow<List<String>>(emptyList())
    val messages: StateFlow<List<String>> = _messages

    private var discoveryManager: DiscoveryManager? = null
    private var webSocketManager: WebSocketManager? = null

    init {
        Log.d("ViewModel", "Initializing WebSocketViewModel")
        initializeDiscovery()
    }

    private fun initializeDiscovery() {
        discoveryManager = DiscoveryManager { server ->
            val currentServers = _servers.value.toMutableList()
            val existingIndex = currentServers.indexOfFirst { it.ip == server.ip }

            if (existingIndex >= 0) {
                currentServers[existingIndex] = server
            } else {
                currentServers.add(server)
            }

            // Remove servers not seen in last 10 seconds
            val now = System.currentTimeMillis()
            val activeServers = currentServers.filter { now - it.lastSeen < 10000 }

            _servers.value = activeServers
        }
        discoveryManager?.startDiscovery()
    }

    fun connectToServer(server: DiscoveredServer) {
        Log.d("ViewModel", "Connecting to ${server.username} at ${server.ip}")
        webSocketManager = WebSocketManager(
            secureStorage = secureStorage,
            onConnectionStateChanged = { state ->
                Log.d("ViewModel", "Connection state changed: $state")
                _connectionState.value = state
            },
            onMessageReceived = { message ->
                handleServerMessage(message)
            }
        )
        webSocketManager?.connect(server)
    }

    private fun handleServerMessage(message: JSONObject) {
        val messageType = message.getString("type")
        Log.d("ViewModel", "Handling message: $messageType")
        Log.d("ViewModel", "Full message: $message")

        when (messageType) {
            "registration_pending" -> {
                Log.d("ViewModel", "Setting registration state with QR code")
                val qrCode = message.optString("qrCode", null)
                val regCode = message.optString("registrationCode", null)
                val msg = message.optString("message", null)

                Log.d("ViewModel", "QR Code present: ${qrCode != null}")
                Log.d("ViewModel", "Registration code present: ${regCode != null}")

                _registrationState.value = RegistrationState(
                    isRegistered = false,
                    qrCodeUrl = qrCode,
                    registrationCode = regCode,
                    message = msg
                )
                Log.d("ViewModel", "Registration state updated: ${_registrationState.value}")
            }

            "registration_complete" -> {
                _registrationState.value = RegistrationState(
                    isRegistered = true,
                    message = message.getString("message")
                )
                addMessage("✓ Registration successful")
            }

            "auth_success" -> {
                addMessage("✓ Connected and authenticated")
            }

            else -> {
                addMessage("Received: ${message.getString("type")}")
            }
        }
    }

    fun verifyRegistration() {
        val code = _registrationState.value.registrationCode
        if (code != null) {
            Log.d("ViewModel", "Verifying registration with code")
            webSocketManager?.verifyRegistration(code)
        }
    }

    fun disconnect() {
        Log.d("ViewModel", "Disconnecting")
        webSocketManager?.disconnect()
        _connectionState.value = ConnectionState.Disconnected
    }

    private fun addMessage(msg: String) {
        _messages.value = _messages.value + msg
    }

    override fun onCleared() {
        super.onCleared()
        Log.d("ViewModel", "Cleaning up")
        discoveryManager?.stopDiscovery()
        webSocketManager?.disconnect()
    }
}

// Composable UI
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WebSocketClientApp() {
    val context = LocalContext.current
    val viewModel: WebSocketViewModel = viewModel(
        factory = WebSocketViewModelFactory(context)
    )

    val servers by viewModel.servers.collectAsState()
    val connectionState by viewModel.connectionState.collectAsState()
    val registrationState by viewModel.registrationState.collectAsState()
    val messages by viewModel.messages.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Bank Tablet Client") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer
                )
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
        ) {
            // Connection Status
            ConnectionStatusCard(connectionState)

            Spacer(modifier = Modifier.height(16.dp))

            // Debug: Show current states
            Text(
                text = "Connection: ${connectionState::class.simpleName}, " +
                        "Registered: ${registrationState.isRegistered}, " +
                        "Has QR: ${registrationState.qrCodeUrl != null}",
                style = MaterialTheme.typography.bodySmall,
                color = Color.Gray
            )

            Spacer(modifier = Modifier.height(8.dp))

            when (connectionState) {
                is ConnectionState.Disconnected -> {
                    ServerListSection(servers, viewModel::connectToServer)
                }

                is ConnectionState.Connecting,
                is ConnectionState.Authenticating -> {
                    LoadingSection()
                }

                is ConnectionState.Connected -> {
                    if (!registrationState.isRegistered && registrationState.qrCodeUrl != null) {
                        RegistrationSection(registrationState, viewModel::verifyRegistration)
                    } else {
                        ConnectedSection(messages, viewModel::disconnect)
                    }
                }

                is ConnectionState.Error -> {
                    ErrorSection((connectionState as ConnectionState.Error).message, viewModel::disconnect)
                }
            }
        }
    }
}

@Composable
fun ConnectionStatusCard(state: ConnectionState) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = when (state) {
                is ConnectionState.Connected -> Color(0xFF4CAF50)
                is ConnectionState.Error -> Color(0xFFF44336)
                is ConnectionState.Connecting,
                is ConnectionState.Authenticating -> Color(0xFFFF9800)
                else -> MaterialTheme.colorScheme.surface
            }
        )
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = when (state) {
                    is ConnectionState.Disconnected -> "⚪ Disconnected"
                    is ConnectionState.Connecting -> "🟡 Connecting..."
                    is ConnectionState.Authenticating -> "🟡 Authenticating..."
                    is ConnectionState.Connected -> "🟢 Connected"
                    is ConnectionState.Error -> "🔴 Error"
                },
                style = MaterialTheme.typography.titleMedium,
                color = Color.White
            )
        }
    }
}

@Composable
fun ServerListSection(servers: List<DiscoveredServer>, onConnect: (DiscoveredServer) -> Unit) {
    Text("Available Staff PCs", style = MaterialTheme.typography.titleLarge)
    Spacer(modifier = Modifier.height(8.dp))

    if (servers.isEmpty()) {
        Text("Scanning network...", style = MaterialTheme.typography.bodyMedium)
    } else {
        LazyColumn {
            items(servers) { server ->
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    onClick = { onConnect(server) }
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(server.username, style = MaterialTheme.typography.titleMedium)
                        Text("${server.deviceName} (${server.ip})",
                            style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
fun RegistrationSection(state: RegistrationState, onVerify: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text("Registration Required", style = MaterialTheme.typography.titleLarge)
        Spacer(modifier = Modifier.height(8.dp))
        Text(state.message ?: "", style = MaterialTheme.typography.bodyMedium)
        Spacer(modifier = Modifier.height(16.dp))

        // Debug info
        Text(
            text = "QR URL length: ${state.qrCodeUrl?.length ?: 0}",
            style = MaterialTheme.typography.bodySmall,
            color = Color.Gray
        )

        Spacer(modifier = Modifier.height(8.dp))

        state.qrCodeUrl?.let { qrUrl ->
//            try {
                // Extract base64 data from data URL
                // Format: data:image/png;base64,iVBORw0KG...
                val base64Data = if (qrUrl.startsWith("data:image")) {
                    qrUrl.substringAfter("base64,")
                } else {
                    qrUrl
                }

                Log.d("RegistrationSection", "Decoding base64, length: ${base64Data.length}")

                // Decode base64 to bitmap
                val imageBytes = Base64.decode(base64Data, Base64.DEFAULT)
                val bitmap = BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size)

                if (bitmap != null) {
                    Log.d("RegistrationSection", "✓ Bitmap decoded: ${bitmap.width}x${bitmap.height}")
                    Image(
                        bitmap = bitmap.asImageBitmap(),
                        contentDescription = "QR Code",
                        modifier = Modifier
                            .size(300.dp)
                            .background(Color.White)
                    )
                } else {
                    Log.e("RegistrationSection", "❌ Failed to decode bitmap")
                    Text("Failed to decode QR code", color = Color.Red)
                }
//            } catch (e: Exception) {
//                Log.e("RegistrationSection", "❌ Error displaying QR code", e)
//                Text("Error displaying QR code: ${e.message}", color = Color.Red)
//            }
        } ?: run {
            Text("No QR code available", color = Color.Red)
        }

        Spacer(modifier = Modifier.height(16.dp))
        Button(onClick = onVerify) {
            Text("I've scanned the QR code")
        }
    }
}

@Composable
fun ConnectedSection(messages: List<String>, onDisconnect: () -> Unit) {
    Column {
        Text("Messages", style = MaterialTheme.typography.titleLarge)
        Spacer(modifier = Modifier.height(8.dp))

        LazyColumn(modifier = Modifier.weight(1f)) {
            items(messages) { message ->
                Text(message, modifier = Modifier.padding(vertical = 4.dp))
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
        Button(onClick = onDisconnect, modifier = Modifier.fillMaxWidth()) {
            Text("Disconnect")
        }
    }
}

@Composable
fun LoadingSection() {
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        CircularProgressIndicator()
    }
}

@Composable
fun ErrorSection(message: String, onDismiss: () -> Unit) {
    Column {
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = Color(0xFFFFEBEE))
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    text = "Error: $message",
                    color = Color(0xFFC62828)
                )
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
        Button(onClick = onDismiss, modifier = Modifier.fillMaxWidth()) {
            Text("Back to Server List")
        }
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Log.d("MainActivity", "Creating activity")
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    WebSocketClientApp()
                }
            }
        }
    }
}