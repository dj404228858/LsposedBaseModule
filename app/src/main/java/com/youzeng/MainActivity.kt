package com.youzeng

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.youzeng.ui.theme.YouzengTheme
import java.util.concurrent.TimeUnit

class MainActivity : ComponentActivity() {

    // ── Root 状态 ──────────────────────────────────────────────────────────
    private val rootGranted  = mutableStateOf(false)
    private val rootHint     = mutableStateOf("界面就绪，准备申请 Root 权限…")
    @Volatile private var suRequesting = false

    // ── Zygisk Nateng 状态 ─────────────────────────────────────────────────
    private val natengInstalled   = mutableStateOf(false)
    private val natengInstalling  = mutableStateOf(false)
    private val natengLog         = mutableStateOf("")
    private val natengNeedReboot  = mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        // 读取已保存的 did（设备编号），供界面 OutlinedTextField 使用
        val storedDid = YouzengModulePrefsStore.loadStoredDid(this)
        if (storedDid != null) {
            YouzengModulePrefsStore.saveDid(this, storedDid)
        }

        setContent {
            YouzengTheme {
                val initialDid = storedDid ?: com.youzeng.hook.YouzengConfig.DEFAULT_MOCK_DEVICE_DID
                var deviceDid by remember { mutableStateOf(initialDid) }
                var savedHint by remember { mutableStateOf(false) }

                val suHint      by rootHint
                val suOk        by rootGranted
                val natengOk    by natengInstalled
                val natengBusy  by natengInstalling
                val natengTxt   by natengLog
                val natengReboot by natengNeedReboot

                Scaffold(modifier = Modifier.fillMaxSize()) { inner ->
                    Column(
                        modifier = Modifier
                            .padding(inner)
                            .padding(16.dp)
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {

                        Text("平安喜乐插件", style = MaterialTheme.typography.headlineMedium)
                        Text(
                            "广发银行壳绕过模块",
                            style = MaterialTheme.typography.bodySmall,
                            color  = MaterialTheme.colorScheme.secondary
                        )

                        // ── Root 状态卡 ────────────────────────────────────
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (suOk)
                                    MaterialTheme.colorScheme.primaryContainer
                                else
                                    MaterialTheme.colorScheme.errorContainer
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    if (suOk) "✅ Root 已授权" else "⚠️ Root 未授权",
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(suHint, style = MaterialTheme.typography.bodySmall)
                                if (!suOk) {
                                    Button(
                                        onClick = { requestRoot(force = true) },
                                        modifier = Modifier.fillMaxWidth()
                                    ) { Text("申请 Root 权限") }
                                }
                            }
                        }

                        // ── Zygisk Nateng 装配卡 ──────────────────────────
                        if (suOk) {
                            Card(
                                colors = CardDefaults.cardColors(
                                    containerColor = when {
                                        natengOk -> MaterialTheme.colorScheme.primaryContainer
                                        else     -> MaterialTheme.colorScheme.surfaceVariant
                                    }
                                ),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        if (natengOk) "✅ Nateng 已装配（Zygisk 原生引擎）"
                                        else          "🔧 Nateng — Zygisk 原生引擎（未装配）",
                                        style = MaterialTheme.typography.titleSmall
                                    )
                                    Text(
                                        if (natengOk)
                                            "银行 App 启动即绕过 DexHelper 检测，广发闪退已修复。"
                                        else
                                            "独立 Zygisk 模块，银行 App 启动时自动绕过 DexHelper 检测。",
                                        style = MaterialTheme.typography.bodySmall,
                                        color  = MaterialTheme.colorScheme.secondary
                                    )

                                    if (!natengBusy && !natengReboot) {
                                        Button(
                                            onClick  = { startNatengInstall() },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(if (natengOk) "重新装配 Nateng" else "装配 Nateng")
                                        }
                                    }

                                    if (natengBusy) {
                                        Text(
                                            "装配中，请稍候…",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }

                                    if (natengTxt.isNotEmpty()) {
                                        Text(natengTxt, style = MaterialTheme.typography.bodySmall)
                                    }

                                    if (natengReboot) {
                                        Button(
                                            onClick  = { ZygiskNatengInstaller.rebootAsync(null) },
                                            colors   = ButtonDefaults.buttonColors(
                                                containerColor = MaterialTheme.colorScheme.error
                                            ),
                                            modifier = Modifier.fillMaxWidth()
                                        ) { Text("立即重启以激活 Nateng") }
                                    }
                                }
                            }
                        }

                        // ── 设备编号（did）配置 ────────────────────────────
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    "设备编号（did）",
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    "对接 mock_api_server 时使用的设备编号，需与后台 device_registry 中一致。当前业务：邮储银行、建设银行。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color  = MaterialTheme.colorScheme.secondary
                                )
                                OutlinedTextField(
                                    value = deviceDid,
                                    onValueChange = {
                                        deviceDid = it
                                        savedHint = false
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    label = { Text("设备 ID（did）") },
                                    singleLine = true
                                )
                                Button(
                                    onClick = {
                                        YouzengModulePrefsStore.saveDid(this@MainActivity, deviceDid)
                                        savedHint = true
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("保存") }
                                if (savedHint) {
                                    Text(
                                        "已保存。请强行停止对应银行 App 后再打开；若已在运行，一般下一次网络请求就会用新 did。",
                                        style = MaterialTheme.typography.bodySmall,
                                        color  = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && !rootGranted.value && !suRequesting) {
            requestRoot(force = false)
        }
    }

    private fun requestRoot(force: Boolean) {
        if (suRequesting) return
        if (!force && rootGranted.value) return
        suRequesting = true
        rootHint.value = "正在申请 Root 权限，请在弹窗中允许…"

        Thread {
            val granted = try {
                val proc = ProcessBuilder("su", "-c", "id")
                    .redirectErrorStream(true).start()
                val out = proc.inputStream.bufferedReader().readText()
                proc.waitFor(30, TimeUnit.SECONDS)
                out.contains("uid=0")
            } catch (e: Exception) {
                false
            }
            getSharedPreferences("youzeng_root", Context.MODE_PRIVATE)
                .edit().putBoolean("su_granted", granted).apply()

            runOnUiThread {
                suRequesting = false
                rootGranted.value = granted
                rootHint.value = if (granted)
                    "Root 已授权（KernelSU/Magisk）"
                else
                    "未获得 Root。请在 KernelSU→超级用户 或 Magisk→超级用户 中给本 App 授权后返回。"
                if (granted) checkNateng()
            }
        }.start()
    }

    private fun checkNateng() {
        Thread {
            val ok = ZygiskNatengInstaller.isInstalled()
            runOnUiThread { natengInstalled.value = ok }
        }.start()
    }

    // ── Nateng 装配 ───────────────────────────────────────────────────────

    private fun startNatengInstall() {
        natengInstalling.value = true
        natengLog.value        = "开始装配…"
        natengNeedReboot.value = false

        ZygiskNatengInstaller.installAsync(this, object : ZygiskNatengInstaller.Callback {
            override fun onProgress(message: String) {
                runOnUiThread { natengLog.value = message }
            }
            override fun onDone(success: Boolean, message: String) {
                runOnUiThread {
                    natengInstalling.value = false
                    natengLog.value        = message
                    if (success) {
                        natengInstalled.value  = true
                        natengNeedReboot.value = true
                    }
                }
            }
        })
    }
}
