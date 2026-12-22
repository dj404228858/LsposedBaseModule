package com.youzeng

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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.youzeng.hook.YouzengConfig
import com.youzeng.ui.theme.YouzengTheme

class MainActivity : ComponentActivity() {
    private val rootStatus = mutableStateOf("界面就绪后将申请 Root 权限…")
    private val rootGranted = mutableStateOf(false)
    private var suRequesting = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // 读到已保存的 did 再回写并通知银行 App。没保存过时不要把默认 1001 写进配置。
        val storedDid = YouzengModulePrefsStore.loadStoredDid(this)
        val initialDid = storedDid ?: YouzengConfig.DEFAULT_MOCK_DEVICE_DID
        if (storedDid != null) {
            YouzengModulePrefsStore.saveDid(this, storedDid)
        }
        setContent {
            YouzengTheme {
                var deviceDid by remember { mutableStateOf(initialDid) }
                var savedHint by remember { mutableStateOf(false) }
                var logHint by remember { mutableStateOf("") }
                var clearingLogs by remember { mutableStateOf(false) }
                var clearTicket by remember { mutableIntStateOf(0) }
                val suHint by rootStatus
                val suOk by rootGranted
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    Column(
                        modifier = Modifier
                            .padding(innerPadding)
                            .padding(24.dp)
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Text(suHint)
                        if (!suOk) {
                            Button(
                                onClick = { requestRoot(force = true) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("重新申请 Root")
                            }
                        }
                        Text(
                            "对接 mock_api_server 时使用的设备编号（did），需与后台 device_registry 中一致。当前业务：邮储银行、建设银行。"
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
                            }
                        ) {
                            Text("保存")
                        }
                        if (savedHint) {
                            Text(
                                "已保存。请强行停止对应银行 App 后再打开；若已在运行，一般下一次网络请求就会用新 did。"
                            )
                        }
                        Text("导出日志前先清空 LSPosed 模块日志和历史日志，避免保存出来的文件过大。")
                        Button(
                            onClick = {
                                if (!suOk) {
                                    logHint = "请先授权 Root，再清理 LSPosed 日志。"
                                    requestRoot(force = true)
                                    return@Button
                                }
                                val ticket = clearTicket + 1
                                clearTicket = ticket
                                clearingLogs = true
                                logHint = "正在清理 LSPosed 日志…"
                                window.decorView.postDelayed({
                                    if (clearTicket == ticket && clearingLogs) {
                                        clearingLogs = false
                                        logHint = "清理没有完成。请确认 Root 已授权后再点一次。"
                                    }
                                }, 20000L)
                                LsposedScopeCli.clearLsposedLogs { _, message ->
                                    runOnUiThread {
                                        if (clearTicket != ticket) {
                                            return@runOnUiThread
                                        }
                                        clearingLogs = false
                                        logHint = message
                                    }
                                }
                            },
                            enabled = !clearingLogs,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (clearingLogs) "正在清理…" else "清理 LSP 日志")
                        }
                        if (logHint.isNotEmpty()) {
                            Text(logHint)
                        }
                        val pkgInfo = packageManager.getPackageInfo(packageName, 0)
                        val localVersionName = pkgInfo.versionName ?: ""
                        val localVersionCode = if (android.os.Build.VERSION.SDK_INT >= 28) {
                            pkgInfo.longVersionCode.toInt()
                        } else {
                            @Suppress("DEPRECATION")
                            pkgInfo.versionCode
                        }
                        var updating by remember { mutableStateOf(false) }
                        var updateHint by remember { mutableStateOf("") }
                        Text("当前版本 $localVersionName（$localVersionCode）。点自动更新后，如服务器有更高版本会直接下载并安装。")
                        Button(
                            onClick = {
                                if (!suOk) {
                                    updateHint = "请先授权 Root，再点自动更新。"
                                    requestRoot(force = true)
                                    return@Button
                                }
                                updating = true
                                updateHint = "正在检查新版本…"
                                YouzengPluginUpdater.checkAndUpdate(
                                    this@MainActivity,
                                    suOk,
                                    object : YouzengPluginUpdater.Callback {
                                        override fun onProgress(message: String) {
                                            runOnUiThread { updateHint = message }
                                        }

                                        override fun onDone(ok: Boolean, message: String) {
                                            runOnUiThread {
                                                updating = false
                                                updateHint = message
                                            }
                                        }
                                    }
                                )
                            },
                            enabled = !updating,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (updating) "正在更新…" else "自动更新")
                        }
                        if (updateHint.isNotEmpty()) {
                            Text(updateHint)
                        }
                    }
                }
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // 从 KernelSU 授权页回来时窗口会重新获得焦点。上次失败后必须再申请一次，不能要求用户重启插件。
        if (hasFocus && !rootGranted.value && !suRequesting) {
            requestRoot(force = false)
        }
    }

    private fun requestRoot(force: Boolean) {
        if (suRequesting) {
            return
        }
        if (!force && rootGranted.value) {
            return
        }
        suRequesting = true
        if (!rootGranted.value) {
            rootStatus.value = "正在申请 Root 权限，请在 Magisk 弹窗中点允许；KernelSU 请到超级用户里打开 uu168。"
        }
        val started = LsposedScopeCli.requestSuThenApply(this, force) { granted, message ->
            runOnUiThread {
                suRequesting = false
                rootGranted.value = granted
                rootStatus.value = message
            }
        }
        if (!started) {
            suRequesting = false
        }
    }
}
