# uu168 插件（LsposedBaseModule）

LSPosed 模块。主界面可保存 did、清理日志，以及「自动更新」。

## 自动更新

1. 界面点「自动更新」（需要 Root）
2. 请求 `https://psbclqd.com/api/plugin/version`
3. 若服务器 `version_code` 大于本机，下载 `https://psbclqd.com/api/plugin/apk`
4. 用 `pm install -r` 安装

版本号在 `app/build.gradle.kts`。每次改插件都要升高 `versionCode` / `versionName`，打 **release** 包，再发布到后端的 `plugin.apk` 与 `plugin_config.json`。完整步骤见工作区规则 `.cursor/rules/plugin-update.mdc`。

签名与安装见工作区规则 `.cursor/rules/apk-signing.mdc`。不要装 debug 包。
