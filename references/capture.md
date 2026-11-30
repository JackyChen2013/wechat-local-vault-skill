# macOS 首次取钥

只在没有可用密钥时阅读。已有密钥并能解密时不要重复取钥。

## 操作影响

需要用户授权启动独立的微信应用副本，可能要求本人重新扫码。副本与官方原件使用同一微信数据容器；独立副本不是独立账号沙箱，不应并行运行两个客户端。先做好正常备份并选择本人的账号。

本流程复制应用后只对副本做 ad-hoc 签名，不更改 `/Applications/WeChat.app` 的签名，不禁用 SIP，不要求 `sudo`，也不自动退出或杀死现有微信。系统可能要求授予该副本相关权限；遇到权限或系统保护限制时停止，不自动修改系统设置。

## 准备副本

在仓库根目录安装可选依赖：

```bash
.venv/bin/python -m pip install -r requirements-capture.txt
.venv/bin/python scripts/capture.py prepare-copy \
  --original "/Applications/WeChat.app" \
  --copy "$HOME/WeChatLocalVault/apps/WeChat.app"
```

目标必须是新路径；成功后会在应用旁写入私密哈希回执。不会覆盖现有副本、在原应用上改签或安装开机自启。

## 一次有界取钥

请用户正常退出微信，并准备好在副本弹出后登录自己的账号：

```bash
.venv/bin/python scripts/capture.py capture \
  --copy "$HOME/WeChatLocalVault/apps/WeChat.app" \
  --output "$HOME/.secrets/wechat-local-vault/raw-key.json" \
  --duration 120
```

取钥窗口默认 120 秒，可选 30--300 秒。程序只将严格匹配的 PBKDF2 原始密钥候选写到 `0600` 文件，不打印值，不使用命令行密钥参数。没有捕获、捕获多个不同候选或探针失败都会停止并保留旧密钥文件；不会自动重试。目标文件已存在时拒绝覆盖，重新取钥需由用户选择新的文件名。

结束后副本继续正常运行。失败时也会尝试恢复被本脚本暂停的副本进程并分离探针，不自动杀死它。请用户正常退出副本，再运行快照与解密命令，最后重新打开官方微信。

`candidate_saved=true` 表示有一个候选写入成功，`database_verified=false` 明确表示尚未验证。只有解密、每页认证和 SQLite 完整性检查全部通过，才能确认该候选匹配目标快照。

## 未验边界

本独立包的取钥生命周期通过模拟设备测试，未在真实微信版本首次扫码验收。微信版本、系统保护或进程可加载性变化都可能导致取钥失败；不要为了通过取钥而扩大权限或修改官方原件。Mac 上的历史运行经验不代表任意用户设备都能成功。
