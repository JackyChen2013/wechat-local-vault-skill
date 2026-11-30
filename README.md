# WeChat Local Vault Skill

供 Agent 调用的微信本地记录提取 Skill：在 macOS 上创建稳定快照、校验解密、还原联系人和聊天正文，按人或群查询、搜索、筛选、统计并导出。

交付为 `SKILL.md`、命令行脚本、技术说明与合成测试。不包含网页、常驻服务、模型调用、微信登录协议或消息发送能力。

## 当前状态

`0.3.0`：公开候选版。支持下述已知微信 4.x 数据结构；合成数据库、完整加密库到导出的流程以及命令行验收见 [验收记录](references/acceptance.md)。**独立包尚未完成真实微信客户端首次取钥与扫码验收，不能保证所有设备和版本即装即用。**

只读取电脑上实际存在的数据，不保证找回未同步到电脑的手机历史。图片、语音、表情和视频仅显示类型占位，不还原媒体。没有 Windows 取钥、自动后台备份或云端同步。

## 安装与启用

需要 macOS、Python 3.11 或更新版本。实际验证环境为 macOS ARM64、Python 3.15.0。下载仓库源码并解压，在根目录运行：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
```

把本目录的 `SKILL.md` 交给能运行本地脚本的 Agent，即可按其步骤使用。长期启用时，可以在统一技能目录建立逐项软链接；先检查目标是否已有同名 Skill，不覆盖已有版本：

```bash
mkdir -p "$HOME/.agents/skills"
ln -s "/absolute/path/to/wechat-local-vault-skill" "$HOME/.agents/skills/wechat-local-vault"
```

各 Agent 如有独立的技能入口，再逐项指向该统一入口，不复制多份正文、不替换整个技能目录，也不自动广播到所有工具。

`cryptography` 提供 AES。Python 3.14 及以上使用内置 Zstandard；Python 3.11--3.13 安装固定的 `zstandard` 回退依赖。只有首次取钥才额外安装 `requirements-capture.txt` 中的 Frida。依赖只安装到项目环境。

## 私密存储

快照、密钥、明文、名单和导出文件必须在代码仓库之外，目录 `0700`、文件 `0600`。拒绝符号链接和可被其他用户写入的祖先目录；不会修改原微信目录权限。

```bash
mkdir -m 700 "$HOME/WeChatLocalVault"
mkdir -m 700 -p "$HOME/.secrets" "$HOME/.secrets/wechat-local-vault"
```

已有目录先检查权限。权限不是磁盘加密，建议保存在启用 FileVault 的磁盘或已解锁的加密 APFS 卷。不要提交或分享真实数据目录、密钥、日志和分析材料。

已有密钥时只向脚本传文件路径，不把值放进对话或命令行。原始密钥文件结构：

```json
{"version": 1, "raw_key": "64 hexadecimal characters"}
```

每库派生密钥是另一种格式，不能和原始密钥混用：

```json
{"derived_keys": {"contact/contact.db": "64 hexadecimal characters", "session/session.db": "64 hexadecimal characters", "message/message_0.db": "64 hexadecimal characters"}}
```

使用派生密钥时，解密命令追加 `--key-kind derived`。没有可用密钥时先阅读 [首次取钥](references/capture.md)：需单独授权启动应用副本，可能要求扫码，不修改官方应用、不禁用 SIP、不自动杀进程。

## 使用流程

明确选择自己的账号 `db_storage` 路径，正常退出微信后创建快照：

```bash
.venv/bin/python scripts/vault.py snapshot \
  --source "/absolute/path/to/selected-account/db_storage" \
  --vault "$HOME/WeChatLocalVault"
```

将返回的快照版本替换到后续路径，再解密：

```bash
.venv/bin/python scripts/vault.py decrypt \
  --snapshot "$HOME/WeChatLocalVault/snapshots/snapshot-VERSION" \
  --output "$HOME/WeChatLocalVault/plaintext" \
  --keys "$HOME/.secrets/wechat-local-vault/raw-key.json"
```

每页认证、WAL 合并和各库 SQLite 完整性检查全部通过后才发布结果。失败不覆盖旧成功版本。此后可打开微信，后续查询只读独立副本。

建立索引：

```bash
.venv/bin/python scripts/history.py build \
  --source "$HOME/WeChatLocalVault/plaintext/snapshot-VERSION" \
  --output "$HOME/WeChatLocalVault/indexes"
```

需要收发方向时，追加 `--self-id "明确确认的本人账号标识"`。未设置时方向保持未知，不根据昵称猜测。把返回的 `index-VERSION` 替换到后续命令。

保存联系人／群列表到私密文件，命令行只返回数量：

```bash
.venv/bin/python scripts/history.py chats \
  --index "$HOME/WeChatLocalVault/indexes/index-VERSION" \
  --output "$HOME/WeChatLocalVault/query/chats.json"
```

在授权范围内读取列表，选择会话 ID 后搜索。下面的 `CHAT_ID` 是索引生成的不透明标识，不是微信号：

```bash
.venv/bin/python scripts/history.py search \
  --index "$HOME/WeChatLocalVault/indexes/index-VERSION" \
  --chat "CHAT_ID" --q "关键词" \
  --since "2026-01-01" --until "2026-01-31" \
  --output "$HOME/WeChatLocalVault/query/messages.json"
```

日期和关键词可省略。关键词为 2--100 个字符；默认最近 100 条，单次上限 200 条，以 `--offset 100` 查询更早一页。正文写到私密文件，命令行只返回数量与 `has_more`。

查看统计、导出 Markdown 和 JSON：

```bash
.venv/bin/python scripts/history.py stats \
  --index "$HOME/WeChatLocalVault/indexes/index-VERSION" \
  --chat "CHAT_ID" --since "2026-01-01" --until "2026-01-31"

.venv/bin/python scripts/history.py export \
  --index "$HOME/WeChatLocalVault/indexes/index-VERSION" \
  --chat "CHAT_ID" --limit 1000 --offset 0 \
  --output "$HOME/WeChatLocalVault/exports"
```

统计支持省略会话来查看全局计数，也支持关键词筛选。使用北京时间（UTC+08:00），包含系统消息和媒体占位，不推测关系亲疏。导出单次最多 1000 条，`has_more=true` 表示仍有更早记录，不将有上限的结果称为全量。

详细表结构、去重、作者归属与统计口径见 [数据说明](references/data.md)。旧解密报告没有明文摘要时必须以新程序重新解密到新目录，不手工伪造验证报告。

## 可选提示词与合成演示

[AI 指南](references/ai-guide.md) 与 [四类通用提示词](references/analysis-prompts.json) 仅提供使用建议，不执行模型或自动上传。把历史原话交给 AI 前，用户自行选择范围并检查姓名、联系方式和合作信息。

不使用真实数据也能演练：

```bash
.venv/bin/python tests/synthetic.py --output "$HOME/WeChatLocalVault/synthetic-demo"
```

该命令只生成虚构联系人与消息、建立测试索引，不发现或读取真实微信目录。用返回的索引运行上述查询与统计命令即可。

## 分享与许可

```bash
.venv/bin/python scripts/package.py --check-history
.venv/bin/python scripts/package.py --output dist/wechat-local-vault-0.3.0.zip
```

精确打包通用源码、说明和合成生成器，不含 Git、数据、日志或环境，附逐文件 SHA-256。检查只能降低遗漏风险，不应据此承诺绝对无风险。

新增代码采用 MIT；第三方原语直接来自固定提交的 [wechat-decrypt](https://github.com/freanocank/wechat-decrypt/tree/f0b3f9f95dda2d954ee3dbe1d139fb1944a5ecfd)，保留原作者许可。受限参考项目的代码与文档、任何真实用户材料均未打包。见 [第三方声明](THIRD_PARTY_NOTICES.md) 和 [来源锁定](vendor/manifest.json)。本项目不是微信官方产品。
