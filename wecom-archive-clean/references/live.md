# 官方 SDK 接入与故障定位

首次接入优先按 [Skill 操作步骤](../SKILL.md) 让 Codex 在获准的 Linux 主机完成配置检查、采集、建库和清洗。包内提供[本项目为企业微信官方 C SDK 编写的适配器](../scripts/official.py)。SDK 本体由提供方另行分发，使用自动流程无需再写 Python。已有完整授权快照的企业可从[接收与清洗](cleaning.md)开始，无需安装 SDK。

## 主机检查

- 先完成[企业授权与隔离](connector.md)。官方接口按存档源返回密文，企业采集进程会在内存中解密，再判断消息是否应写入指定分区。该主机须获准处理接口实际返回的范围。若只允许看到部分消息且无法在获准的上游分区，停用直连，改接企业预先隔离的快照。
- 使用独立低权限 Linux 工作进程、Python 3.9 或更高版本、可信系统程序 `/usr/bin/openssl` 和匹配主机架构的官方 C 动态库。工作进程关闭 core dump，单进程单写，保护运行目录、程序、依赖及其父目录。脚本目录、仓库和同步盘内不存密钥、聊天记录、日志或数据库。
- 对照[官方会话存档指南](https://developer.work.weixin.qq.com/document/path/91774)和同包头文件核对版本。自动安装使用 v4。其 `Init` 第四个参数默认为空字符串，使用 SDK 默认 CA 信任配置。仅高级集成允许传入受信任的自定义 CA 文件绝对路径。自动入口不提供此参数，也不提供显式代理。证书校验始终启用。自行管理旧版的宿主可以明确指定 v3，其 `Init` 为三个参数。v4 的 `GetDataLen` 与 `GetIndexLen` 返回 64 位无符号整数，v3 返回 int。混用版本可能导致宿主崩溃。
- 密钥版本与企业官方后台一致。使用受保护的独立 RSA 私钥文件，属主为采集账户或 root，仅属主可访问，通常为 0400 或 0600。原生实现用 OpenSSL 从标准输入接收密文并使用无口令私钥。SDK、私钥及自选 CA 均使用无符号链接的绝对文件路径，组和其他用户均不可写。禁止把 Secret 或私钥粘贴给助手。
- 先在明确获准的测试范围内核对首条、末条、附件及撤回。通过本地 SDK 初始化只说明能加载库并创建句柄。实际来源、凭据、网络出口与服务覆盖需通过企业侧真实拉取及对账确认。本包离线测试用模拟 SDK 完成，无真实企业联调结论。

## 处理失败

| 现象 | 处理方式 |
|---|---|
| `SCOPE_UNCERTAIN` | 停止本批对外提供结果，核实企业、授权版本、所涉成员、消息与撤回目标。范围收窄时按新范围建立隔离分区。 |
| `SDK_OPEN_FAILED`、`SDK_INIT_*` | 核对 Linux 架构、文件路径、同版 SDK、加载依赖与主机权限。勿在日志中展开凭据。 |
| `SDK_CALL_*`、`SDK_PAGE_ERROR` | 核对会话存档服务配置、出口、凭据、证书和[官方错误码](https://developer.work.weixin.qq.com/document/path/91552)。该页保留原游标。 |
| `MISSING_KEY_VERSION`、`KEY_DECRYPT_FAILED` | 核对该消息公钥版本、私钥文件权限及 OpenSSL 支持。补齐旧版对应私钥再重跑，切勿用当前私钥替代历史版本或跳页。 |
| `SDK_MEDIA_10010`、`MEDIA_NO_PROGRESS` | 前者代表接口报告数据已过期。后者包括分块游标重复、未完成但无数据等。按[采集桥接约定](connector.md)统计未收件并保留缺口。 |

## 高级集成

已有调度器且需使用自有密钥或权限服务的企业，可在专用进程中导入以下接口。将已审查的 `scripts` 目录加入宿主模块搜索路径，参数由宿主从企业私有配置与权限服务提供。以下函数每次运行一轮采集并生成快照，清洗另按现有接收流程执行。

```python
import resource
from bridge import collect_once
from official import OfficialProvider

def capture(raw_dir, corp, scope, sdk_path, keys, resolve_secret, authorize, permitted):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with OfficialProvider(
        corp, scope, sdk_path=sdk_path, sdk_major=4, cert_path='',
        key_versions=keys, resolve_secret=resolve_secret,
        authorize=authorize, permitted=permitted,
    ) as provider:
        return collect_once(raw_dir, provider, pages=2, limit=100,
                            media_limit=20, max_bytes=64 * 1024**2)
```

- `resolve_secret(corp)` 在本机返回该企业非空存档 Secret 字符串。`keys` 是整数版本号到绝对路径的字典，路径可用字符串或 `Path`。适配器不从会话内容加载配置。
- `authorize(corp, scope)` 必须明确返回 `True`。进入上下文、提取消息、解密、获取附件及发布时均会重新检查。`permitted(message)` 对每条消息及其补件检查分区权限，明确排除返回 `False`，不确定时抛出异常。撤回按目标归属核实。不能用恒真回调绕过授权。
- `seq` 由接口以 uint64 表示，本包 SQLite 仅接受不大于 2⁶³−1 的非负游标。超限时整页停止，避免截断。`msgid` 使用原字符串，`publickey_ver` 为 uint32。每页上限 1000 条。附件按 SDK 完成标志和原始字节校验，多次下载独立校验。示例所用页数、件数和大小限制均为宿主可调预算。
- 只将汇总状态交给获准调用者。不要把原始信封、解密文本、原生异常栈或凭据写入公共问题单。
