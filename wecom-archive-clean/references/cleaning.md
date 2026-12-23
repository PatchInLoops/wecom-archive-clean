# 快照接收、判读及复核

## 输入契约 v1

采用已公布的完整世代，增量在收端比较。每个快照及其全部文件应固定不变，来源由企业另验。切勿传入工作库、聊天截图、增量片段或未获准处理的混合原件。配置和输出目录与源目录分开，每个目录仅对应一户一个范围。POSIX 上私有目录供当前账户单独访问，Windows 上由企业预设专用账户和 ACL。只用受控、无并发修改的本地路径。程序单机单写，完整快照在内存处理，大批量先在隔离环境评估内存与单轮耗时。

**虚构配置**。UTF-8 JSON 中 corp、scope、rooms 和 direct_pairs 用企业内部稳定标识。默认 rooms 与 direct_pairs 至少一项有值，不接受通配授权，私聊须显式列出两人。restrict 为额外限制的消息 ID。signals 由企业指定简短英文类别码与本地提示词，避免在类别码写入个人信息。规则按字面匹配，未命中仍需判读。

```json
{
  "corp": "sample-tenant",
  "scope": "pilot-group-v1",
  "rooms": ["test-room"],
  "direct_pairs": [],
  "restrict": ["msg-4"],
  "signals": {"payment_claim":["已付款"], "correction":["更正"]}
}
```

**发布格式**。这是桥接程序的交付约定，企业无需改变官方接口。可在隔离目录运行 `python3 -B scripts/demo.py --out "$TRIAL"`。`TRIAL` 指向技能外、尚未创建的路径。`start.py demo` 会自动清理现场，若要保留样例用于离线接入，请使用上述 `demo.py` 命令。将 `$TRIAL/example.json` 用作虚构工作区的 `profile.json`，设置 `SNAPSHOT="$TRIAL/source/published"`，按接入步骤以虚构授权运行 `sync`。

- current.json 含 schema 数字 1、corp、scope_sha256、seq、database、files、generation。scope_sha256 是对 scope 字符串执行下方 H。generation 对去掉 generation 的清单执行 H。H(x) 为 `hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()`。企业如已有不含范围摘要的同结构旧快照，须先独立确认归属、范围与发端清单，才可在单独配置中显式指定 `"legacy":true`。此选项仅适用于隔离的旧档复核脚本 `clean.py`。标准 `start.py run` 和 `sync` 均要求明确绑定，不能启用旧档模式。禁止用该开关规避已存在的范围冲突。
- files 每项有 path、size（字节）、sha256。database 指向 `db/<数据库文件SHA256>.db`，SQLite 自包含备份，无 WAL 依赖。每个完成附件使用 `media/<64位小写十六进制ID>`。文件摘要为原字节的 SHA-256。目录穿越、符号链接、缺失或多余清单项拒收。
- messages(corp,msgid,seq,roomid,msgtime,payload)。单企业，seq 为正整数，msgtime 为毫秒，payload 为解密后的原始 JSON 文本。保留 msgid、from、tolist、roomid、msgtime、action、msgtype 和类型字段。私聊 roomid 为空字符串。正常撤回保留 revoke.pre_msgid。异常撤回保留事件原样。同一企业下 msgid 和 seq 均须唯一。源 seq 可以高于有效记录的最大值，过滤和跳号不直接证明漏收。
- media(id,corp,msgid,status,sha256)。id 取 corp、msgid、sdkfileid 三个 UTF-8 字符串以单个零字节连接后的 SHA-256。完成项标 `done` 并携带原文件摘要。其他状态按未完成处理。识别混合消息内多份附件，未支持的消息保留待核。脚本不执行 OCR，也不把文件名视为已读内容。

## 附件和缺件

采集与判读共用同一解析器。混合消息、转发记录、笔记只解析协议规定的子项。文字中粘贴的 JSON 不触发下载。每条消息内相同媒体只登记一次，队列里每个出现位置分别保存为 `refs`。位置为从零开始的协议路径，每项由路径、类型、媒体 ID 摘要组成。损坏或尚不支持的子项记入 `issues`，正常的同级附件仍可接收，整条保留待核。

`receipt.attachments` 按本期允许处理的消息统计，排除撤回与受限件。出现位置数为 `occurrences`，等于 `received` 加 `missing`。缺件中 `unregistered` 表示源端还没登记，`waived` 是人工逐项免补，`actionable` 是仍需追补数。`distinct_ids` 统计消息内去重后的媒体标识数，`distinct_sha256` 统计已收文件按内容去重数。`parse_issues` 统计解析疑点，存在疑点时不得断言已找全。

收到具体人工决定后，在私下的签核记录保存理由、审核人及日期。由获准人员生成下面的 JSON，使用当前 `queue.profile` 和准确的 `[seq, ...refs中的一项]`，不得使用示例值。执行 `run`、`sync` 或 `clean.py` 时加 `--waivers 文件路径`。新文件完整替换免补列表，未带参数时保留原有决定，用空数组解除。系统只接受对应配置和引用。收到原件后自动按实收计算。

```json
{"profile":"当前配置摘要","waived":[[2,"chatrecord.item[0].content","image","对应的媒体ID摘要"]]}
```

免补仅停止业务追补，不伪造原件，不调整官方采集器的重试，也不把消息标为已审。免补的记录仍可能显示 `waiting_media`。同消息其他附件或同一图片在其他位置的引用分别核对。

## 读取队列

`queue.json` 是私有处理记录，含 checked_at、queue、receipt 和 checksum。摘要校验只检查一致性，不证明来源身份。只在本次退出码为零且 queue.generation 和固定清单一致时使用。发布前另核当前授权和最新世代。异常后保留上次成功文件供追溯，不能作为本次结果。遇到锁冲突按[升级与中断恢复](connector.md#升级与中断恢复)处理。

- `scope_matches` 统计匹配范围的非撤回事件消息，含范围内受限记录。`scope_status` 为 `empty` 或 `recalls_only` 时，即使同步成功仍要核实已知消息。非空旧档范围完全错配返回 `OUTSIDE_PARTITION`。部分匹配时 `out_of_scope` 单列范围外记录，`restricted` 表示范围内不可判读的记录。标准 `sync` 仍拒收混入范围外普通消息的快照。
- 先按原消息 ID 关联撤回。群号明确不同、发送人不能核实、私聊收件人不一致或目标也是撤回时，事件记为 `recall_conflict`。受影响的原记录记为 `recall_pending`，禁止回读正文、标签和附件内容，保留缺件、逐项免补与历史判读。撤回缺群号但原群消息 ID 和发送人一致时兼容处理。另有正常撤回时原消息保持 `withdrawn`。冲突交企业核验，未查明前不得据此结案或恢复原文。
- `held_reviews` 单列历史判读，逐条见 `held_review`。按 `status` 区分撤回封存和标签变化。前者不能直接签核，后者以新版本回读并重判。标签、原件、附件和状态均未变时可沿用原判读。旧结论转待核后不能推进连续判读位置。

- source_seq 表示已读取的快照游标，queue_max_seq 为实际入队尾号。reviewed_or_excluded_through 表示在当前行序列中，从开头连续完成判读或排除的末条。排除含正常撤回事件、确认撤回的原件、范围外和受限件。reviewed 按处理类别单列实际判读量。indexed_through 为 null，本包不发布全文索引。核对 unreviewed 与未解决的 needs_proof、follow_up，不能用一项代替另一项。
- queue.records 以 H([corp,msgid]) 为键。用同一世代的 seq 定位源行，再校验这对标识和 body_hash，即 H(原始消息对象)。同文不同 ID 仍有多条。time_ms 是消息时间，first_seen 是本队列首次观察时间。thread 只用于同会话对照。限制和撤回优先于任何候选词，不保留这些条目的提示标签或判读。队列虽无正文，仍含时间、摘要和定位信息，禁止当成匿名公共数据。
- candidate 只表示可判读文本。unknown 为不支持、要素不全或歧义，waiting_media 为附件未齐，read_media 为收到后待实际打开。用授权工具核原件，分开记录正文、附件页码或表格坐标、旁证、推断和仍缺的凭证。禁把转述、引用、识别结果当作独立确认。restricted 不扩大查询。recall 与 withdrawn 分开计，orphan_recalls 表示尚未对上的撤回目标数。
- 业务负责人、承诺时间、实际动作、建议检查日、证据状态分别记录。无法唯一匹配时保留候选，换人、同名、同额、同日都不足以并案。结论只引用当前仍允许使用的原件。除重新审批且仅修改 `signals` 外，对历史修订、来源消失、配置变化和权限变化停止引用旧结果，另建隔离版本、复核后再切换。不要覆盖源文件。

## 撤回和相邻线索

- `msgtype=revoke`、`action=recall` 或带 `revoke` 字段的记录均不当作正文或新附件。目标缺失、格式不合或自指时，将已获准事件标作 `recall_conflict`，提示 `VERIFY_RECALL`。暂未找到的目标另计入 `orphan_recalls`，下轮继续匹配。没有可靠目标时不猜测原文，请企业先核对可能涉及的记录。身份或分区校验失败仍然停止。
- `context_signals` 只存来源记录键和标签。来源必须是同一群或同一对私聊成员的可判读普通文本，且自身命中规则。按快照内本会话的真实顺序各看前后 3 条，受限项占位置但不作来源。单体媒体限 30 分钟内，未直接命中的简短应答限 5 分钟内且只允许一种标签。使用消息时间差，不用下载时间。相邻线索不继续传播，不自动判读混合件或识别图片。
- 每次全量重算。私有队列的 `hit_digests` 保存按来源键、类别和规范化命中词集合计算的摘要，禁止对外发布。仅调整次序、重复配置或新增未命中的词不会改变依据。实际命中词、标签或关联来源改变时，受影响的旧判读转为 `held_review`，目标已撤回时停用其判读。按现行版本重新确认。原文及附件保留在受控原始库。企业另建的问题库、全文索引、导出表或待办须按最新授权和世代核对来源，封存撤回及待核引用，撤销失效结论。本技能不直接管理这些外部副本。

## 受控回读一条证据

在企业批准的受控复核进程中，可导入 [clean.py](../scripts/clean.py) 的 `read_for_review(config, snapshot, state, generation, key, version, permits)`。使用标准工作区时，前三项依次为工作区内的 `profile.json`、`inbox` 和 `state`，不能用外部快照或备份替代。仅处理独立旧档时，使用建队时的固定路径。由企业的访问控制服务提供 `permits(corp, scope, generation, key)`，它必须核实会话身份、当前授权和用途，且确认该世代仍有效。未接授权服务就停在私有队列，不用恒真函数代替。调用方记录必要访问审计，不记录正文。

在同步期间或更新未完成时停止。离线模式只知道本地已同步的信息，企业需另核最新源端水位。函数重验清单、邻近线索与当前可见性，在内存中返回一条允许判读的原始片段、规范化文本、时间、序号和附件摘要。规范化仅用于匹配，引用用原文。它不会从旧队列或历史缓存回退。不得将返回对象直接打印、联网交给模型或推送到公共检索库。单条复核也会核验整份快照，适用于小范围试点。

## 复核登记

仅对当前版本的 candidate 或已实际读完的 read_media 登记。先在私有复核记录保留原件定位、理由、复核人和时间。程序接收分类，不验证签字或证据的真实性。用当前 queue.generation、records 中的键及相应 version 填写以下 JSON 对象，禁止沿用演示值。

```json
{"generation":"当前世代","items":[{"key":"记录键","version":"当前记录版本","decision":"needs_proof"}]}
```

在原命令后追加 `--decisions 本轮复核.json`。处理类别可用 follow_up（需跟进）、needs_proof（待补证）、reference（仅供参考）、irrelevant（与本事项无关）。新判读替换本地现行分类，企业保留历次签核。跨批撤回或附件演变会使对应旧分类失效。没有新消息仍复查上述类别和未完附件。对原件误改、校验失败、旧表缺行、同 ID 异文，核对发端清单和历史版本后再恢复，停止向下游提供过时输出。
