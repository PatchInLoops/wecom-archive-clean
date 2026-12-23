# 反馈与验证

感谢试用。GitHub Issues 是公开渠道。请先搜索同一错误代号或使用场景。

## 我遇到问题

1. 在技能目录尝试 `python3 -B scripts/start.py demo`。确认问题出现于离线演示、首次准备、真实连接、已有快照还是清洗。
2. 运行 `python3 -B scripts/feedback.py --help` 查看可选项。举例来说，首次没有匹配目标会话时可运行 `python3 -B scripts/feedback.py --stage run --code FIRST_MATCH_REQUIRED`。没有对应代号就用 `OTHER`。
3. 检查本机预览，只把允许的摘要和虚构复现步骤填入“报告问题”。请给出预期、实际结果和是否可重复。不要上传原始命令输出、企业信息、凭据或文件。遇到泄密或漏洞请按[安全说明](SECURITY.md)处理。

## 我想增加一项功能

在“提出改进建议”里用通用角色和虚构数据说明哪一步困难、期望什么结果以及如何验证。例如“有多个待收附件时，我希望知道哪些需要等到下次运行”。不需要提交真实业务背景。

## 维护与回归

维护者先确认受影响版本和复现条件，再把能独立重现问题的最小虚构样本加入对应测试。先观察修复前的行为，再核对修复后结果。若只在真实环境出现，标记待验证的条件，不向使用者索取原库。对权限、撤回和数据一致性的影响优先排查。

从仓库根目录运行以下命令。输出位置应为仓库外新建的私有临时目录。

```sh
python3 -B -m unittest discover -s wecom-archive-clean/scripts
python3 -B wecom-archive-clean/scripts/start.py demo
python3 -B tools/package.py --out "$OUTPUT"
```

变更进入版本前复核独立 ZIP 的内容和解压后的运行结果。更新版本号、更新记录和对应问题的验证说明。公开测试版明确区分模拟通过、用户试用反馈与真实企业验收。
