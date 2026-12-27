# Suricata 规则载荷（本地提供）

本目录由 `sensor/docker/suricata/rules-image/update_payload.py` 下载、
过滤并分类生成，请勿手工修改。规则镜像构建时只复制本目录，不再联网
下载、过滤、分类或合成规则。

## 规则来源

- 来源地址：https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz
- ET Open 版本：`11363`
- 源包 MD5：`5a280232523242d34bf4081a6b1a2b56`
- 生成时间：`2026-12-27T07:34:52Z`
- 规则集版本：`et-open-11363-df60daf20249-94d360a6`
- 聚合规则数：38837
- 带 CVE 引用规则数：5946
- 唯一 CVE 数：2513
- 规则动作统计：alert 38837
- 中文分类数：15

## 运行模式

Suricata 以 AF_PACKET 旁路 IDS 模式运行，不具备阻断或拒绝能力。本载荷
只保留 `alert` 动作，`pass`、`drop`、`reject`、`rejectsrc`、
`rejectdst`、`rejectboth` 动作规则以及 `signature_severity Informational`
规则均已剔除。所有规则动作均为 `alert`，不存在 IPS 阻断动作。
注意：`drop.rules` 等只是 ET Open 的源文件名，载荷规则动作仍为 `alert`，
不会执行阻断。

## CVE 漏洞检测

ET Open 的 CVE 规则并未单独拆成一个规则文件，而是分散在漏洞利用、
Web 应用攻击、恶意软件等场景文件中。本载荷已包含带 CVE 引用的威胁
检测规则，并提供独立索引便于检索：

- `CVE-INDEX.json`：CVE 到 SID、场景分类和源文件的完整映射。
- `CVE-INDEX.md`：按年份统计和 CVE 明细表。

索引统计规则中的 `reference:cve` 和 `metadata` 的 `cve` 字段；仅在 URL
或消息文本中出现 CVE 字符串的规则不纳入索引。`emerging-info`、
`emerging-policy`、`emerging-deleted`、`emerging-retired`、`emerging-misc`
等信息类或退役文件中的 CVE 文本不进入威胁载荷。

CVE 规则不会重复复制到索引目录，索引只引用原始聚合规则，避免重复加载。

## 加载文件

- `suricata.rules`：聚合规则，主镜像通过 `rule-files` 加载。
- `classification.config`：分类配置，主镜像通过 `classification-file` 加载。
- `RULESET_VERSION`：同步完成标记，热加载监视器据此触发规则重载。
- `manifest.json`：来源、哈希、规则数量、动作和 CVE 统计。
- `CVE-INDEX.json` / `CVE-INDEX.md`：CVE 检索索引，不被 Suricata 直接加载。
- 中文分类目录：按安全威胁场景归档，供审计维护，不被 Suricata 直接加载。

## 更新流程

在仓库根目录执行：

```sh
python3 sensor/docker/suricata/rules-image/update_payload.py
```

检查 `git diff` 后提交 `payload/`；规则镜像工作流会随载荷变更自动构建。

## 中文分类

| 分类目录 | 规则数 | 文件数 |
| --- | ---: | ---: |
| 01-恶意软件 | 20217 | 3 |
| 02-移动恶意软件 | 1146 | 1 |
| 03-漏洞利用 | 4701 | 4 |
| 04-攻击响应 | 669 | 1 |
| 05-Web应用攻击 | 6960 | 3 |
| 06-Web客户端攻击 | 683 | 2 |
| 07-钓鱼攻击 | 2953 | 1 |
| 08-命令与控制 | 114 | 2 |
| 09-僵尸网络与恶意IP | 440 | 6 |
| 10-扫描探测 | 98 | 1 |
| 11-拒绝服务 | 59 | 1 |
| 12-协议与服务攻击 | 147 | 9 |
| 13-工控系统攻击 | 82 | 1 |
| 14-挖矿与加密货币滥用 | 21 | 1 |
| 15-其他威胁 | 547 | 2 |
