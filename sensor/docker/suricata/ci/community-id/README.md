# Community ID v1 严格支持集测试夹具

本目录固定官方 Community ID 测试数据，并补充 Galaxy SCA 自己的 seed-7 基线、
最小测试规则和 EVE 校验脚本。**严格支持集**指 Galaxy SCA 传感器需要与 Zeek
保持一致的场景：TCP/UDP（IPv4/IPv6）和双向 ICMP echo（ICMPv4 8/0、ICMPv6
128/129）。其余场景不参与逐条比对，只在校验结果中按原因计数。

## 上游来源与固定版本

- 官方仓库：<https://github.com/corelight/community-id-spec>
- 固定提交：`b1fe530faa0c6edc56fad01abf0bfe71f01134ed`
- 原始文件（raw URL）：
  - <https://raw.githubusercontent.com/corelight/community-id-spec/b1fe530faa0c6edc56fad01abf0bfe71f01134ed/pcaps/combined.pcap.gz>
  - <https://raw.githubusercontent.com/corelight/community-id-spec/b1fe530faa0c6edc56fad01abf0bfe71f01134ed/baseline/baseline_deflt.json>
  - <https://raw.githubusercontent.com/corelight/community-id-spec/b1fe530faa0c6edc56fad01abf0bfe71f01134ed/baseline/baseline_seed1.json>
  - <https://raw.githubusercontent.com/corelight/community-id-spec/b1fe530faa0c6edc56fad01abf0bfe71f01134ed/COPYING>

`baseline_deflt.json` / `baseline_seed1.json` 是官方用 pycommunityid 对
`combined.pcap.gz` 生成的 23 条全量记录；其中只有 10 条（5 个双向 flow）属于
本目录的严格支持集。`baseline_seed7.json` 是本仓库生成的严格集专用基线。

## 文件与 SHA256

| 文件 | SHA256 | 说明 |
| --- | --- | --- |
| `combined.pcap.gz` | `d4b34207d16524477970b0581149ccad1921a7d7150529665222ba99f5307fdc` | 官方 pcap，字节级一致 |
| `baseline_deflt.json` | `bf2a59debb5c10866fa2dbeeb93d960576dc150ea96564c37143a439402ab573` | 官方 seed 0 全量基线，字节级一致 |
| `baseline_seed1.json` | `e6c4bde1cf774a7bd464379be90941638c546798d5b304ae54c5ff91f4c55062` | 官方 seed 1 全量基线，字节级一致 |
| `LICENSE-corelight.txt` | `b6e27e3172626378bef2898de29e2a27c28222c7f82d6774eb2d8c155f84a0ea` | 官方 `COPYING`，字节级一致 |
| `baseline_seed7.json` | `47d5ba2c1a30987db78cffc06b7264a131cc488a663797981a4dc77cbadaa072` | 本仓库生成，仅严格集 10 条有向记录 |
| `test.rules` | `96fe28afdcc5807f4a044863a5501bcb4a50fc352ad35495a14275c844ce2b09` | 3 条 alert-only 测试规则 |

`verify_eve.py`、`derive_seed7.py` 为纯标准库脚本，不参与夹具哈希。

## 许可证

上游夹具与基线数据使用 BSD-3-Clause（Copyright (c) 2017-2018 by Corelight,
Inc）。完整文本见 `LICENSE-corelight.txt`，与官方 `COPYING` 完全一致。
`baseline_seed7.json` 由官方元组派生，沿用同一许可证。

## 严格支持集

官方 `combined.pcap` 的严格集为 10 条有向基线记录，即 5 个双向 flow：

| 协议 | 端点 A | 端点 B | 严格条件 | seed 0 基线 ID |
| --- | --- | --- | --- | --- |
| TCP IPv4 | `128.232.110.120:34855` | `66.35.250.204:80` | 源/目的地址不同 | `1:LQU9qZlK+B5F3KDmev6m5PMibrg=` |
| TCP IPv6 | `[2001:470:e5bf:dead:4957:2174:e82c:4887]:63943` | `[2607:f8b0:400c:c03::1a]:25` | 非 IPv4-mapped | `1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=` |
| UDP IPv4 | `192.168.1.52:54585` | `8.8.8.8:53` | 源/目的地址不同 | `1:d/FP5EW3wiY1vCndhwleRRKHowQ=` |
| ICMPv4 echo | `192.168.0.89` type 8 | `192.168.0.1` type 0 | 双向 echo，code 0 | `1:X0snYXpgwiv9TZtqg64sgzUn6Dk=` |
| ICMPv6 echo | `3ffe:507:0:1:200:86ff:fe05:80da` type 128 | `3ffe:501:0:1001::2` type 129 | 双向 echo，code 0 | `1:+TW+HtLHvV1xnGhV1lv7XoJrqQg=` |

每个 flow 的两个方向各占一条基线记录，community_id 相同。ICMP 记录的
`sport` 是报文 ICMP type，`dport` 是对端 type（counterpart type，例如
8/0、128/129），不是 ICMP code；严格集 echo 的 code 恒为 0，基线不记录
code，校验器按 type 过滤。

## 明确排除的场景

| 场景 | 排除原因 |
| --- | --- |
| 源 IP 等于目的 IP | Galaxy SCA 只关联不同主机之间的双向流量；同 IP 流量没有关联价值 |
| SCTP | v1 严格集不覆盖，采集器/关联侧暂不消费 |
| 单向 ICMP（无对端 type，官方基线用 type/code 表示） | Zeek 参考实现对单向 ICMP 保留方向（不排序端点），Suricata 仍按地址排序；两侧可能不一致，因此不纳入严格集，只计数 |
| 其他 ICMPv6 配对（NS/NA、RS/RA、MLD 等） | v1 严格关联只覆盖 echo；这些类型不纳入逐条比对，只计数（单向 ICMPv6 类型在 type/code 处理上还可能与 Zeek 不同） |
| GRE / RSVP / ESP / 无端口协议 | v1 的端口语义不适用 |
| IPv4-mapped IPv6 | 避免与 IPv4 flow 重复、产生歧义 |
| 隧道、分片 | 解析和端点判定存在歧义，v1 不支持 |

`verify_eve.py` 会把排除的 alert 按 `same-ip`、`mapped-ipv6`、
`one-way-icmp`、`other-icmpv6`、`other-protocol` 五类计数并打印，不会静默忽略。
注意：`test.rules` 只匹配 tcp/udp/icmp，所以 SCTP/RSVP 报文不会产生 alert，
`other-protocol` 计数通常为 0；该校验分支用于防御 EVE 格式或规则集变化。

## `baseline_seed7.json` 的推导与校验

`derive_seed7.py` 不复制、也不平移 seed 0 的值，而是从官方元组重新计算：

1. 读取 `baseline_deflt.json` 与 `baseline_seed1.json`，用与校验器一致的规则
   过滤出严格集（10 条有向记录、5 个唯一 flow）。
2. 对每条严格有向记录，用 v1 算法（seed + 规范排序后的地址 + proto + 0 填充
   + 端口，SHA-1，base64）分别重算 seed 0 与 seed 1 的 community_id，并断言
   与官方文件逐条完全相等；同时断言两个文件的有向元组一一对应。
3. 断言严格集恰好 10 条有向记录、5 个唯一 flow ID。
4. 用同一算法计算 seed 7，按官方 JSON 记录形状输出 `baseline_seed7.json`，
   仅包含严格集 10 条记录。

seed-7 的 5 个唯一 ID 已用独立实现交叉核对：

```text
TCP IPv4  1:uZNg8EfF5M99KLdQ6q/AIpt8Pyg=
TCP IPv6  1:UVz1Ba+wjj2it2w76sgUoXp4Sqk=
UDP       1:N2GU2XALwcYv6kI2CKr+4Sjy3rA=
ICMPv4    1:74KKiNOpA1hvMl0tMRCQHvkCexE=
ICMPv6    1:Xr8EigB//PTeANeNKGfNtnguDMk=
```

本地重新生成或校验：

```sh
python3 -I sensor/docker/suricata/ci/community-id/derive_seed7.py
python3 -I sensor/docker/suricata/ci/community-id/derive_seed7.py --check
```

## CI 用法

`.github/workflows/sensor-suricata.yml` 的 PR-only 步骤
`Smoke test community-id strict support set` 会：

1. 从构建出的镜像取出 `classification.config`，与 `test.rules`（重命名为
   `suricata.rules`）组成临时只读规则卷。
2. 解压 `combined.pcap.gz`，以 `--read-only` + 必要 tmpfs，离线回放
   `suricata -r /fixtures/combined.pcap -k none
   --set pcap-file.checksum-checks=no --set runmode=single`（官方 pcap 含少量
   坏校验和报文，关闭校验保证回放确定性；`single` 是 pcap-file 支持的离线
   runmode，不能沿用 live AF_PACKET 的 `workers`）。
3. 分别以 seed 0 / 1 / 7 运行，并用 `verify_eve.py` 对照
   `baseline_deflt.json` / `baseline_seed1.json` / `baseline_seed7.json` 逐条
   比对严格集 key 与 community_id。
4. 增加一次只开启 `community-id=yes`、不覆盖 seed 的运行，对照
   `baseline_deflt.json`，证明配置默认 seed 为 0。
5. 边界：seed 65535 必须成功，且所有 alert 的 community_id 符合
   `^1:[A-Za-z0-9+/]{27}=$`（`--format-only`）；seed 65536 必须启动失败，且
   捕获输出包含 `invalid community-id-seed`。65535 场景额外用 BPF 过滤
   ICMPv4 type 11：Suricata 不给 ICMPv4 错误报文建 flow，这类 alert 不可能
   带 community_id；seed 0/1/7 比对场景保留完整夹具，用于统计 one-way-icmp。

比对模式下：任何非 `alert` 的 EVE 记录都会被拒绝；每个严格基线记录必须恰好
有一个匹配的 observed key 且 community_id 相等；出现多余的严格 key、同一 key
出现冲突的 community_id、或缺失记录都会失败。IPv6 文本格式通过
`ipaddress` 规范化，`::ffff:` 映射地址、同 IP、单向 ICMP 和其他 ICMPv6 只计数。

`test.rules` 恰好三条，SID 为 9100001-9100003，全部是 `alert`，没有
pass/drop/reject。Suricata 8.0.9 的规则协议解析中，`icmp` 同时匹配
ICMPv4 与 ICMPv6，因此第三条规则覆盖两类 echo 以及需要计数的其他 ICMPv6。

## 本地静态检查（无 Docker 环境）

项目约束是本地只改代码、构建与回放全部交给 GitHub Actions。本目录可做的
静态检查：

```sh
python3 -I -m py_compile \
  sensor/docker/suricata/ci/community-id/derive_seed7.py \
  sensor/docker/suricata/ci/community-id/verify_eve.py
python3 -I sensor/docker/suricata/ci/community-id/derive_seed7.py --check
ruby -ryaml -e 'YAML.load_file(".github/workflows/sensor-suricata.yml")'
shasum -a 256 sensor/docker/suricata/ci/community-id/*
```

## 已知限制

- `combined.pcap` 只含 UDP IPv4；UDP IPv6 属于支持集，但该夹具没有对应流量。
- 严格集不覆盖 SCTP、GRE/RSVP、单向/无对端 ICMP、其他 ICMPv6 配对、映射地址、
  隧道和分片；这些场景即使 Suricata 计算了 community_id，也不会参与跨引擎比对。
- Suricata 对无对端 type 的 ICMP 使用 type + 0 作为端口，Zeek 参考实现使用
  type + code，二者可能不同；这正是单向 ICMP 被排除的原因。另外 Suricata
  不给 ICMPv4 错误报文（夹具中的 type 11）创建 flow，这类 alert 没有
  community_id，因此仅 seed 65535 的 format-only 边界场景用 BPF 过滤该报文；
  seed 0/1/7 比对场景仍保留它并计入 `one-way-icmp`。
- 实际 pcap 回放与镜像行为验证只在 GitHub Actions 中执行；本地禁止构建镜像，
  因此本目录的静态检查不能替代 CI。
