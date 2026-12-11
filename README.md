# DHCPv4 Lease Rebind Authority Validator

零第三方依赖的 Python 标准库确定性校验器，用于复现并验证 DHCP relay 切换期间的租约权威收敛、`INIT-REBOOT / RENEW / REBIND` 切换、GIADDR 与 Option 82 复用、MAC/client-id 复用、复制延迟、DECLINE/RELEASE/过期误作用、探测与未提交 offer 交错，以及有界内存和未受影响链路隔离。

本项目中的 DISCOVER / OFFER / REQUEST / ACK / NAK / DECLINE / RELEASE、ARP probe、relay binding、server sync 状态全部是模拟事件。它不发送或接收真实 DHCP 报文，而是提供可重复回放的权威语义回归基线。安全引擎 `dhcp_lease_rebind_validator/engine.py` 实现正确围栏和唯一占用；`dhcp_lease_rebind_validator/naive.py` 故意保留常见错误写法，稳定复现事故负对照。

## 一分钟运行

```bash
bash run_checks.sh
```

该命令依次执行编译、17 个 `unittest`、示例剧本严格回放、quick 验收、demo 报告、完整 12,000 次续租战役和 JSON 门禁。也可以单独运行：

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m dhcp_lease_rebind_validator validate examples/relay-switch-incident.json --strict
python3 run_acceptance.py --quick --output artifacts/acceptance-quick.json
python3 run_acceptance.py --output artifacts/dhcp-lease-rebind-acceptance.json --strict
python3 -m dhcp_lease_rebind_validator demo --quick
```

当前环境为 Python `3.14.4`。最近一次 `bash run_checks.sh` 的结果为：

- 17/17 单元测试通过。
- 快速与完整验收均为 19/19 检查通过，`report.passed=true`。
- 完整战役执行 12,000 次确定性续租，成功率 `1.000000`，高于 `0.999` 门禁。
- 256 个 DORA + RELEASE churn 全部成功；事故与战役的重复分配、地址冲突不变量违规均为 0。
- Link A 权威移交虚拟耗时 `250 ms`，低于 `1000 ms` 预算；27 条故障 server 延迟旧消息被围栏。
- 未受影响的 Link A/B 背景续租和 Link C 分配/释放全部成功。
- 朴素负对照稳定观察到 10 类故障码，包括重复地址归属、跨链路 relay 标签复用、同 MAC 不同 client-id 双绑定、旧权威继续服务、DECLINE 后旧 server 再分配、错误 RELEASE 删除新租约、旧 server 过期视图和多 server NAK 风暴。

报告位置：

- `artifacts/dhcp-lease-rebind-acceptance.json`：完整验收报告。
- `artifacts/acceptance-quick.json`：1,200 次续租的快速报告。
- `artifacts/demo-report.json`：紧凑 demo 摘要。
- `artifacts/run-checks.log`：最近一次一键检查日志。

## 题面事故与拦截机制

| 题面场景 | 安全引擎规则 | 实现位置 |
| --- | --- | --- |
| Relay 切换时多个 server 同时维护旧租约 | 每条链路只有一个当前 `AuthorityState`，带单调 epoch；prepare 后旧权威仍服务到 commit，new 必须通过复制游标屏障；commit 后旧 server 标记 `FENCED`，迟到消息返回 `STALE_AUTHORITY_FENCED`，不产生响应或状态变更 | `SafeDhcpAuthority._authority_gate()`、`_handle_authority_prepare()`、`_handle_authority_commit()` |
| 客户端在 INIT-REBOOT、RENEW、REBIND 间反复切换 | 带原 `lease_id/generation` 的 REQUEST 精确匹配链路、地址、MAC、client-id 和代次；合法请求始终续用原地址并返回同一租约 ACK；旧代次或无绑定返回明确 NAK | `_handle_request()`、`_renew_lease()`、`_nak()` |
| GIADDR 与 Option 82 circuit-id 被另一接入网复用 | 不把 `(giaddr, circuit-id)` 当全局唯一键；优先用可信 `relay_id`，并校验 relay source/标签；只剩复用标签且无法确定 relay 身份时返回 `AMBIGUOUS_REUSED_RELAY_LABELS`，禁止猜测链路 | `_resolve_link()`、`RelayBinding` |
| 同一 MAC 携带不同 client-id | 身份键包含 `link_id + normalized MAC + client-id`；跨链路允许同名标签/MAC/IP，但地址 claim 按链路命名空间隔离；同链路同 MAC 改 client-id 时迁移到新一代并 fenced 旧 client-id/generation，不保留两份活动绑定 | `client_identity_key()`、`_migrate_mac_identity()`、`audit_invariants()` |
| 复制延迟使同一地址同时属于旧 reservation 和新动态租约 | 新权威 commit 前必须达到 `required_cursor`；同步未完成时发往 new 的 DISCOVER/REQUEST 返回 `AUTHORITY_SYNC_PENDING`；权威地址表始终把 reservation、open offer、active lease、declined 作为互斥 claim | `_handle_sync_progress()`、`_handle_authority_commit()`、`AddressClaim` |
| DECLINE 后旧 server 继续把地址提供给别的设备 | DECLINE 只匹配原 offer/lease；成功后地址进入 `DECLINED` 隔离 claim，后续分配跳过；旧 server 的再分配在权威门禁被拒绝；错误身份或未知租约的 DECLINE 不修改任何记录 | `_handle_decline()`、`_apply_decline_to_lease()`、`_address_available()` |
| RELEASE 从错误 server 删除新租约 | RELEASE 必须通过当前权威门禁，并按 `lease_id`、链路、地址、MAC、client-id、generation 精确作用；reservation 释放走独立 reservation 记录；错 server、错代次或身份不匹配均不删除 | `_handle_release()` |
| 过期回收误删续租后的新租约 | 过期事件携带 `expected_revision`/`expected_generation`；续租增加 revision；旧 revision 过期事件返回 `EXPIRY_REVISION_STALE`，只有当前 revision 到期才回收并移除 claim | `_expire_one()`、`_sweep()` |
| 探测请求与未提交 offer 交错，两个客户端都认为地址可用 | OFFER 创建时立即写入 `OFFERED` address claim；probe 只记录证据，冲突 probe 在无主地址上直接隔离；后续 DISCOVER 的分配扫描跳过所有阻塞 claim，因此同一地址不可能同时生成两个 offer/ACK | `_handle_discover()`、`_create_offer()`、`_handle_probe()` |
| 多个 server 对无效请求齐发 NAK 形成风暴 | 旧权威在门禁层被拒绝，不生成 NAK；只有当前权威对真正无绑定/身份错误请求返回 NAK，并按链路/身份/地址做短期 coalesce 记录；负对照单独模拟三 server NAK 风暴 | `_nak()`、`NaiveDhcpCluster`、`run_naive_nak_storm()` |
| 故障 server 的延迟消息阻塞其他链路 | 所有状态按 `link_id/pool_id/server_id` 分键；事件处理是同步、单线程、无全局锁等待；战役在故障链路注入 27 条陈旧消息的同时，背景链路续租全部成功 | `performance.run_renewal_campaign()` |
| 租约、offer、探测、relay 绑定、同步状态无限增长 | 所有核心注册表使用 `BoundedMap`，同时限制条目数和结构化估算字节；审计和延迟样本使用 `BoundedRing`，超限时淘汰最旧记录；超上限写入抛出 `CapacityExceeded` | `bounded.py`、`config.py`、`SafeDhcpAuthority.memory_report()` |

## 确定性时间线

剧本使用虚拟毫秒，不依赖真实定时器或网络。核心顺序如下：

1. `t=0..500`：建立 Link A 旧 reservation `.20`、Alpha `.21`、MAC 变更客户端 `.22`、短 TTL 过期客户端 `.23`、Iota `.24`；Link B 复用相同 GIADDR/circuit/MAC/IP 空间；Link C 建立 8 个正常租约。
2. `t=100..500`：Link B/C 和 Link A 旧权威正常续租。
3. `t=1000`：Link A 开始 `authority_prepare`，old `server-old` epoch 1 仍服务，new `server-new` epoch 2 等待复制游标 24。
4. `t=1050..1080`：Gamma 在同步屏障前请求 `.20`；安全引擎两次返回 `AUTHORITY_SYNC_PENDING`，不创建 `lease-gamma-20`。朴素集群因缺少 reservation 视图而创建重复地址归属。
5. `t=1100..1250`：同步游标从 20 追到 24；`authority_commit` 在 `t=1250` 完成，移交耗时 250 ms，旧 server 被 fenced。
6. `t=1280..1380`：Alpha 分别以 INIT-REBOOT、旧 server 延迟 RENEW、REBIND、旧 server INIT-REBOOT、新 server RENEW 出现；新权威始终 ACK `.21`，两条旧 server 延迟消息被围栏。
7. `t=1400..1420`：同一 MAC 以新 client-id 接入 `.22`，安全引擎迁移到 generation 2；旧 client-id + generation 1 的续租得到 `LEASE_GENERATION_MISMATCH` NAK。
8. `t=1430..1450`：Link B 的 Beta 和 Gamma 使用相同 `10.0.0.1 / ETH/1` 标签及重叠地址继续由 `server-b` 服务，证明租户/链路命名空间隔离。
9. `t=1460..1470`：Rho 获得 `.26` offer，Rho/Sigma probe 交错；Sigma 发往旧 server 的 `.26` 请求被围栏，改发新权威后获得 `.27`；Rho 提交 `.26`。
10. `t=1500..1541`：Tau 获得并 ACK `.28`，probe 观测到冲突后 DECLINE，`.28` 被隔离；Epsilon 发往旧 server 的 `.28` 分配被围栏，改由新权威获得 `.29`。
11. `t=1600..1610`：Gamma 对 Link A `.20` reservation 和 Alpha `.21` 的 DECLINE 均因身份/原绑定不匹配而被拒绝，原记录不变。
12. `t=1690..1720`：延迟复制批次把朴素错误视图送到旧 server；Beta 对 `.20` reservation 的 RELEASE 先发往旧 server 并被安全围栏，再发往新权威精确释放 reservation；Rho 的 `.26` RELEASE 精确删除自己的租约。朴素负对照在旧 server 按 IP 误删 Gamma 新租约。
13. `t=1750..1900`：过期客户端续租，revision 从 12 增至 13、到期时间延到 5350；携带 revision 12 的旧过期事件被拒绝。
14. `t=2000..2010`：Zeta 对池外/无绑定地址 `.99` 收到 3 次权威 NAK；发往旧 server 的请求被围栏，不产生 NAK 风暴。
15. `t=5400..5401`：当前 revision 13 的过期回收生效；最终 reconcile 清扫到期记录并执行全量不变量审计。

同一事件序列也发送给 `NaiveDhcpCluster`，并额外运行三 server、5 轮无效 REQUEST 的 NAK 风暴。负对照可复现全部要求的故障码。

## 不变量检查

完整报告包含 19 个检查：

- `IDENT-01`：活动租约在 `(link, address)`、`(link, MAC)`、`(link, MAC, client-id)` 三个维度均唯一。
- `AUTH-01`：8 个提交后的旧 server 消息全部返回 `STALE_AUTHORITY_FENCED` 且无响应。
- `SYNC-01`：同步屏障前的新 server 请求被拒绝；commit 游标和 250 ms 耗时满足门禁。
- `SWITCH-01`：Alpha 获得原 `.21` ACK；MAC 身份代次切换和 Zeta 明确 NAK 正确。
- `LINK-01`：复用 GIADDR/circuit/MAC/IP 的 Link B 独立分配和续租。
- `DECLINE-01`：合法 DECLINE 隔离原地址；跨身份 DECLINE 不改原租约；后续客户端避开隔离地址。
- `RELEASE-01`：错误 server RELEASE 被围栏；原 reservation/lease 精确释放并移除 claim。
- `EXPIRE-01`：旧 revision 过期被拒绝，当前 revision 到期才回收。
- `PROBE-01`：probe/offer 交错时 Rho=`.26`、Sigma=`.27`，无重复 ACK。
- `ISOLATION-01`：剧本中 Link B/C 的 9 个背景事件全部成功。
- `MEM-01`：事故引擎所有有界容器在条目和字节上限内。
- `NAK-01`：安全路径无旧权威 NAK；朴素三 server 风暴产生 15 个 NAK 作为负对照。
- `NEG-01`：朴素负对照包含全部 8 类必需故障码。
- `SLO-01`：12,000 次续租成功率 ≥ 99.9%。
- `RUN-01`：战役零失败、零不变量违规。
- `ALLOC-01`：256 个 DORA/RELEASE churn 全部成功。
- `ISOLATION-02`：两条背景链路续租成功率 100%。
- `MEM-02`：战役引擎所有容器满足硬上限。
- `FENCE-02`：27 条陈旧消息被围栏，同时背景链路不受影响。

## 内存上限

字节数是对 dataclass/dict/list/字符串等元数据的保守结构化估算，包含 `sys.getsizeof` 和递归字段成本；它不是进程 RSS，但能在写入点形成真实的条目数和记账字节双闸门。

| 状态族 | 默认条目上限 | 默认字节上限 | 完整战役峰值条目 / 峰值字节 |
| --- | ---: | ---: | ---: |
| `leases` | 512 | 1 MiB | 368 / 428,572 |
| `offers` | 1,024 | 512 KiB | 256 / 282,258 |
| `probe_records` | 2,048 | 256 KiB | 0 / 0（事故剧本为 3 / 2,016） |
| `relay_bindings` | 128 | 128 KiB | 4 / 3,096 |
| `server_sync_states` | 64 | 128 KiB | 2 / 960 |
| `reservations` | 256 | 128 KiB | 0 / 0 |
| `address_claims` | 1,024 | 256 KiB | 112 / 83,900 |
| `servers` | 32 | 64 KiB | 4 / 1,595 |
| `authorities` | 32 | 64 KiB | 4 / 1,939 |
| `nak_cooldowns` | 1,024 | 128 KiB | 0 / 0 |
| `audit_events` ring | 4,000 | 768 KiB | 761 / 786,432，淘汰 12,038 条 |
| `latency_samples` ring | 20,000 | 4 MiB | 12,000 / 1,056,000 |

单元测试会把 `BoundedMap` 上限调到 1 或很小字节数，确认超限在写入点抛出 `CapacityExceeded`，而不是静默无限增长。

## 作为库使用

```python
from dhcp_lease_rebind_validator import (
    SafeDhcpAuthority,
    build_incident_script,
    run_acceptance,
)

script = build_incident_script()
engine = SafeDhcpAuthority.from_bootstrap(script["bootstrap"])
outcomes = [engine.handle(event) for event in script["events"]]

assert engine.audit_invariants() == []
report = run_acceptance(quick=False)
assert report["passed"]
```

也可以回放自己的 JSON 脚本。脚本需要包含 `bootstrap` 与 `events`，或使用 `{"scenario": "relay-switch-incident"}` 描述符展开内置剧本：

```bash
python3 -m dhcp_lease_rebind_validator validate path/to/script.json --strict
```

## 代码结构

| 路径 | 职责 |
| --- | --- |
| `dhcp_lease_rebind_validator/config.py` | SLO、虚拟时间和所有内存上限 |
| `dhcp_lease_rebind_validator/bounded.py` | 条目/字节双上限 `BoundedMap`、淘汰 ring、LRU |
| `dhcp_lease_rebind_validator/identity.py` | MAC/client-id 规范化、链路命名空间键、IP 范围、统计 |
| `dhcp_lease_rebind_validator/models.py` | Relay、Pool、Lease、Offer、Probe、Sync、Outcome、Check |
| `dhcp_lease_rebind_validator/engine.py` | 安全权威状态机、围栏、claim、分配、DECLINE/RELEASE/过期和审计 |
| `dhcp_lease_rebind_validator/naive.py` | 无围栏/弱键/无 offer 协调的朴素负对照和 NAK 风暴 |
| `dhcp_lease_rebind_validator/scenario.py` | 实体引导、58 个核心事件、事故编排和负对照汇总 |
| `dhcp_lease_rebind_validator/performance.py` | 12,000 次续租、256 个 churn、延迟分位和链路统计 |
| `dhcp_lease_rebind_validator/verify.py` | 13 项事故不变量和必需负对照码 |
| `dhcp_lease_rebind_validator/acceptance.py` | 19 项验收编排、JSON 报告和 CLI 门禁 |
| `dhcp_lease_rebind_validator/cli.py` | `acceptance`、`demo`、`validate` 子命令 |
| `tests/` | 17 个标准库 `unittest` |
| `examples/relay-switch-incident.json` | 可严格回放的剧本描述符 |
| `run_acceptance.py` | 完整/快速报告入口 |
| `run_checks.sh` | 编译、测试、回放、报告和门禁一体化检查 |

## 生产映射

该校验器验证的是真实 DHCP 系统必须落地的语义，而不是完整 RFC 协议栈：

- Relay/服务器应使用可信 relay 身份、源地址、Option 82 remote-id/circuit-id 和策略化租户/网络实例共同确定链路；`(giaddr, circuit-id)` 只能作为属性，不能作为全局唯一主键。
- 租约数据库应使用稳定 `lease_id`、单调 revision/generation、权威 epoch 和复制屏障；切换前新权威必须追平持久化 reservation/lease/tombstone 日志。
- OFFER 应在提交前占用地址 claim，并设置有界 TTL；ARP probe、OFFER 和 REQUEST 必须进入同一个地址状态机。
- DECLINE/RELEASE/过期回收必须携带并校验租约实例与代次；旧权威应被 fencing，延迟消息只能被拒绝或幂等重放，不能覆盖新绑定。
- 所有租约、offer、probe、relay 绑定、同步队列和审计日志都需要数量与内存/字节预算；故障域按链路/池隔离，慢复制和陈旧消息不能阻塞其他池。
- 上线前应使用真实 relay、DHCP server 集群、复制延迟注入、ARP 冲突和混沌网络复测本仓库的不变量与 99.9% 续租 SLO。
