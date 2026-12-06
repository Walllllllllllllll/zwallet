# zwallet 内部安全自审报告

- **日期**：2026-12-06
- **审计对象**：`zwallet` 0.4.0（修复后版本 0.5.0）
- **审计类型**：**作者自审（self-audit）**，不是独立第三方审计
- **范围**：`zwallet/*.py`、`tests/*.py`、CLI、外部签名器、vault、RPC、交易与 calldata 预览
- **不在范围**：第三方依赖本身（coincurve/argon2-cffi/cryptography）、操作系统与部署环境、硬件钱包、systemd/TPM 配方
- **源码快照**：`docs/security/SHA256SUMS`（20 个文件）

> 这是实现者自己做的安全审查，用于发现问题、修复和作品集展示。它不构成第三方审计结论，也不提供任何收益或安全保证。

## 1. 资产与不变量

唯一需要保护的资产是**助记词/私钥的明文**。设计不变量：

> 明文种子只允许存在于离线备份和解锁进程的内存；其他位置（磁盘、日志、终端回滚、剪贴板、网络、core dump、swap）必须是密文或不存在。

三个信任边界：

| 边界 | 持有 | 信任级别 |
|---|---|---|
| vault 文件 | 加密助记词 | 可被窃取；安全依赖密码 + Argon2id |
| signer 进程 | 解锁后的 seed | 只签名；响应不含私钥 |
| CLI / RPC | 地址、交易、签名 | 联网且不可信；RPC 数据必须校验 |

## 2. 方法

1. 按信任边界逐模块人工审查：`vault.py`、`signer.py`、`rpc.py`、`tx.py`、`preview.py`、`cli.py`。
2. 用威胁模型检查每个输入路径：攻击者能控制什么、能造成什么后果。
3. 对密码学与交易编码做差分测试：与 `eth-account 0.14.0` 逐字节比较地址、消息签名、EIP-1559 raw tx 与 hash。
4. 单元/集成测试 + 本地 Anvil 真链广播 + Sepolia 真实交易。
5. 修复后跑全量回归 `scripts/verify.sh`。

## 3. 发现汇总

| ID | 严重性 | 标题 | 状态 |
|---|---|---|---|
| F-01 | Medium | 接近无限的 ERC-20 授权绕过高风险阻断 | 已修复 |
| F-02 | Medium | RPC gas 估算低于下限时被静默抬高到 21,000 | 已修复 |
| F-03 | Medium | 签名器在非 Linux 平台跳过 peer UID 校验 | 已修复 |
| F-04 | Low | 请求处理中的意外异常会杀死签名器 | 已修复 |
| F-05 | Low | RPC 响应无大小上限，可被超大 JSON 打爆内存 | 已修复 |
| R-01 | Low | 签名器对同 UID 调用者没有链/金额策略 | 接受（残余） |
| R-02 | Low | Python 内存清零只能尽力而为 | 接受（残余） |
| R-03 | Info | 明文助记词开发路径仍可泄漏到 shell 历史 | 接受（残余） |
| R-04 | Low | RPC 客户端跟随 HTTP 重定向 | 接受（残余） |
| R-05 | Info | `send` 不等待回执/不检查 status | 接受（残余） |
| R-06 | Low | `change-password` 先读头部再读正文（TOCTOU） | 接受（残余） |
| R-07 | Info | 密码策略只强制 8 字符 | 接受（残余） |

## 4. 详细发现

### F-01 接近无限的 ERC-20 授权绕过阻断（Medium，已修复）

- **位置**：`zwallet/preview.py:27`（`_NEAR_UNLIMITED`）、`zwallet/preview.py:89`（`decode_call`）
- **问题**：旧逻辑只有 `amount == 2^256-1` 才设置 `requires_ack`；`2^200 < amount < 2^256-1` 仅打印警告。`2^255` 对任何真实代币都等同无限额度，攻击者可用它绕过 `--allow-unlimited` 的显式确认。
- **影响**：用户可能在没有额外确认的情况下签出事实上的无限授权，spender 可转走该代币全部余额。
- **修复**：`amount >= 2^200` 一律 `requires_ack = True`，并区分“精确 2^256-1”和“接近上限”的文案。
- **回归**：`tests/test_tx.py::TestPreview::test_near_unlimited_approval_blocks`、`TestSendCli::test_unlimited_approval_requires_ack`。

### F-02 gas 估算低于下限时被静默抬高（Medium，已修复）

- **位置**：`zwallet/cli.py:599`（`--gas-limit` 校验）、`zwallet/cli.py:613`（估算校验）
- **问题**：旧逻辑在 `estimate < intrinsic_gas` 时打印警告，然后 `max(estimate*1.2, floor)`，等于把异常低的估算静默抬到 21,000。实测公共 RPC 对一笔转账返回过 **15,000**；在 Glamsterdam 上首次向新地址转 ETH 需要约 **204,600**（EIP-8037 state gas + 常规 gas），签出 21,000 的交易会必然 out-of-gas。
- **影响**：交易失败、浪费手续费；重复尝试会反复损失。
- **修复**：估算低于下限时直接拒绝签名，提示换 RPC 或 `--gas-limit`；手动 gas limit 也必须 ≥ intrinsic 下限。
- **回归**：`test_gas_estimate_below_intrinsic_is_rejected`、`test_manual_gas_limit_proceeds`、`test_manual_gas_limit_below_intrinsic_rejected`。
- **残余**：估算高于下限但仍低于实际（恶意/坏 RPC）无法完全排除；EIP-8037 的 state gas 还取决于收款账户状态。建议使用可信 RPC，并在广播后检查回执（见 R-05）。

### F-03 非 Linux 平台跳过 peer UID 校验（Medium，已修复）

- **位置**：`zwallet/signer.py:104`（`SignerServer.__init__`）、`zwallet/signer.py:277`（`_peer_allowed`）
- **问题**：旧逻辑在没有 `SO_PEERCRED` 的平台直接 `return True`，只依赖 socket 0600。若 socket 权限/ACL 配置不当，同机其他用户可能连接并请求签名。
- **影响**：本地其他用户可驱动签名器，签走资金。
- **修复**：启动时检查 `SO_PEERCRED`，不可用则拒绝启动；`_peer_allowed` 在异常时返回 `False`。
- **回归**：Linux 测试环境无法直接模拟缺失；代码路径审查 + 启动检查。
- **残余**：同 UID 恶意软件仍可连接签名器（R-01）。

### F-04 意外异常杀死签名器（Low，已修复）

- **位置**：`zwallet/signer.py:199-230`（`_handle_connection`）、`zwallet/signer.py:289`（`_safe_send`）
- **问题**：旧代码只捕获 `SignerError` 与 `KeyError/TypeError/ValueError`；其他异常会逃出 `serve_forever`，整个签名进程退出。
- **影响**：本地 DoS——签名器不可用，直到手动重启；无密钥泄漏。
- **修复**：兜底 `except Exception` 返回 `-32603 internal error`，只记录异常类型；发送失败不再抛 `OSError`，继续服务。
- **回归**：协议测试覆盖正常/错误请求；兜底路径用代码审查确认。

### F-05 RPC 响应无大小上限（Low，已修复）

- **位置**：`zwallet/rpc.py:17`、`62`、`68`
- **问题**：旧代码 `response.read()` 无上限；恶意 RPC 可返回超大 JSON 造成内存耗尽。
- **影响**：CLI DoS；不影响密钥。
- **修复**：最多读取 4 MiB + 1 字节，超出报 `RpcError`。
- **回归**：`tests/test_tx.py::TestRpc::test_response_size_limit`。

## 5. 残余风险

- **R-01 签名器策略**：同一 UID 的恶意软件仍可向签名器发送任意 `signTransaction`；签名器没有链 ID/金额上限。CLI 的预览和确认在主机被入侵时也不可信。**最终需要可信屏幕（硬件钱包）**。可选改进：`signer serve --chain-id ...` 白名单、单笔金额上限，但都不能替代设备端确认。
- **R-02 内存清零**：CPython 的 `bytes`/`str` 不可变，`wipe()` 只能覆盖 `bytearray`；异常、JSON 解码、日志可能产生副本。高价值密钥应使用外部签名器/内存安全实现。
- **R-03 明文助记词路径**：`--mnemonic` 会进入 shell 历史；`--mnemonic-file` 是明文文件。代码会警告，但不阻止。真实使用请用 vault/signer。
- **R-04 RPC 重定向**：`urllib` 默认跟随重定向，恶意端点可能把请求转到别的地址。建议只用 HTTPS 可信端点；后续可加同源重定向策略。
- **R-05 回执检查**：`send` 广播后不等待回执，也不检查 status。用户应自行在浏览器/`eth_getTransactionReceipt` 确认。
- **R-06 `change-password` TOCTOU**：先读 KDF 参数再解锁正文，两次读之间文件若被本地写者替换，可能用旧参数重加密另一份内容。需要本地写权限，风险低；后续可改为单次读取+解析。
- **R-07 密码策略**：CLI 只强制 8 字符，弱密码仍可能被离线爆破。建议 12+ 字符或 4–6 个随机单词。

## 6. 验证证据

- `scripts/verify.sh`：**92 项测试通过**、版本一致、仓库无 vault/seed/socket 残留。
- 与 `eth-account 0.14.0` 差分测试：8 个随机助记词 × 6 条派生路径；3 组 EIP-1559 交易；地址、消息签名、raw tx、tx hash **逐字节一致**，0 失败。
- 本地 Anvil（chainId 31337）真实广播：外部签名器签名、节点接受、回执 `status=1`、余额变化正确。
- Sepolia 真实广播：tx [`0xcd263d…6a5c`](https://sepolia.etherscan.io/tx/0xcd263da02aa60965333fdc15b504ea6d35c3a2dbc3437aa1a789c8a1b6dc6a5c)，block 12,282,849，status 1，gasUsed 204,600（Glamsterdam 首次向新地址转账，含 EIP-8037 state gas 与 EIP-7708 Transfer 日志），0.001 ETH 到账。

## 7. 复现

```bash
cd /path/to/zwallet
scripts/verify.sh
scripts/local_chain_demo.sh /path/to/anvil
# 可选：与 eth-account 对拍
python3 -m venv .venv
.venv/bin/pip install eth-account coincurve
.venv/bin/python scripts/crosscheck_eth_account.py
```

## 8. 结论

本轮自审确认并修复了 5 个问题，其中 3 个 Medium；剩余风险主要是“同 UID 恶意软件/主机被入侵”这一类，软件层无法单独解决，需要硬件签名器或可信屏幕。zwallet 仍定位为**小额热钱包/教学与作品集项目**，不建议存放大额资金。
