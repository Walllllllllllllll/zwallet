# zwallet — 最小本地 EVM 钱包

助记词 → 派生 → 地址 → 消息签名 / EIP-1559 交易，全部自己实现、全程可控：

```
BIP-39 助记词 ──PBKDF2──> 64B seed ──BIP-32──> 私钥
私钥 ──secp256k1──> 公钥(64B) ──keccak256 后20字节──> 地址(EIP-55)
私钥 ──EIP-191──> 消息签名
私钥 ──EIP-1559(type 0x02) + RLP──> 原始交易 ──RPC──> 广播
私钥 ──仅存在于──> 外部签名器进程（Unix socket）──> 联网 CLI 只拿签名
```

当前状态：**P0（加密 vault）、P1（交易 + RPC）、P2（外部签名器 + 恢复演练）、P3（哈希锁定依赖 + 验证脚本 + 安全文档）已完成**。未做：硬件钱包驱动、GUI、第三方审计。运行时依赖 `coincurve`、`argon2-cffi`、`cryptography`；RLP、Keccak-256、BIP-39/32、交易签名、签名器协议都是仓库里的明确代码。

> ⚠️ 自托管热钱包，只适合小额。助记词只应存在于离线备份；大额请用硬件/气隙签名器。

## 快速开始

```bash
pip install coincurve argon2-cffi cryptography
# 或按锁定版本：
pip install --require-hashes -r requirements.lock

# 1) 创建加密 vault（必须选一种备份输出）
python3 -m zwallet init --vault wallet.json --backup seed.txt

# 2) 查余额（Sepolia 测试网示例）
python3 -m zwallet balance --vault wallet.json \
  --rpc https://ethereum-sepolia-rpc.publicnode.com

# 3) 先 dry-run：取 nonce/fee、预览、签名，但不广播
python3 -m zwallet send --vault wallet.json \
  --rpc https://ethereum-sepolia-rpc.publicnode.com \
  --chain-id 11155111 \
  --to 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 \
  --value 0.001 --dry-run

# 4) 广播：去掉 --dry-run；交互运行要求输入 yes，脚本用 --yes
python3 -m zwallet send --vault wallet.json \
  --rpc https://ethereum-sepolia-rpc.publicnode.com \
  --chain-id 11155111 --to 0x... --value 0.001 --yes

# 消息签名 / 恢复演练 / 单私钥第一课
python3 -m zwallet derive  --vault wallet.json
python3 -m zwallet sign    --vault wallet.json --message "hello"
python3 -m zwallet verify  --address 0x... --signature 0x... --message "hello"
python3 -m zwallet verify-backup --vault wallet.json --backup seed.txt
python3 -m zwallet change-password --vault wallet.json   # 换密码：地址/余额不变
python3 -m zwallet address --private-key 0x4c0883a6...362318
```

## 外部签名器（推荐用法）

让持有 key 的进程与联网进程分离：

```bash
# 终端 A：解锁一次，之后只接受本机 Unix socket 的签名请求；空闲 300s 自动锁定退出
python3 -m zwallet signer serve --vault wallet.json \
  --socket /run/user/$UID/zwallet-signer.sock --idle-timeout 300

# 终端 B：联网进程只拿地址/签名，不接触 seed
python3 -m zwallet derive --signer-socket /run/user/$UID/zwallet-signer.sock
python3 -m zwallet sign   --signer-socket /run/user/$UID/zwallet-signer.sock --message "hello"
python3 -m zwallet send   --signer-socket /run/user/$UID/zwallet-signer.sock \
  --rpc https://ethereum-sepolia-rpc.publicnode.com --chain-id 11155111 \
  --to 0x... --value 0.001 --dry-run
```

签名器协议：换行分隔 JSON，方法 `ping/getAddress/signMessage/signTransaction/lock`；响应只含地址、公钥、签名、raw tx/hash，**永不返回私钥**。socket 权限 0600，Linux 上校验 `SO_PEERCRED` 的 UID；空闲超时清零 seed 并退出。部署配方（systemd + `RestrictAddressFamilies=AF_UNIX` + TPM `systemd-creds`）见 [SECURITY.md](SECURITY.md)。

## 命令语义

| 命令 | 输入 | 输出 / 状态 |
|---|---|---|
| `init` | 新密码 + 备份方式 | 加密 vault（600）、一次性助记词输出、首个地址 |
| `balance` | vault 或公开地址 + RPC | chainId、地址、wei/ETH 余额 |
| `send` | vault 或 signer + RPC + 链 ID + 收款方/金额 | 预览 → 确认 → 签名 → 广播（或 `--dry-run`） |
| `signer serve` | vault + socket 路径 | 独立签名进程；空闲自动锁定退出 |
| `verify-backup` | vault + 备份助记词文件 | 恢复演练：比对助记词并派生地址；0 = 一致，1 = 不一致 |
| `change-password` | vault + 旧密码 + 新密码 | 同一助记词用新密码重加密；地址/余额不变，旧密码立即失效 |
| `derive` | vault / signer + 路径 | 地址、公钥；`--show-private` 仅 vault/mnemonic 可用 |
| `sign` | vault / signer + 路径 + 消息 | `0x` + 65 字节 `r‖s‖v`，v = 27/28 |
| `verify` | 地址 + 签名 + 消息 | 恢复签名者地址并比对；0 = 匹配，1 = 不匹配 |
| `address` | 32 字节私钥 | EIP-55 地址 |

`derive`/`sign`/`send` 的密钥来源三选一：`--vault`（推荐）、`--signer-socket`（最推荐）、`--mnemonic`/`--mnemonic-file`（仅测试/教学，会警告）。

退出码：0 成功；1 验签失败、备份不一致或用户取消发送；2 输入/KDF/RPC/拒绝签名等错误。

## 安全设计摘要

### Vault（P0）

- Argon2id（默认 64 MiB / 3 轮 / 1 并行）→ AES-256-GCM；参数写入版本化头部。
- 密文/salt/nonce 篡改 → 认证失败；错误密码与篡改统一报错。
- KDF 参数在调用 Argon2 前做范围检查（8–256 MiB、≤16 轮），防恶意文件 OOM。
- `O_EXCL` + 600 + `fsync`；已存在绝不覆盖；密码不保存。
- **密码轮换**：`change-password` 保留原 KDF 参数，写同目录临时文件后 `os.replace` 原子替换；旧密码错误或写入失败时原 vault 不变。旧密码立即失效，地址与余额不变。
- 每次命令重新解锁；进程退出即锁定；关闭 core dump、Linux `PR_SET_DUMPABLE=0`。

### 交易（P1）

- **chainId 钉死**：`--chain-id` 必须与 RPC 一致；type-2 把 chainId 写进签名载荷。
- **RPC 不可信**：余额/nonce/费用/估算都只当输入；最坏成本超余额则拒绝广播。
- **gas 下限**：估算 +20%；低于 intrinsic 下限（21,000 + calldata 字节费）**直接拒绝签名**，要求换 RPC 或 `--gas-limit`。Glamsterdam（2026）起，首次向新地址转 ETH 还会产生 EIP-8037 state gas（实测 204,600 gas）和 EIP-7708 Transfer 日志；这些由 RPC 估算覆盖，不能把 21,000 当总成本。
- **高风险授权阻断**：无限 `approve`、`setApprovalForAll(true)` 默认拒绝签名。
- **完整预览 + 确认**：chainId、from/to（EIP-55）、value、nonce、gas、费用、完整 calldata；广播前输入 `yes`，脚本用 `--yes`；广播后核对哈希。

### 外部签名器（P2）

- 联网 CLI 不接触 seed/私钥；签名器只返回地址与签名。
- Unix socket 0600 + peer UID 校验；空闲自动锁定；无 IP 网络需求。
- 同一 UID 的恶意软件仍可驱动签名器，最终确认应发生在可信屏幕（硬件）。

### 备份（P2）

- 助记词离线、异构介质、异地；BIP-39 passphrase 与助记词分开。
- `verify-backup` 定期演练；换设备前先离线恢复核对地址。

更完整的威胁模型、信任边界与 systemd/TPM 配方见 [SECURITY.md](SECURITY.md)。

## 安全自审与作品集

- 自审报告：[docs/security/self-audit.md](docs/security/self-audit.md)（**作者自审，非第三方审计**）。
- 提交包：[docs/bounty-kit.md](docs/bounty-kit.md)（平台、最小提交步骤、finding/grant 模板）。
- 本轮修复 5 项（3 Medium）：近似无限 approve 阻断、gas 低估拒绝签名、签名器非 Linux peer 校验、签名器异常兜底、RPC 响应上限。

## 推导链

| 步骤 | 输入 | 操作 | 规模 |
|---|---|---|---|
| 熵 | 操作系统 CSPRNG | `os.urandom(16)` | 128 bit |
| 助记词 | 熵 + 校验和 | SHA-256 取前 4 bit 拼在熵后，按 11 bit 查 2048 词表 | 12 词 |
| 种子 | 助记词 + 可选 passphrase | PBKDF2-HMAC-SHA512，2048 轮，64 字节 | 512 bit |
| 主密钥 | 种子 | HMAC-SHA512(key=`"Bitcoin seed"`) | 私钥 256 bit + 链码 256 bit |
| 子密钥 | 父私钥 + 链码 + 索引 | BIP-32 CKDpriv；硬化索引用 `0x00‖私钥‖索引`，普通索引用压缩公钥 | 每层一次 HMAC |
| 地址 | 私钥 | `secp256k1` 乘法 → 64B 公钥 → `keccak256` → 后 20 字节 → EIP-55 | 160 bit |
| 交易 | 字段 + 私钥 | `0x02‖RLP(字段)` 哈希 → RFC6979 签名 → `0x02‖RLP(字段‖yParity‖r‖s)` | 65 字节签名 |

默认路径 `m/44'/60'/0'/0/0`。`'` 表示硬化派生。

## 验证

```bash
scripts/verify.sh            # 编译 + 92 项测试 + 版本一致性 + 仓库无明文密钥
```

92 项测试覆盖：

- Keccak/RLP/BIP-39/BIP-32 标准向量；已知地址与 EIP-55/EIP-191 向量；
- vault 加解密、错误密码、篡改、KDF 边界、权限、拒绝覆盖；
- ETH/gwei 精确解析、地址校验和、calldata 解码与高风险授权标记；
- EIP-1559 签名向量（raw/hash 与 eth-account 逐字节一致）；
- RPC 客户端与 send 的 dry-run/广播/链 ID 不一致/余额不足/费用越界/近似无限授权阻断/gas 低估拒绝/手动 gas 下限/响应大小上限；
- 外部签名器协议、peer 校验路径、自动锁定、socket 占用拒绝、CLI 全链路；
- `verify-backup` 恢复演练（一致、篡改、错误密码）；
- `change-password`（旧密码失效、新密码可用、错误旧密码不改文件、短/空新密码拒绝）。

开发时另做过独立交叉验证（不在测试依赖里）：`eth-account 0.14.0` 对 8 个随机助记词 × 6 条路径比较地址/签名/恢复，并对 3 组 EIP-1559 交易比较 raw bytes 与 hash，**全部逐字节一致**。复现：

```bash
python3 -m venv .venv
.venv/bin/pip install eth-account coincurve
.venv/bin/python scripts/crosscheck_eth_account.py
```

真实 Sepolia 只读实测（余额会变化）：

```
$ python3 -m zwallet balance --address 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 \
    --rpc https://ethereum-sepolia-rpc.publicnode.com
chain:   11155111
address: 0x9858EfFD232B4033E47d90003D41EC34EcaEda94
balance: 0.000000068347972296 ETH (68347972296 wei)
```

外部签名器 + 真实 RPC 的 dry-run 也验证过（取 nonce/base fee、签名、预览、不广播）。**已在 Sepolia 完成真实广播**（2026-12-06）：tx `0xcd263da02aa60965333fdc15b504ea6d35c3a2dbc3437aa1a789c8a1b6dc6a5c`，block 12282849，status 1，gasUsed 204,600（Glamsterdam 首次向新地址转账，含 EIP-8037 state gas 与 EIP-7708 Transfer 日志），0.001 ETH 到账；两个独立 RPC 核对一致。广播路径另有本地 stub 与本地 Anvil 真链测试。

## 边界与下一步

- 只支持 EIP-1559 普通交易：不支持合约部署、blob 交易、非空 access list。
- RPC 仍是单端点信任（除 chainId 外）；隐私上建议自建节点。
- Python 热钱包无法保证内存清零；高价值资产应走外部签名器/硬件。
- 尚无硬件钱包驱动：签名器协议是接入点；可信屏幕确认仍需设备端实现。
- TPM/systemd 配方见 SECURITY.md，依赖发行版与硬件，未在本环境验证。
- 未审计。

只记三条：**大额不进热钱包；明文种子永不上网/云/剪贴板/历史；签名前能看懂在签什么。**

## 安全审查 / Security reviews

可接聚焦的 EVM 钱包安全审查：密钥派生与 vault、签名/交易构造、授权预览、RPC 与外部签名器边界。交付可复现的 finding、复现步骤和修复建议；不做“零漏洞”承诺，也不替代正式第三方审计。

- 作品集与报价：https://walllllllllllllll.github.io/zwallet/
- 公开 42 项 checklist：https://walllllllllllllll.github.io/zwallet/checklist.html
- 询价：https://github.com/Walllllllllllllll/zwallet/issues/new?title=Wallet%20security%20review%20inquiry

## 文件结构

```
zwallet/
  keccak.py        纯 Python Keccak-256（Ethereum 版 padding）
  bip39.py         熵↔助记词、校验和、PBKDF2 种子
  bip32.py         CKDpriv 派生、路径解析
  ethereum.py      地址、EIP-55、EIP-191 签名/恢复
  rlp.py           最小 RLP 编码
  tx.py            EIP-1559 交易结构、签名、交易哈希、intrinsic gas
  units.py         ETH/gwei 精确解析与格式化
  preview.py       calldata 解码与高风险授权标记
  rpc.py           JSON-RPC 客户端（stdlib）
  vault.py         Argon2id + AES-256-GCM 加密 vault
  signer.py        外部签名器服务/客户端（Unix socket + 自动锁定）
  securemem.py     进程加固与内存清零
  cli.py           init/balance/send/signer/verify-backup/change-password/derive/sign/verify/address
  wordlist/english.txt   2048 词（sha256 2f5eed53…）
tests/
  test_wallet.py   密码学与推导链回归
  test_vault.py    vault 格式、篡改、恢复演练、CLI 流程
  test_tx.py       RLP/单位/预览/交易签名/RPC/CLI send
  test_signer.py   签名器协议、自动锁定、CLI 集成
scripts/
  verify.sh                 编译 + 测试 + 版本/密钥残留检查
  local_chain_demo.sh       本地 Anvil 真链广播演示（需 Foundry）
  crosscheck_eth_account.py 可选：与 eth-account 对拍
docs/
  security/self-audit.md    自审报告（范围/方法/findings/修复/残余风险）
  security/SHA256SUMS       审计快照哈希
  bounty-kit.md             bounty/grant 平台、最小步骤与模板
requirements.in / requirements.lock   依赖声明与哈希锁定
SECURITY.md        威胁模型、信任边界、systemd/TPM/气隙配方
```
