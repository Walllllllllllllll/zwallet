# zwallet 安全模型与部署指南

本文说明资产的边界、威胁模型、每项控制对应的代码位置，以及可操作的部署配方。README 讲"怎么用"，这里讲"为什么安全、边界在哪"。

## 1. 资产与不变量

唯一需要保护的资产是**助记词/私钥的明文**。设计不变量：

> 明文种子只允许存在于两个地方：离线备份，和解锁进程的内存。其他任何位置（磁盘、日志、终端回滚、剪贴板、网络、core dump、swap）都必须是密文或不存在。

由此推出三个信任边界：

| 边界 | 持有 | 信任级别 |
|---|---|---|
| vault 文件 | 加密的助记词 | 可被窃取，安全依赖密码 + Argon2id |
| signer 进程 | 解锁后的 seed | 只做签名；响应里不含私钥 |
| CLI / RPC / 网络 | 地址、交易、签名 | 不可信；RPC 数据必须校验 |

## 2. 威胁模型

| 威胁 | 手段 | 本实现的控制 | 残余风险 |
|---|---|---|---|
| 同机恶意软件 | 键盘记录、内存读取、截屏、剪贴板 | 外部签名器隔离密钥、缩短解锁窗口、禁 core dump | 同一 UID 的恶意软件可在签名瞬间窃取或替换请求；最终需硬件屏幕确认 |
| 磁盘/备份泄漏 | 偷走磁盘、云同步、备份盘 | Argon2id + AES-256-GCM、O_EXCL/600、FDE 建议 | 弱密码可离线爆破；FDE 缺失时文件仍可能被拷走 |
| 物理接触 | 偷走笔记本、冷启动 | 全盘加密、vault 加密、空闲锁定 | 解锁状态下被抢走无法防 |
| 钓鱼/恶意 dApp | 盲签、无限 approve、地址投毒 | 交易预览、calldata 解码、无限授权默认阻断、EIP-55 校验和、确认 | 无法解码的 calldata 仍需人工判断 |
| RPC 说谎/MITM | 假余额、假 nonce、假估算、审查 | chainId 钉死、gas 不低于 intrinsic 下限、最坏成本核对、广播后哈希核对 | 单个端点仍可延迟/审查交易；余额可能陈旧 |
| 供应链 | 恶意依赖、构建污染 | 最小依赖、requirements.lock 哈希锁定、libsecp256k1 底座 | 依赖本身漏洞；本项目未经审计 |
| 自伤 | 丢备份、忘密码、发错地址 | verify-backup 演练、EIP-55 拒绝错地址、dry-run、测试网先行 | 人为绕过警告（如 --yes）无法防 |

结论：**加密防"静态泄漏"，签名器隔离防"联网进程失陷"，硬件屏防"同机恶意软件"**。三者不能互相替代。

## 3. 密码学与实现证据

| 功能 | 实现 | 证据 |
|---|---|---|
| secp256k1 签名 | libsecp256k1（coincurve），RFC6979 | 与 eth-account 逐字节对拍 |
| Keccak-256 | 纯 Python，Ethereum 版 padding | 标准向量 + 分块边界 |
| BIP-39 / BIP-32 | 自写 | Trezor 官方向量 + 已知地址 |
| EIP-191 / EIP-1559 | 自写 | 签名向量 + raw/hash 对拍 |
| 静态加密 | Argon2id + AES-256-GCM（cryptography） | 错误密码/篡改/参数边界测试 |
| RLP | 自写 | 黄皮书向量 |

自写密码学适合教学与交叉验证；生产部署应保留 `scripts/crosscheck_eth_account.py` 作为持续对拍。

## 4. 边界细节

### 4.1 vault

- 头部记录 Argon2id 参数（默认 64 MiB / 3 轮 / 1 并行），旧 vault 可读。
- 密文、salt、nonce 任一被改都会导致 GCM 认证失败；错误密码与篡改统一报错。
- KDF 参数在调用 Argon2 **前**做范围检查（8–256 MiB、≤16 轮），恶意文件不能触发 OOM。
- `O_EXCL` 创建、权限 600、`fsync`；已存在绝不覆盖。
- `change-password`：保留原 KDF 参数，写同目录临时文件后 `os.replace` 原子替换；旧密码错误或写入失败时原 vault 不变。旧密码立即失效。
- 没有常驻解锁状态；一次命令一个解锁。

限制：CPython 的 `bytes`/`str` 不可变，无法保证清零。需要更强保证时使用外部签名器或内存安全实现。

### 4.2 外部签名器

`socket` 是 Unix domain socket，权限 0600；Linux 上每个连接检查 `SO_PEERCRED` 的 UID 必须等于进程 EUID。协议只提供：

```
ping  getAddress  signMessage  signTransaction  lock
```

- 响应只含地址、公钥、签名、raw tx/hash，**永不返回私钥**。
- 空闲 `--idle-timeout` 秒后清零 seed、关闭 socket 并退出。
- 单线程处理，请求上限 64 KiB；未知方法/坏参数返回错误。
- 签名器不需要任何 IP 网络；systemd 配方用 `RestrictAddressFamilies=AF_UNIX` 强制这一点。

限制：同一 UID 的恶意软件仍可向签名器发请求；CLI 的预览也可被同一恶意软件篡改。**最终确认必须发生在可信屏幕（硬件钱包）**。

### 4.3 CLI / RPC

- `--chain-id` 必须与 `eth_chainId` 一致，否则拒绝签名；chainId 在 type-2 签名载荷内。
- gas 估算不能低于 intrinsic gas（21,000 + calldata 字节费）；低于则**拒绝签名**（换 RPC 或 `--gas-limit`）。Glamsterdam（2026）后，首次向新地址转 ETH 还有 EIP-8037 state gas（实测 204,600 gas）与 EIP-7708 Transfer 日志；这些由 RPC 估算覆盖，不能把 21,000 当作总成本。
- 最坏成本 `value + gas × maxFee` 超过余额时拒绝广播（dry-run 只警告）。
- `approve(2^256-1)`、`setApprovalForAll(true)` 默认拒绝签名。
- 广播后核对 RPC 返回的 tx hash 与本地 `keccak256(raw)`。
- RPC 能看到你的地址；非本机明文 HTTP 会警告。

### 4.4 备份

- 助记词写纸/金属，离线、异地；BIP-39 passphrase 与助记词**分开**保存。
- `verify-backup` 定期演练：确认备份助记词与 vault 一致并派生同一地址。
- 完整恢复演练应在另一台设备/钱包上导入备份，核对地址，再转入小额测试。

## 5. 部署配方

### A. 小额热钱包

```bash
python3 -m zwallet init --vault wallet.json --backup seed.txt
python3 -m zwallet send --vault wallet.json --rpc ... --chain-id ... --to ... --value ... --dry-run
```

适合零花钱。不要放大额。

### B. 外部签名器（推荐）

签名器进程与联网 CLI 分离，key 只在签名器内存中。systemd 示例（system 级）：

```ini
[Unit]
Description=zwallet external signer
After=local-fs.target

[Service]
Type=simple
User=wallet
Group=wallet
RuntimeDirectory=zwallet
RuntimeDirectoryMode=0700
Environment=PYTHONPATH=/opt/zwallet
LoadCredentialEncrypted=zwallet-pass:/etc/zwallet/pass.cred
ExecStart=/usr/bin/bash -c 'cat "$CREDENTIALS_DIRECTORY/zwallet-pass" | /usr/bin/python3 -m zwallet signer serve --vault /var/lib/zwallet/wallet.json --socket %t/zwallet/signer.sock --idle-timeout 300 --password-stdin'
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=/var/lib/zwallet
RestrictAddressFamilies=AF_UNIX
LockPersonality=yes
UMask=0077
```

CLI（同一 `wallet` 用户）：

```bash
python3 -m zwallet send --signer-socket /run/zwallet/signer.sock --rpc ... \
  --chain-id ... --to ... --value 0.01 --dry-run
```

`LoadCredentialEncrypted` 让 systemd 负责解密，密码不落盘；签名进程没有任何 IP 网络能力。

### C. 用 TPM 绑定密码

```bash
# 需要 TPM2 与 systemd >= 250
printf '%s' 'your vault password' | \
  systemd-creds encrypt --with-key=tpm2 --name=zwallet-pass - /etc/zwallet/pass.cred
chown root:root /etc/zwallet/pass.cred && chmod 600 /etc/zwallet/pass.cred
```

配合上面的 `LoadCredentialEncrypted=` 使用。credential 与机器 TPM 绑定：换主板/清 TPM 后无法解密，**助记词备份仍是唯一恢复手段**。

### D. 气隙 / 硬件

签名器协议就是集成点：硬件/气隙端实现 `getAddress`、`signMessage`、`signTransaction` 三个方法即可；联网端通过本地 socket 或自建桥接（串口/二维码）调用。

- 不要把 Unix socket 通过 `socat TCP-LISTEN` 暴露到网络：那会绕过 peer UID 检查与 `RestrictAddressFamilies`。
- 跨机桥接应在可信端显示并确认交易摘要；本项目的 CLI 预览在主机被入侵时不可信。

### E. 备份与恢复演练

```bash
python3 -m zwallet verify-backup --vault wallet.json --backup seed.txt
```

建议每月跑一次；换设备时先用备份在离线环境恢复、核对地址，再动资金。

### F. 运维清单

- 全盘加密、锁屏、独立用户、及时更新；钱包目录不进云盘/备份/版本库。
- 剪贴板管理器会记录历史：密钥永不进剪贴板。
- 使用强密码/口令；KDF 只是把弱密码变慢，不是变强。
- 先 dry-run，再小额主网；确认 chainId、to、value、calldata。
- 怀疑密码泄漏：先用 `change-password` 轮换（地址不变）；怀疑助记词泄漏才新建钱包转移资产、销毁旧备份。

## 6. 已知限制

- 未经第三方审计；这是可运行的教学/自托管实现，不是商用审计产品。
- Python 热钱包无法保证内存清零；高价值密钥应使用外部签名器/硬件。
- 只支持 EIP-1559 普通交易；不支持合约部署、blob 交易、非空 access list。
- RPC 仍是单端点信任（除 chainId 外）；隐私上建议自建节点。
- 没有内置硬件钱包驱动；协议是接入点，不是认证实现。
- TPM/systemd 配方依赖发行版与硬件，未在本仓库的测试环境中验证。

## 7. 验证

自审报告（含 2026-12 的 5 项修复与残余风险）：[`docs/security/self-audit.md`](docs/security/self-audit.md)。

```bash
scripts/verify.sh          # 编译 + 92 项测试 + 版本一致性 + 仓库无明文密钥
.venv/bin/python scripts/crosscheck_eth_account.py   # 可选：与 eth-account 对拍
```
