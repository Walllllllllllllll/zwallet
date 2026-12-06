"""Command line interface.

    python -m zwallet init    --vault wallet.json --backup seed.txt
    python -m zwallet balance --vault wallet.json --rpc https://...
    python -m zwallet send    --vault wallet.json --rpc https://... \
                              --chain-id 11155111 --to 0x... --value 0.01 --dry-run

    python -m zwallet derive  --vault wallet.json
    python -m zwallet sign    --vault wallet.json --message "hello"
    python -m zwallet verify  --address 0x... --signature 0x... --message "hello"
    python -m zwallet address --private-key 0x...

The vault commands prompt for a password (or read one line from stdin with
``--password-stdin``). There is deliberately no resident "unlocked" daemon:
the key lives in this process only, for the duration of one command.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import urllib.parse
from pathlib import Path

from . import __version__
from .bip39 import generate_mnemonic, mnemonic_to_seed, validate_mnemonic
from .bip32 import derive_path
from .ethereum import (
    normalize_address,
    private_key_to_address,
    public_key_bytes,
    recover_address,
    sign_message,
    verify_message,
)
from .preview import CallPreview, decode_call
from .rpc import Rpc, RpcError
from .securemem import harden_process
from .signer import SignerClient, SignerError, SignerServer
from .tx import Tx1559, intrinsic_gas, sign_transaction
from .units import format_ether, format_gwei, parse_ether, parse_gwei
from .vault import VaultError, VaultExists, change_password, create_vault, unlock_vault

DEFAULT_PATH = "m/44'/60'/0'/0/0"
_STRENGTH_BY_WORDS = {12: 128, 24: 256}
_MIN_PASSWORD_CHARS = 8
_RECOMMENDED_PASSWORD_CHARS = 12
_DEFAULT_PRIORITY_FEE = 1_000_000_000  # 1 gwei fallback when RPC can't suggest


class CliError(Exception):
    """Input/usage error; reported without a traceback, exit code 2."""


def _add_unlock_source(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--vault", type=Path, metavar="PATH", help="加密 vault 文件（推荐）")
    group.add_argument(
        "--mnemonic", metavar="WORDS", help="明文助记词（仅测试/教学，会留在 shell 历史）"
    )
    group.add_argument(
        "--mnemonic-file", type=Path, metavar="PATH", help="明文助记词文件（仅测试/教学）"
    )
    group.add_argument(
        "--signer-socket",
        type=Path,
        metavar="PATH",
        help="外部签名器 Unix socket（联网进程不接触私钥）",
    )
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="从标准输入读取一行 vault 密码（脚本/测试用；交互运行会隐藏回显）",
    )
    parser.add_argument(
        "--passphrase", default="", help="BIP-39 passphrase（不存入 vault，需每次提供）"
    )


def _add_message_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--message", metavar="TEXT", help="要签名的文本（UTF-8）")
    group.add_argument(
        "--message-file", type=Path, metavar="PATH", help="从文件读取要签名的字节"
    )


def _add_rpc_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rpc", required=True, metavar="URL", help="JSON-RPC 端点（测试网优先；RPC 不可信）"
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="RPC 超时秒数（默认 10）")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zwallet",
        description="最小离线 EVM 钱包：加密 vault -> 地址 / 签名 / EIP-1559 交易。",
        epilog="安全提示：大额资产不要放在热钱包；助记词只应存在于离线备份。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="创建加密 vault，并输出一次性助记词备份")
    init.add_argument("--vault", type=Path, required=True, metavar="PATH", help="新建 vault 文件")
    init.add_argument("--words", type=int, choices=(12, 24), default=12)
    init.add_argument("--passphrase", default="", help="BIP-39 passphrase（不存入 vault）")
    backup = init.add_mutually_exclusive_group(required=True)
    backup.add_argument(
        "--backup",
        type=Path,
        metavar="PATH",
        help="把助记词写入新文件（600 权限），抄写后删除",
    )
    backup.add_argument(
        "--show-mnemonic",
        action="store_true",
        help="在终端显示一次助记词（仅限离线可信环境）",
    )
    init.add_argument(
        "--password-stdin", action="store_true", help="从标准输入读取一行密码（测试/脚本用）"
    )
    init.set_defaults(func=_cmd_init)

    derive = sub.add_parser("derive", help="从 vault 派生地址")
    _add_unlock_source(derive)
    derive.add_argument("--path", default=DEFAULT_PATH, help=f"派生路径（默认 {DEFAULT_PATH}）")
    derive.add_argument("--show-private", action="store_true", help="同时打印私钥（危险）")
    derive.set_defaults(func=_cmd_derive)

    sign = sub.add_parser("sign", help="用 vault 中的密钥签名消息（EIP-191）")
    _add_unlock_source(sign)
    sign.add_argument("--path", default=DEFAULT_PATH, help=f"派生路径（默认 {DEFAULT_PATH}）")
    _add_message_args(sign)
    sign.set_defaults(func=_cmd_sign)

    verify = sub.add_parser("verify", help="用地址验证签名（只需要公开信息）")
    verify.add_argument("--address", required=True, metavar="0x...")
    verify.add_argument("--signature", required=True, metavar="0x...")
    _add_message_args(verify)
    verify.set_defaults(func=_cmd_verify)

    balance = sub.add_parser("balance", help="查询地址余额（只读）")
    source = balance.add_mutually_exclusive_group(required=True)
    source.add_argument("--vault", type=Path, metavar="PATH", help="从 vault 派生地址")
    source.add_argument("--address", metavar="0x...", help="直接查询公开地址")
    balance.add_argument("--password-stdin", action="store_true")
    balance.add_argument("--passphrase", default="")
    balance.add_argument("--path", default=DEFAULT_PATH)
    _add_rpc_args(balance)
    balance.set_defaults(func=_cmd_balance)

    send = sub.add_parser("send", help="构造、签名并广播 EIP-1559 交易")
    _add_unlock_source(send)
    send.add_argument("--path", default=DEFAULT_PATH, help=f"派生路径（默认 {DEFAULT_PATH}）")
    _add_rpc_args(send)
    send.add_argument(
        "--chain-id",
        type=int,
        required=True,
        help="必须与 RPC 返回的 chainId 一致，否则拒绝签名（防跨链重放）",
    )
    send.add_argument("--to", required=True, metavar="0x...")
    send.add_argument("--value", default="0", metavar="ETH", help="转账金额，单位 ETH（默认 0）")
    send.add_argument("--data", default="", metavar="0x...", help="calldata（默认空）")
    send.add_argument("--gas-limit", type=int, metavar="N", help="手动 gas limit（默认估算 +20%）")
    send.add_argument("--max-fee-gwei", metavar="GWEI", help="手动 maxFeePerGas（gwei）")
    send.add_argument(
        "--priority-fee-gwei", metavar="GWEI", help="手动 maxPriorityFeePerGas（gwei）"
    )
    send.add_argument("--nonce", type=int, metavar="N", help="手动 nonce（默认 pending 计数）")
    send.add_argument("--dry-run", action="store_true", help="签名并打印原始交易，但不广播")
    send.add_argument("--yes", action="store_true", help="跳过交互确认（脚本用）")
    send.add_argument(
        "--allow-unlimited",
        action="store_true",
        help="允许无限 approve / 全量 NFT 授权（高风险，默认拒绝）",
    )
    send.set_defaults(func=_cmd_send)

    signer = sub.add_parser("signer", help="外部签名器（独立进程，联网端不接触私钥）")
    signer_sub = signer.add_subparsers(dest="signer_command", required=True)
    serve = signer_sub.add_parser("serve", help="解锁 vault 并通过 Unix socket 提供签名")
    serve.add_argument("--vault", type=Path, required=True, metavar="PATH")
    serve.add_argument("--socket", type=Path, required=True, metavar="PATH")
    serve.add_argument(
        "--idle-timeout",
        type=float,
        default=300.0,
        metavar="SECONDS",
        help="空闲多少秒后自动锁定并退出（默认 300）",
    )
    serve.add_argument("--passphrase", default="", help="BIP-39 passphrase（可选）")
    serve.add_argument("--password-stdin", action="store_true")
    serve.set_defaults(func=_cmd_signer_serve)

    backup_cmd = sub.add_parser("verify-backup", help="恢复演练：核对备份助记词与 vault")
    backup_cmd.add_argument("--vault", type=Path, required=True, metavar="PATH")
    backup_cmd.add_argument("--backup", type=Path, required=True, metavar="PATH")
    backup_cmd.add_argument("--password-stdin", action="store_true")
    backup_cmd.add_argument("--passphrase", default="")
    backup_cmd.add_argument("--path", default=DEFAULT_PATH)
    backup_cmd.set_defaults(func=_cmd_verify_backup)

    change = sub.add_parser("change-password", help="用新密码重新加密 vault（地址与余额不变）")
    change.add_argument("--vault", type=Path, required=True, metavar="PATH")
    change.add_argument(
        "--password-stdin",
        action="store_true",
        help="从标准输入读两行：旧密码、新密码（脚本用）",
    )
    change.set_defaults(func=_cmd_change_password)

    address = sub.add_parser("address", help="由私钥计算地址（单私钥第一课）")
    address.add_argument("--private-key", required=True, metavar="0x...")
    address.add_argument("--show-public", action="store_true")
    address.set_defaults(func=_cmd_address)

    return parser


def _read_password(args: argparse.Namespace, *, confirm: bool) -> str:
    if args.password_stdin:
        line = sys.stdin.readline()
        if not line:
            raise CliError("--password-stdin 需要从标准输入读取一行密码")
        password = line.rstrip("\r\n")
        if not password:
            raise CliError("密码不能为空")
        return password

    if not sys.stdin.isatty():
        raise CliError("标准输入不是终端：请交互运行，或使用 --password-stdin")
    try:
        password = getpass.getpass("Vault password: ")
        repeat = getpass.getpass("Repeat password: ") if confirm else ""
    except EOFError as exc:
        raise CliError("未读取到密码") from exc
    if not password:
        raise CliError("密码不能为空")
    if confirm and password != repeat:
        raise CliError("两次输入的密码不一致")
    return password


def _check_new_password(password: str) -> None:
    if len(password) < _MIN_PASSWORD_CHARS:
        raise CliError(f"密码太短：至少 {_MIN_PASSWORD_CHARS} 个字符（建议 12 个以上或一句口令）")
    if len(password) < _RECOMMENDED_PASSWORD_CHARS:
        print(
            f"警告：密码只有 {len(password)} 个字符，建议至少 {_RECOMMENDED_PASSWORD_CHARS} 个。",
            file=sys.stderr,
        )


def _load_plaintext_mnemonic(args: argparse.Namespace) -> str:
    if args.mnemonic_file is not None:
        try:
            text = args.mnemonic_file.read_text(encoding="utf-8")
        except OSError as exc:
            raise CliError(f"无法读取助记词文件：{exc}") from exc
    else:
        text = args.mnemonic

    mnemonic = " ".join(text.split())
    if not validate_mnemonic(mnemonic):
        raise CliError("助记词无效：有词不在 BIP-39 表里，或校验和不对")
    print(
        "警告：明文助记词只用于测试/教学；真实使用请用加密 vault。",
        file=sys.stderr,
    )
    return mnemonic


def _seed_from_args(args: argparse.Namespace) -> bytes:
    if args.vault is not None:
        password = _read_password(args, confirm=False)
        try:
            mnemonic = unlock_vault(args.vault, password)
        except VaultError as exc:
            raise CliError(str(exc)) from exc
        if not validate_mnemonic(mnemonic):
            raise CliError("vault 中的助记词无效（BIP-39 词表或校验和不匹配）")
    else:
        mnemonic = _load_plaintext_mnemonic(args)
    return mnemonic_to_seed(mnemonic, args.passphrase)


def _write_secret_file(path: Path, data: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise CliError(f"文件已存在，不会覆盖：{path}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def _parse_private_key(text: str) -> bytes:
    cleaned = text.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    try:
        secret = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise CliError("私钥必须是 32 字节十六进制") from exc
    if len(secret) != 32:
        raise CliError("私钥必须是 32 字节十六进制")
    try:
        public_key_bytes(secret)
    except ValueError as exc:
        raise CliError(f"私钥不在有效范围内：{exc}") from exc
    return secret


def _open_rpc(url: str, timeout: float) -> Rpc:
    if timeout <= 0:
        raise CliError("--timeout 必须大于 0")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise CliError("--rpc 必须是 http(s):// 开头的 URL")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        print("警告：RPC 使用明文 HTTP，中间人可以看到你的地址与交易。", file=sys.stderr)
    try:
        return Rpc(url, timeout=timeout)
    except ValueError as exc:
        raise CliError(str(exc)) from exc


def _parse_hex_data(text: str) -> bytes:
    cleaned = text.strip()
    if cleaned in ("", "0x", "0X"):
        return b""
    if not cleaned.startswith(("0x", "0X")):
        raise CliError("--data 必须以 0x 开头")
    try:
        return bytes.fromhex(cleaned[2:])
    except ValueError as exc:
        raise CliError("--data 不是有效的十六进制（长度必须为偶数）") from exc


def _print_tx_preview(
    chain_id: int,
    sender: str,
    to: str,
    value: int,
    nonce: int,
    gas: int,
    priority: int,
    max_fee: int,
    data: bytes,
    call: CallPreview,
) -> None:
    print()
    print(f"chain:    {chain_id}")
    print(f"from:     {sender}")
    print(f"to:       {to}")
    print(f"value:    {format_ether(value)} ETH ({value} wei)")
    print(f"nonce:    {nonce}")
    print(f"gas:      {gas}")
    print(f"max fee:  {format_gwei(max_fee)} gwei")
    print(f"priority: {format_gwei(priority)} gwei")
    print(f"最坏 gas 成本: {format_ether(gas * max_fee)} ETH")
    if data:
        print(f"data:     0x{data.hex()}（{len(data)} 字节）")
    else:
        print("data:     无（纯转账）")
    print(f"解析:     {call.summary}")
    for warning in call.warnings:
        print(f"警告：{warning}")
    print()


def _cmd_init(args: argparse.Namespace) -> int:
    if args.vault.exists():
        raise CliError(f"vault 已存在，不会覆盖：{args.vault}")
    if args.backup is not None and args.backup.exists():
        raise CliError(f"备份文件已存在，不会覆盖：{args.backup}")

    password = _read_password(args, confirm=not args.password_stdin)
    _check_new_password(password)
    if args.passphrase:
        print(
            "警告：BIP-39 passphrase 不存入 vault；之后每次 derive/sign 都要提供相同值。",
            file=sys.stderr,
        )

    mnemonic = generate_mnemonic(_STRENGTH_BY_WORDS[args.words])
    try:
        create_vault(args.vault, mnemonic, password)
    except VaultExists as exc:
        raise CliError(str(exc)) from exc

    try:
        if args.backup is not None:
            _write_secret_file(args.backup, (mnemonic + "\n").encode("utf-8"))
    except BaseException:
        # Never leave a vault behind without the backup the user asked for.
        args.vault.unlink(missing_ok=True)
        raise

    seed = mnemonic_to_seed(mnemonic, args.passphrase)
    secret, _ = derive_path(seed, DEFAULT_PATH)
    print(f"vault:   {args.vault}")
    print(f"address: {private_key_to_address(secret)}")

    if args.backup is not None:
        print(f"助记词已写入 {args.backup}（权限 600）；抄到离线介质后用 shred 删除该文件。")
    if args.show_mnemonic:
        print()
        print(mnemonic)
        print("\n警告：助记词已进入终端回滚。仅限离线可信环境。", file=sys.stderr)

    print("\n提示：vault 密码不会被保存；忘记密码只能靠助记词恢复。", file=sys.stderr)
    return 0


def _cmd_derive(args: argparse.Namespace) -> int:
    if args.signer_socket is not None:
        if args.show_private:
            raise CliError("外部签名器不会导出私钥")
        try:
            info = SignerClient(args.signer_socket).get_address(args.path)
        except SignerError as exc:
            raise CliError(str(exc)) from exc
        print(f"path:    {args.path}")
        print(f"address: {info['address']}")
        print(f"public:  {info['publicKey']}")
        return 0

    seed = _seed_from_args(args)
    secret, _ = derive_path(seed, args.path)
    print(f"path:    {args.path}")
    print(f"address: {private_key_to_address(secret)}")
    print(f"public:  0x{public_key_bytes(secret).hex()}")
    if args.show_private:
        print(f"private: 0x{secret.hex()}")
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    if args.message_file is not None:
        try:
            message = args.message_file.read_bytes()
        except OSError as exc:
            raise CliError(f"无法读取消息文件：{exc}") from exc
    else:
        message = args.message.encode("utf-8")

    if args.signer_socket is not None:
        try:
            info = SignerClient(args.signer_socket).sign_message(args.path, message)
        except SignerError as exc:
            raise CliError(str(exc)) from exc
        print(f"address:   {info['address']}")
        print(f"signature: {info['signature']}")
        return 0

    seed = _seed_from_args(args)
    secret, _ = derive_path(seed, args.path)
    print(f"address:   {private_key_to_address(secret)}")
    print(f"signature: {sign_message(secret, message)}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.message_file is not None:
        try:
            message = args.message_file.read_bytes()
        except OSError as exc:
            raise CliError(f"无法读取消息文件：{exc}") from exc
    else:
        message = args.message.encode("utf-8")

    try:
        recovered = recover_address(args.signature, message)
    except ValueError as exc:
        print(f"FAIL 无效签名：{exc}", file=sys.stderr)
        return 1

    if recovered.lower() == args.address.strip().lower():
        print(f"OK   签名有效，签名者地址：{recovered}")
        return 0

    print(f"FAIL 恢复出的地址是 {recovered}", file=sys.stderr)
    print(f"     与声称的 {args.address} 不一致", file=sys.stderr)
    return 1


def _cmd_balance(args: argparse.Namespace) -> int:
    if args.vault is not None:
        seed = _seed_from_args(args)
        secret, _ = derive_path(seed, args.path)
        address = private_key_to_address(secret)
    else:
        try:
            address = normalize_address(args.address)
        except ValueError as exc:
            raise CliError(str(exc)) from exc

    rpc = _open_rpc(args.rpc, args.timeout)
    try:
        chain_id = rpc.get_chain_id()
        balance = rpc.get_balance(address)
    except RpcError as exc:
        raise CliError(str(exc)) from exc

    print(f"chain:   {chain_id}")
    print(f"address: {address}")
    print(f"balance: {format_ether(balance)} ETH ({balance} wei)")
    return 0


def _cmd_send(args: argparse.Namespace) -> int:
    if args.chain_id <= 0:
        raise CliError("--chain-id 必须是正整数")
    if args.nonce is not None and args.nonce < 0:
        raise CliError("--nonce 不能为负")
    if args.gas_limit is not None and args.gas_limit <= 0:
        raise CliError("--gas-limit 必须大于 0")

    signer_client = (
        SignerClient(args.signer_socket) if args.signer_socket is not None else None
    )
    secret = None
    if signer_client is not None:
        try:
            info = signer_client.get_address(args.path)
        except SignerError as exc:
            raise CliError(str(exc)) from exc
        try:
            sender = normalize_address(str(info.get("address", "")))
        except ValueError as exc:
            raise CliError(f"signer 返回的地址无效：{exc}") from exc
    else:
        seed = _seed_from_args(args)
        secret, _ = derive_path(seed, args.path)
        sender = private_key_to_address(secret)

    try:
        to_address = normalize_address(args.to)
        value = parse_ether(args.value)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    data = _parse_hex_data(args.data)

    rpc = _open_rpc(args.rpc, args.timeout)
    try:
        chain_id = rpc.get_chain_id()
        if chain_id != args.chain_id:
            raise CliError(
                f"RPC 返回 chainId={chain_id}，与 --chain-id={args.chain_id} 不一致；拒绝签名"
            )
        balance = rpc.get_balance(sender)
        nonce = (
            args.nonce if args.nonce is not None else rpc.get_transaction_count(sender)
        )
        base_fee = rpc.get_base_fee_per_gas()

        if args.priority_fee_gwei is not None:
            priority = parse_gwei(args.priority_fee_gwei)
        else:
            try:
                priority = rpc.get_max_priority_fee_per_gas()
            except RpcError:
                priority = _DEFAULT_PRIORITY_FEE
                print(
                    "警告：RPC 不支持 eth_maxPriorityFeePerGas，使用 1 gwei 默认值。",
                    file=sys.stderr,
                )

        max_fee = (
            parse_gwei(args.max_fee_gwei)
            if args.max_fee_gwei is not None
            else base_fee * 2 + priority
        )
        if max_fee < base_fee:
            raise CliError(
                f"max fee {format_gwei(max_fee)} gwei 低于 base fee "
                f"{format_gwei(base_fee)} gwei，交易会被拒绝"
            )

        if args.gas_limit is not None:
            gas = args.gas_limit
            floor = intrinsic_gas(data)
            if gas < floor:
                raise CliError(
                    f"--gas-limit {gas} 低于 intrinsic gas 下限 {floor}"
                )
        else:
            estimate = rpc.estimate_gas(
                {
                    "from": sender,
                    "to": to_address,
                    "value": hex(value),
                    "data": "0x" + data.hex(),
                }
            )
            floor = intrinsic_gas(data)
            if estimate < floor:
                raise CliError(
                    f"RPC gas 估算 {estimate} 低于理论下限 {floor}；拒绝签名。"
                    "请换一个 RPC，或用 --gas-limit 手动指定。"
                )
            gas = estimate * 12 // 10  # 20% buffer
            if gas <= 0:
                raise CliError("gas 估算结果无效")
    except RpcError as exc:
        raise CliError(str(exc)) from exc

    worst_case_cost = value + gas * max_fee
    if worst_case_cost > balance:
        message = (
            f"余额不足：最坏情况需要 {format_ether(worst_case_cost)} ETH（含 gas），"
            f"当前余额 {format_ether(balance)} ETH"
        )
        if args.dry_run:
            print(f"警告：{message}（dry-run 继续）", file=sys.stderr)
        else:
            raise CliError(message)

    tx = Tx1559(
        chain_id=chain_id,
        nonce=nonce,
        max_priority_fee_per_gas=priority,
        max_fee_per_gas=max_fee,
        gas=gas,
        to=bytes.fromhex(to_address[2:]),
        value=value,
        data=data,
    )
    call = decode_call(data)
    _print_tx_preview(
        chain_id, sender, to_address, value, nonce, gas, priority, max_fee, data, call
    )

    if call.requires_ack and not args.allow_unlimited:
        raise CliError(
            "交易包含高风险授权（无限 approve 或全量 NFT 授权），已拒绝签名；"
            "确认理解风险后加 --allow-unlimited"
        )

    if not args.dry_run and not args.yes:
        if not sys.stdin.isatty() or args.password_stdin:
            raise CliError("非交互环境请加 --yes 才能广播；dry-run 不需要确认")
        try:
            answer = input("确认发送？输入 yes 继续：").strip().lower()
        except EOFError as exc:
            raise CliError("未读取到确认输入；脚本请加 --yes") from exc
        if answer != "yes":
            print("已取消，未签名。", file=sys.stderr)
            return 1

    if signer_client is not None:
        try:
            result = signer_client.sign_transaction(args.path, tx)
        except SignerError as exc:
            raise CliError(str(exc)) from exc
        if str(result.get("address", "")).lower() != sender.lower():
            raise CliError("signer 返回的地址与预览不一致，拒绝广播")
        raw_hex = result.get("raw")
        hash_hex = result.get("hash")
        if not isinstance(raw_hex, str) or not isinstance(hash_hex, str):
            raise CliError("signer 返回的签名数据无效")
        try:
            signed_raw = bytes.fromhex(raw_hex.removeprefix("0x"))
            signed_hash = bytes.fromhex(hash_hex.removeprefix("0x"))
        except ValueError as exc:
            raise CliError("signer 返回的签名数据无效") from exc
    else:
        signed = sign_transaction(tx, secret)
        signed_raw, signed_hash = signed.raw, signed.hash

    print(f"tx hash: 0x{signed_hash.hex()}")
    if args.dry_run:
        print(f"raw tx:  0x{signed_raw.hex()}")
        print("dry-run：已签名，但未广播。")
        return 0

    try:
        returned = rpc.send_raw_transaction(signed_raw)
    except RpcError as exc:
        raise CliError(str(exc)) from exc
    print(f"广播返回: {returned}")
    if returned.lower() != "0x" + signed_hash.hex():
        print("警告：RPC 返回的交易哈希与本地计算不一致。", file=sys.stderr)
    return 0


def _cmd_signer_serve(args: argparse.Namespace) -> int:
    if args.idle_timeout <= 0:
        raise CliError("--idle-timeout 必须大于 0")
    password = _read_password(args, confirm=False)
    try:
        server = SignerServer(
            args.vault,
            password,
            args.socket,
            passphrase=args.passphrase,
            idle_timeout=args.idle_timeout,
        )
    except (SignerError, VaultError, ValueError) as exc:
        raise CliError(str(exc)) from exc
    try:
        server.serve_forever()
    except SignerError as exc:
        raise CliError(str(exc)) from exc
    except KeyboardInterrupt:
        return 130
    return 0


def _cmd_verify_backup(args: argparse.Namespace) -> int:
    password = _read_password(args, confirm=False)
    try:
        vault_mnemonic = unlock_vault(args.vault, password)
    except VaultError as exc:
        raise CliError(str(exc)) from exc

    try:
        text = args.backup.read_text(encoding="utf-8")
    except OSError as exc:
        raise CliError(f"无法读取备份文件：{exc}") from exc
    backup_mnemonic = " ".join(text.split())
    if not validate_mnemonic(backup_mnemonic):
        print("FAIL 备份文件不是有效的 BIP-39 助记词", file=sys.stderr)
        return 1
    if backup_mnemonic != " ".join(vault_mnemonic.split()):
        print("FAIL 备份助记词与 vault 不一致", file=sys.stderr)
        return 1

    seed = mnemonic_to_seed(backup_mnemonic, args.passphrase)
    secret, _ = derive_path(seed, args.path)
    print(
        f"OK 备份有效：助记词与 vault 一致；"
        f"{args.path} = {private_key_to_address(secret)}"
    )
    return 0


def _read_rekey_passwords(args: argparse.Namespace) -> tuple[str, str]:
    if args.password_stdin:
        lines = []
        for _ in range(2):
            line = sys.stdin.readline()
            if not line:
                raise CliError("--password-stdin 需要两行：旧密码、新密码")
            lines.append(line.rstrip("\r\n"))
        old, new = lines
        if not old or not new:
            raise CliError("密码不能为空")
        return old, new

    if not sys.stdin.isatty():
        raise CliError("标准输入不是终端：请用 --password-stdin（两行：旧密码、新密码）")
    try:
        old = getpass.getpass("Old vault password: ")
        new = getpass.getpass("New vault password: ")
        repeat = getpass.getpass("Repeat new password: ")
    except EOFError as exc:
        raise CliError("未读取到密码") from exc
    if not old or not new:
        raise CliError("密码不能为空")
    if new != repeat:
        raise CliError("两次输入的新密码不一致")
    return old, new


def _cmd_change_password(args: argparse.Namespace) -> int:
    if not args.vault.exists():
        raise CliError(f"vault 不存在：{args.vault}")
    old, new = _read_rekey_passwords(args)
    _check_new_password(new)
    try:
        change_password(args.vault, old, new)
    except (VaultError, ValueError) as exc:
        raise CliError(str(exc)) from exc

    # Self-check: the new vault must open with the new password.
    try:
        mnemonic = unlock_vault(args.vault, new)
    except VaultError as exc:
        raise CliError(f"新密码校验失败：{exc}") from exc
    if not validate_mnemonic(mnemonic):
        raise CliError("vault 内容异常（助记词无效）")

    print(f"OK 密码已更新：{args.vault}")
    print("旧密码已失效；地址与余额不变。")
    return 0


def _cmd_address(args: argparse.Namespace) -> int:
    secret = _parse_private_key(args.private_key)
    print(f"address: {private_key_to_address(secret)}")
    if args.show_public:
        print(f"public:  0x{public_key_bytes(secret).hex()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    harden_process()
    args = _build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CliError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
