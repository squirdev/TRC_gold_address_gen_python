"""
TRON 地址生成器 - 查找以重复字符结尾的虚荣地址
生成 TRON (TRC20/USDT) 地址，仅保留末尾 9+ 个相同字符（且为 8 或 9）的地址
"""
import argparse
import os
import sys
import time
from dataclasses import dataclass
from multiprocessing import Event, Process, Queue, cpu_count
from queue import Empty
from typing import Tuple

from coincurve import PublicKey
from Crypto.Hash import keccak
import hashlib

# Base58 编码字符表（用于 TRON 地址编码）
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(b: bytes) -> str:
    """
    将字节数据编码为 Base58 字符串
    使用最小实现以提高速度，无需额外依赖
    """
    n = int.from_bytes(b, "big")
    out = []
    # 将数字转换为 Base58
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    # 保留前导零（Base58 中用 '1' 表示）
    pad = 0
    for c in b:
        if c == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + "".join(reversed(out or ["1"]))


def sha256(x: bytes) -> bytes:
    """计算 SHA256 哈希值"""
    return hashlib.sha256(x).digest()


def base58check(payload: bytes) -> str:
    """
    Base58Check 编码（TRON 地址使用的格式）
    在 payload 后附加 4 字节校验和，然后进行 Base58 编码
    """
    chk = sha256(sha256(payload))[:4]  # 双重 SHA256 的前 4 字节作为校验和
    return b58encode(payload + chk)


def tron_address_from_privkey(privkey32: bytes) -> str:
    """
    从 32 字节私钥生成 TRON 地址
    
    流程：
    1. 私钥 -> 未压缩公钥（65 字节：0x04 + x坐标 + y坐标）
    2. 对公钥的 x||y 部分（跳过 0x04）进行 Keccak256 哈希
    3. 取哈希的最后 20 字节作为地址
    4. 在地址前添加 0x41（TRON 主网标识）
    5. 进行 Base58Check 编码
    """
    # 从私钥生成未压缩公钥（65 字节，格式：0x04 + x + y）
    pub_uncompressed = PublicKey.from_valid_secret(privkey32).format(compressed=False)
    # 对 x||y 部分（跳过 0x04 前缀）进行 Keccak256 哈希
    k = keccak.new(digest_bits=256)
    k.update(pub_uncompressed[1:])  # 跳过 0x04 前缀
    addr20 = k.digest()[-20:]  # 取最后 20 字节作为地址
    payload = b"\x41" + addr20  # 0x41 是 TRON 主网标识
    return base58check(payload)


def suffix_run_len(s: str) -> int:
    """
    计算字符串末尾连续相同字符的长度
    
    例如：
    "ABC999" -> 3
    "ABC8888" -> 4
    "ABC123" -> 1
    """
    if not s:
        return 0
    last = s[-1]  # 最后一个字符
    i = len(s) - 1
    # 从末尾向前查找连续相同字符
    while i >= 0 and s[i] == last:
        i -= 1
    return len(s) - 1 - i


@dataclass(frozen=True)
class Hit:
    """找到的匹配地址信息"""
    address: str          # TRON 地址
    privkey_hex: str      # 私钥（十六进制）
    run_len: int          # 末尾连续相同字符的长度


def worker_loop(
    results_q: Queue,
    stop_event: Event,
    min_run: int,
    allowed_last: Tuple[str, ...],
    report_every: int,
    worker_id: int,
) -> None:
    """
    工作进程主循环：持续生成 TRON 地址并检查是否匹配条件
    
    参数:
        results_q: 结果队列，用于发送找到的地址和统计信息
        stop_event: 停止事件，用于通知工作进程停止
        min_run: 最小连续后缀长度要求
        allowed_last: 允许的末尾字符（例如 ('8', '9')）
        report_every: 每生成 N 个地址后发送一次统计信息（0 表示不发送）
        worker_id: 工作进程 ID
    """
    n = 0  # 已尝试的地址数量
    last_report = time.time()  # 上次报告统计的时间
    best_local = 0  # 当前工作进程看到的最佳后缀长度
    
    while not stop_event.is_set():
        # 生成随机 32 字节私钥
        priv = os.urandom(32)
        # 从私钥生成 TRON 地址
        addr = tron_address_from_privkey(priv)
        n += 1

        # 检查地址末尾字符是否在允许列表中
        last_ch = addr[-1]
        if last_ch in allowed_last:
            # 计算末尾连续相同字符的长度
            run = suffix_run_len(addr)
            if run > best_local:
                best_local = run
            # 如果达到最小长度要求，发送到结果队列
            if run >= min_run:
                results_q.put(Hit(address=addr, privkey_hex=priv.hex(), run_len=run))

        # 定期发送统计信息（速度、尝试次数、最佳长度）
        if report_every > 0 and (n % report_every) == 0:
            now = time.time()
            dt = max(1e-9, now - last_report)  # 避免除零
            rate = report_every / dt  # 计算生成速度（地址/秒）
            last_report = now
            try:
                # 发送统计信息：("stats", 工作进程ID, 速度, 总尝试数, 最佳长度)
                results_q.put(("stats", worker_id, rate, n, best_local))
            except Exception:
                pass  # 队列可能已满，忽略错误继续运行


def main() -> int:
    """
    主函数：解析命令行参数，启动工作进程，收集结果并输出
    """
    ap = argparse.ArgumentParser(
        description="生成 TRON 地址，仅保留末尾 N+ 个相同字符（且为 8 或 9）的虚荣地址"
    )
    ap.add_argument("--min-run", type=int, default=9, help="最小连续后缀长度（默认: 9）")
    ap.add_argument("--chars", type=str, default="89", help='允许的末尾字符（默认: "89"）')
    ap.add_argument(
        "-p",
        "--processes",
        type=int,
        default=max(1, cpu_count() - 1),
        help="工作进程数量（默认: CPU核心数-1）",
    )
    ap.add_argument("--stop-after", type=int, default=0, help="找到 N 个匹配地址后停止（0 = 持续运行）")
    ap.add_argument(
        "--quiet-stats",
        action="store_true",
        help="禁用定期速度统计/心跳输出（找到的地址仍会打印）",
    )
    ap.add_argument("--stats-every", type=int, default=5000, help="每个工作进程每生成 N 个地址后发送一次统计更新")
    ap.add_argument(
        "--heartbeat-secs",
        type=float,
        default=1.0,
        help="每 N 秒打印一次心跳信息（0 表示禁用，默认: 1.0）",
    )
    args = ap.parse_args()

    # 解析允许的字符列表
    allowed = tuple(ch for ch in args.chars if ch)
    if not allowed:
        print("错误：未通过 --chars 参数提供允许的字符", file=sys.stderr)
        return 2

    # 创建停止事件和结果队列
    stop_event: Event = Event()
    q: Queue = Queue(maxsize=1000)

    # 启动工作进程
    procs = []
    for wid in range(args.processes):
        p = Process(
            target=worker_loop,
            args=(
                q,
                stop_event,
                args.min_run,
                allowed,
                0 if args.quiet_stats else args.stats_every,
                wid,
            ),
            daemon=True,  # 守护进程，主进程退出时自动终止
        )
        p.start()
        procs.append(p)

    # 主循环：收集结果和统计信息
    hits = 0  # 找到的匹配地址数量
    best_run = 0  # 全局最佳后缀长度
    rates = {}  # 每个工作进程的生成速度
    attempts = {}  # 每个工作进程的尝试次数
    best_by_worker = {}  # 每个工作进程的最佳长度
    started = time.time()  # 开始时间
    last_heartbeat = 0.0  # 上次心跳时间
    try:
        while True:
            now = time.time()
            # 定期打印心跳信息（显示进度、速度、最佳长度）
            if not args.quiet_stats and args.heartbeat_secs > 0 and (now - last_heartbeat) >= args.heartbeat_secs:
                last_heartbeat = now
                total_rate = sum(rates.values())  # 总生成速度
                total_attempts = sum(attempts.values())  # 总尝试次数
                elapsed = now - started
                # 如果工作进程尚未报告统计信息，显示预热提示
                extra = "" if total_attempts else " (预热中：工作进程尚未报告统计信息)"
                print(
                    f"[{elapsed:,.1f}秒] 尝试次数={total_attempts:,}  "
                    f"速度~{total_rate:,.0f}地址/秒  最佳后缀长度={best_run}{extra}",
                    flush=True,
                )

            # 从队列获取消息（统计信息或找到的地址）
            try:
                msg = q.get(timeout=0.2)
            except Empty:
                continue
            
            # 处理统计信息
            if isinstance(msg, tuple) and msg and msg[0] == "stats":
                _, wid, rate, n, best_local = msg
                rates[wid] = rate
                attempts[wid] = n
                best_by_worker[wid] = best_local
                best_run = max(best_run, best_local)
                continue

            # 处理找到的匹配地址
            if isinstance(msg, Hit):
                hits += 1
                best_run = max(best_run, msg.run_len)
                print(f"找到匹配 #{hits}  后缀长度={msg.run_len}")
                print(f"地址: {msg.address}")
                print(f"私钥(十六进制): {msg.privkey_hex}")
                print("-" * 40)
                sys.stdout.flush()

                # 如果达到停止条件，退出循环
                if args.stop_after and hits >= args.stop_after:
                    break
    except KeyboardInterrupt:
        # 用户按 Ctrl+C 中断
        pass
    finally:
        # 清理：通知所有工作进程停止并等待它们退出
        stop_event.set()
        for p in procs:
            p.join(timeout=1.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


