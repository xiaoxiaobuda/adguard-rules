#!/usr/bin/env python3
"""AdGuard Home 规则合并工具（仅使用 Python 标准库）。

流程：并发下载上游 -> 容错重试/备用源 -> 清洗注释与非法行 -> 解析为域名 ->
规范化（小写 / IDNA / 去尾点）-> 黑白名单冲突处理 -> 父域名精简 ->
原子写入 rules.txt / whitelist.txt / rules_stats.json。

用法：
    python merge_rules.py                 # 下载并重建
    python merge_rules.py --no-download   # 仅使用 cache/ 中的缓存重建
    python merge_rules.py --force         # 跳过"规则骤降"安全保护
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
CST = timezone(timedelta(hours=8))

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^(?:{LABEL}\.)+{LABEL}$", re.IGNORECASE)
ANCHOR_RE = re.compile(
    rf"^((?:\*\.)?(?:{LABEL}\.)+{LABEL})(?:\^(.*))?$", re.IGNORECASE
)
INLINE_COMMENT_RE = re.compile(r"\s+[!#]")
BROWSER_ONLY_MARKERS = ("##", "#@#", "#$#", "#@$#", "#%#", "#@%#", "#?#", "#@?#")

LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
UNSPECIFIED_V4 = ipaddress.ip_address("0.0.0.0")
LOCAL_V6 = {ipaddress.ip_address("::"), ipaddress.ip_address("::1")}

MAX_SOURCE_BYTES = 64 * 1024 * 1024
MIN_SOURCE_BYTES = 64
MIN_EXPECTED_RATIO = 0.60  # 新规则数低于旧规则的 60% 时视为异常
MAX_GROWTH_RATIO = 1.50    # 新规则数超过旧规则的 150% 时视为异常（防止上游注入垃圾）
MAX_TOTAL_RULES = 800_000  # 规则总数硬上限，超过则中止并保留旧文件
MAX_OUTPUT_BYTES = 48 * 1024 * 1024  # 单个输出文件体积硬上限
LOW_YIELD_RATIO = 0.01     # 单源有效规则占比低于 1% 时告警（疑似源失效/格式变化）
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


# --------------------------------------------------------------------------- #
# 解析与规范化
# --------------------------------------------------------------------------- #
def clean_line(raw: str) -> str:
    """去掉 BOM、首尾空白、整行注释与行尾注释；返回空串表示该行无效。"""
    line = raw.replace("\ufeff", "").strip()
    if not line or line.startswith(("!", "#", "[")):
        return ""
    if any(marker in line for marker in BROWSER_ONLY_MARKERS):
        return ""
    return INLINE_COMMENT_RE.split(line, maxsplit=1)[0].strip()


def normalize_domain(value: str) -> str | None:
    """域名标准化：小写、去尾点、国际化域名转 punycode、合法性校验。"""
    domain = value.strip().lower().rstrip(".")
    if not domain or len(domain) > 253:
        return None

    wildcard = domain.startswith("*.")
    if wildcard:
        domain = domain[2:]
    if not domain or len(domain) > 253:
        return None

    if any(ord(char) > 127 for char in domain):
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            return None

    if domain in {"localhost", "localhost.localdomain"} or domain.endswith(".localhost"):
        return None
    try:
        ipaddress.ip_address(domain)
        return None  # 纯 IP 不是域名
    except ValueError:
        pass
    if not DOMAIN_RE.fullmatch(domain):
        return None
    return ("*." if wildcard else "") + domain


def parse_rule(line: str) -> tuple[str, bool] | None:
    """解析一行规则，返回 (规范化域名, 是否白名单)；不支持的规则返回 None。"""
    text = clean_line(line)
    if not text:
        return None

    is_white = text.startswith("@@")
    body = text[2:] if is_white else text
    if not body:
        return None

    # 仅保留 DNS 层可用的规则：元素隐藏、正则、单竖线 URL 规则一律丢弃
    if body.startswith(("|", "/", "$")) and not body.startswith("||"):
        return None

    fields = body.split()
    if len(fields) >= 2:
        # hosts 格式
        try:
            ip = ipaddress.ip_address(fields[0])
        except ValueError:
            return None
        domain = normalize_domain(fields[1])
        if not domain or domain.startswith("*."):
            return None
        black_ip = (
            isinstance(ip, ipaddress.IPv4Address)
            and (ip == UNSPECIFIED_V4 or ip in LOOPBACK_V4)
        ) or ip in LOCAL_V6
        if black_ip:
            return domain, False
        # 公网 IP 映射视为放行；私网 / 保留地址丢弃
        return (domain, True) if ip.is_global else None

    if body.startswith("||"):
        head = body[2:].partition("$")[0]  # 去掉 $important 等修饰符
        match = ANCHOR_RE.fullmatch(head)
        if not match:
            return None
        if match.group(2):  # ^ 后面还有路径，属于 URL 规则，DNS 层不适用
            return None
        domain = normalize_domain(match.group(1))
        return (domain, is_white) if domain else None

    domain = normalize_domain(body.rstrip("^"))
    return (domain, is_white) if domain else None


def parse_custom_rule(line: str) -> str | None:
    """解析用户自定义规则（zizhua.txt），原样保留通配符与修饰符。"""
    text = clean_line(line)
    if not text.startswith(("||", "@@||")):
        return None
    if any(char.isspace() for char in text):
        return None
    return text.lower()


def is_covered_by_white(
    domain: str, white: set[str], wildcard_bases: set[str]
) -> bool:
    """判断黑名域名是否被任意白名单规则覆盖（含父子域与 *. 通配）。"""
    labels = domain.split(".")
    for index in range(len(labels)):
        suffix = ".".join(labels[index:])
        if suffix in white:
            return True
        if index > 0 and suffix in wildcard_bases:
            return True
    return False


def reduce_parents(domains: set[str]) -> set[str]:
    """父域名（含 *. 通配符）已在同一名单中时删除冗余子域名。"""
    ordinary = {domain for domain in domains if not domain.startswith("*.")}
    wildcards = {domain[2:] for domain in domains if domain.startswith("*.")}
    kept = set(domains - ordinary)
    for domain in sorted(ordinary, key=lambda item: (item.count("."), item)):
        labels = domain.split(".")
        # *.foo.com 覆盖 bar.foo.com，但不覆盖 foo.com 自身
        if any(".".join(labels[index:]) in wildcards for index in range(1, len(labels))):
            continue
        if not any(
            ".".join(labels[index:]) in ordinary for index in range(1, len(labels))
        ):
            kept.add(domain)
    return kept


def build_lists(
    rules: list[tuple[str, bool]], extra_white: set[str] | None = None
) -> tuple[list[str], list[str]]:
    black = {domain for domain, white in rules if not white}
    white = {domain for domain, white in rules if white}
    all_white = white | (extra_white or set())
    wildcard_bases = {
        domain[2:] for domain in all_white if domain.startswith("*.")
    }
    black = {
        domain
        for domain in black
        if not is_covered_by_white(domain, all_white, wildcard_bases)
    }
    return sorted(reduce_parents(black)), sorted(reduce_parents(white))


# --------------------------------------------------------------------------- #
# 下载与缓存
# --------------------------------------------------------------------------- #
def fetch_source(source: dict, path: Path, timeout: float, retries: int) -> tuple[int, str]:
    """依次尝试主 URL 与备用 URL；全部失败时抛出异常。"""
    urls = [source["url"], *source.get("fallbacks", [])]
    last_error: Exception | None = None
    for url in urls:
        for attempt in range(1, retries + 1):
            try:
                request = Request(url, headers={"User-Agent": USER_AGENT})
                with urlopen(request, timeout=timeout) as response:
                    data = response.read(MAX_SOURCE_BYTES + 1)
                if len(data) > MAX_SOURCE_BYTES:
                    raise ValueError("响应超过大小上限")
                if len(data) < MIN_SOURCE_BYTES:
                    raise ValueError("响应内容过短，疑似上游失效")
                text = data.decode("utf-8-sig", errors="replace")
                path.write_text(text, encoding="utf-8", newline="\n")
                return len(text.splitlines()), url
            except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
                last_error = exc
                if attempt < retries:
                    time.sleep(1)
    raise RuntimeError(f"全部地址下载失败: {last_error}")


def load_sources(path: Path) -> list[dict]:
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise SystemExit(f"错误：找不到规则源配置 {path}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"错误：sources.json 不是合法 JSON: {exc}") from exc

    sources = config.get("sources") if isinstance(config, dict) else None
    if not isinstance(sources, list) or not sources:
        raise SystemExit("错误：sources.json 必须包含非空 sources 数组")

    result = []
    for index, item in enumerate(sources, 1):
        if not isinstance(item, dict):
            raise SystemExit(f"错误：sources[{index}] 必须是对象")
        name, url = item.get("name"), item.get("url")
        if not isinstance(name, str) or not name.strip():
            raise SystemExit(f"错误：sources[{index}].name 不能为空")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise SystemExit(f"错误：sources[{index}].url 必须是 HTTP(S) 地址")
        fallbacks = item.get("fallbacks", [])
        if not isinstance(fallbacks, list) or not all(
            isinstance(u, str) and u.startswith(("http://", "https://"))
            for u in fallbacks
        ):
            raise SystemExit(f"错误：sources[{index}].fallbacks 必须是 HTTP(S) 地址数组")
        if item.get("enabled", True) is False:
            continue
        result.append({"name": name.strip(), "url": url, "fallbacks": fallbacks})
    return result


def cache_path(cache_dir: Path, index: int, source: dict) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", source["name"])[:48]
    return cache_dir / f"{index:02d}_{safe}.txt"


# --------------------------------------------------------------------------- #
# 输出
# --------------------------------------------------------------------------- #
def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    )
    try:
        with handle:
            handle.write(content.rstrip() + "\n")
        Path(handle.name).replace(path)
    except BaseException:
        Path(handle.name).unlink(missing_ok=True)
        raise


def count_existing_rules(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(
        1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if clean_line(line)
    )


def render_rules(
    black: list[str], white: list[str], custom: list[str], stats: dict
) -> str:
    now = datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S %z")
    total = len(black) + len(white) + len(custom)
    header = [
        "! Title: xiaoxiaobuda/adguard-rules",
        "! Description: AdGuard Home DNS 合并规则（自动构建）",
        f"! Last modified: {now}",
        f"! Sources: {stats['sources_ok']}/{stats['sources_total']}",
        f"! Rules: {total}",
        f"! Block: {len(black)} | Allow: {len(white)} | Custom: {len(custom)}",
        f"! Hard limit: {MAX_TOTAL_RULES} rules / {MAX_OUTPUT_BYTES // 1024 // 1024}MB",
        "! 白名单以 @@|| 开头并带 $important，冲突时优先放行",
        "",
    ]
    lines = [f"||{domain}^" for domain in black]
    lines += [f"@@||{domain}^$important" for domain in white]
    lines += custom
    return "\n".join(header + lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="合并生成 AdGuard Home 规则")
    parser.add_argument("--root", type=Path, default=ROOT, help="项目根目录")
    parser.add_argument("--sources", default="sources.json", help="规则源配置路径（相对根目录）")
    parser.add_argument("--cache-dir", default="cache", help="下载缓存目录（相对根目录）")
    parser.add_argument("--output", default="rules.txt", help="主输出文件（相对根目录）")
    parser.add_argument("--no-download", action="store_true", help="只使用本地缓存重建")
    parser.add_argument("--force", action="store_true", help="跳过规则数量骤降保护")
    parser.add_argument("--workers", type=int, default=6, help="并发下载线程数")
    parser.add_argument("--timeout", type=float, default=45, help="单次下载超时秒数")
    parser.add_argument("--retries", type=int, default=2, help="每个地址的重试次数")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    root = args.root.resolve()
    sources = load_sources(root / args.sources)
    cache_dir = root / args.cache_dir
    cache_dir.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    source_stats: list[dict] = []

    if not args.no_download:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = {
                pool.submit(
                    fetch_source, source, cache_path(cache_dir, index, source),
                    args.timeout, max(1, args.retries),
                ): (index, source)
                for index, source in enumerate(sources, 1)
            }
            for future in as_completed(futures):
                index, source = futures[future]
                try:
                    lines, used_url = future.result()
                    source_stats.append(
                        {"name": source["name"], "status": "ok", "lines": lines, "url": used_url}
                    )
                    print(f"[成功] {source['name']}: {lines} 行")
                except Exception as exc:  # noqa: BLE001 - 单源失败不中断整体
                    source_stats.append(
                        {"name": source["name"], "status": "failed", "error": str(exc)}
                    )
                    print(f"[失败] {source['name']}: {exc}", file=sys.stderr)
    else:
        source_stats = [{"name": source["name"], "status": "cache"} for source in sources]

    ok_count = sum(1 for item in source_stats if item["status"] in {"ok", "cache"})
    if ok_count == 0:
        print("错误：所有规则源均下载失败，保留现有规则文件", file=sys.stderr)
        return 2

    rules: list[tuple[str, bool]] = []
    raw_lines = 0
    contribution: dict[str, dict[str, int]] = {}
    for index, source in enumerate(sources, 1):
        path = cache_path(cache_dir, index, source)
        if not path.exists():
            continue
        source_raw = source_parsed = 0
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            source_raw += 1
            raw_lines += 1
            parsed = parse_rule(line)
            if parsed:
                rules.append(parsed)
                source_parsed += 1
        contribution[source["name"]] = {"raw": source_raw, "parsed": source_parsed}

    # 把每个源的有效贡献并入统计，标记低产出源（格式变化 / 源失效的早期信号）
    for item in source_stats:
        info = contribution.get(item["name"])
        if not info or info["raw"] < 50:
            continue
        rate = info["parsed"] / info["raw"]
        item["raw"] = info["raw"]
        item["parsed"] = info["parsed"]
        item["yield"] = round(rate, 4)
        if rate < LOW_YIELD_RATIO:
            item["low_yield"] = True
            print(
                f"[告警] {item['name']} 有效规则仅 {rate:.1%}"
                f"（{info['parsed']}/{info['raw']}），请检查源格式是否变化",
                file=sys.stderr,
            )

    # 本地补充规则
    local = root / "local-rules.txt"
    if local.exists():
        for line in local.read_text(encoding="utf-8", errors="replace").splitlines():
            raw_lines += 1
            parsed = parse_rule(line)
            if parsed:
                rules.append(parsed)

    # 自定义规则（zzz 原样保留，标记"勿删"）
    custom: list[str] = []
    extra_white: set[str] = set()
    custom_file = root / "zizhua.txt"
    if custom_file.exists():
        for line in custom_file.read_text(encoding="utf-8", errors="replace").splitlines():
            parsed_custom = parse_custom_rule(line)
            if not parsed_custom:
                continue
            custom.append(parsed_custom)
            if parsed_custom.startswith("@@"):
                domain = normalize_domain(parsed_custom[4:].split("^", 1)[0])
                if domain and "*" not in domain:
                    extra_white.add(domain)
    custom = sorted(set(custom))

    black, white = build_lists(rules, extra_white)
    # 自定义规则中已单独输出的白名单不再重复写入
    custom = [
        rule for rule in custom
        if not (rule.startswith("@@||") and rule[4:].split("^", 1)[0] in white)
    ]
    total = len(black) + len(white) + len(custom)

    output_path = root / args.output
    previous = count_existing_rules(output_path)
    # 防膨胀三重闸门：骤降 / 暴涨 / 绝对上限（任一触发即中止，保留旧文件）
    if not args.force:
        if previous > 1000 and total < previous * MIN_EXPECTED_RATIO:
            print(
                f"错误：规则数从 {previous} 骤降至 {total}，疑似上游异常；"
                "已保留原文件，确认后可用 --force 强制重建",
                file=sys.stderr,
            )
            return 3
        if previous > 1000 and total > previous * MAX_GROWTH_RATIO:
            print(
                f"错误：规则数从 {previous} 暴涨至 {total}（超过 {MAX_GROWTH_RATIO:.0%}），"
                "疑似上游注入异常；已保留原文件，确认后可用 --force 强制重建",
                file=sys.stderr,
            )
            return 4
        if total > MAX_TOTAL_RULES:
            print(
                f"错误：规则数 {total} 超过硬上限 {MAX_TOTAL_RULES}；"
                "已保留原文件，请检查规则源或调高上限后重试",
                file=sys.stderr,
            )
            return 5

    now = datetime.now(CST).isoformat(timespec="seconds")
    stats = {
        "last_build": now,
        "duration_seconds": round(time.monotonic() - started, 1),
        "sources_total": len(sources),
        "sources_ok": ok_count,
        "raw_lines": raw_lines,
        "parsed_rules": len(rules),
        "blacklist": len(black),
        "whitelist": len(white),
        "custom_rules": len(custom),
        "total_rules": total,
        "limits": {
            "max_total_rules": MAX_TOTAL_RULES,
            "max_output_bytes": MAX_OUTPUT_BYTES,
            "min_expected_ratio": MIN_EXPECTED_RATIO,
            "max_growth_ratio": MAX_GROWTH_RATIO,
        },
        "sources": sorted(source_stats, key=lambda item: item["name"]),
    }

    rendered = render_rules(black, white, custom, stats)
    if len(rendered.encode("utf-8")) > MAX_OUTPUT_BYTES:
        print(
            f"错误：输出体积超过硬上限 {MAX_OUTPUT_BYTES // 1024 // 1024}MB；已保留原文件",
            file=sys.stderr,
        )
        return 6

    atomic_write(output_path, rendered)
    whitelist_path = output_path.with_name("whitelist.txt")
    atomic_write(
        whitelist_path,
        "\n".join(
            [f"! 白名单 {len(white)} 条 | 生成时间 {now}", ""]
            + [f"@@||{domain}^$important" for domain in white]
            + [rule for rule in custom if rule.startswith("@@||")]
        ),
    )
    atomic_write(
        root / "rules_stats.json",
        json.dumps(stats, ensure_ascii=False, indent=2) + "\n",
    )

    print(
        f"完成：源 {ok_count}/{len(sources)}，原始行 {raw_lines}，"
        f"解析 {len(rules)}，黑名单 {len(black)}，白名单 {len(white)}，"
        f"自定义 {len(custom)}，总计 {total} 条；耗时 {stats['duration_seconds']}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
