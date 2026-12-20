#!/usr/bin/env python3
"""Validate registered CatPaw JS packages and publish list.json + README.md.

Safety boundary: this script only downloads and hashes untrusted JavaScript.
It never executes it. Optional syntax checking is available only inside
GitHub Actions (node --check parses without running the bundle).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES_PATH = ROOT / "sources.json"
LIST_PATH = ROOT / "list.json"
README_PATH = ROOT / "README.md"
MAX_JS_BYTES = 64 * 1024 * 1024
MAX_MD5_BYTES = 64 * 1024
USER_AGENT = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
)
JS_MARKERS = [
    "function",
    "Object.defineProperty",
    "Object.create",
    "globalThis",
    "websiteBundle",
    "module.exports",
    "exports.",
    "require(",
    "'use strict'",
    '"use strict"',
    "const ",
    "let ",
    "var ",
    "=>",
]
HEX_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")


def now_cst() -> datetime:
    return datetime.now(timezone(timedelta(hours=8)))


def normalize_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    netloc = host
    if parts.port:
        netloc += f":{parts.port}"
    if parts.username:
        auth = urllib.parse.quote(parts.username, safe="")
        if parts.password:
            auth += ":" + urllib.parse.quote(parts.password, safe="")
        netloc = f"{auth}@{netloc}"
    return urllib.parse.urlunsplit(
        (
            parts.scheme,
            netloc,
            urllib.parse.quote(parts.path, safe="/%:@!$&'()*+,;=-._~"),
            parts.query,
            parts.fragment,
        )
    )


def fetch_once(url: str, max_bytes: int, keep_body: bool = False) -> dict:
    """Download with a hard size cap; return hash/sample and optionally body."""
    request = urllib.request.Request(
        normalize_url(url),
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"},
    )
    context = ssl.create_default_context()
    # Several public source hosts use imperfect certificates. Content is still
    # hashed and classified; TLS identity is not treated as proof of safety.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    digest = hashlib.md5()
    size = 0
    sample = bytearray()
    body = bytearray() if keep_body else None
    started = time.monotonic()
    with urllib.request.urlopen(request, timeout=35, context=context) as response:
        status = int(response.status)
        final_url = response.geturl()
        content_type = response.headers.get_content_type()
        while True:
            chunk = response.read(256 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise ValueError(f"response exceeds {max_bytes} bytes")
            digest.update(chunk)
            if len(sample) < 256 * 1024:
                sample.extend(chunk[: 256 * 1024 - len(sample)])
            if body is not None:
                body.extend(chunk)
    return {
        "http_status": status,
        "final_url": final_url,
        "content_type": content_type,
        "size": size,
        "md5": digest.hexdigest(),
        "sample": bytes(sample),
        "body": bytes(body) if body is not None else None,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def fetch_with_retry(url: str, max_bytes: int, keep_body: bool = False) -> dict:
    """One interval retry for every failure, to avoid rate-limit false alarms."""
    errors = []
    for attempt in range(2):
        try:
            result = fetch_once(url, max_bytes, keep_body=keep_body)
            result["attempts"] = attempt + 1
            result["errors"] = errors
            return result
        except urllib.error.HTTPError as exc:
            errors.append(f"HTTP {exc.code}")
            if attempt == 0:
                time.sleep(2)
                continue
            return {
                "http_status": int(exc.code),
                "final_url": exc.geturl(),
                "content_type": exc.headers.get_content_type() if exc.headers else None,
                "size": 0,
                "md5": None,
                "sample": b"",
                "body": None,
                "elapsed_ms": None,
                "attempts": attempt + 1,
                "errors": errors,
            }
        except (
            urllib.error.URLError,
            TimeoutError,
            ConnectionError,
            http.client.HTTPException,
            ssl.SSLError,
            ValueError,
            OSError,
        ) as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            if attempt == 0:
                time.sleep(2)
                continue
            return {
                "http_status": None,
                "final_url": None,
                "content_type": None,
                "size": 0,
                "md5": None,
                "sample": b"",
                "body": None,
                "elapsed_ms": None,
                "attempts": attempt + 1,
                "errors": errors,
            }
    raise AssertionError("unreachable")


def classify_js(fetch: dict) -> tuple[bool, list[str], str]:
    sample = fetch.get("sample") or b""
    size = int(fetch.get("size") or 0)
    if size < 1024:
        return False, [], "JS 包体积过小"
    head = sample[:4096].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<?xml")):
        return False, [], "返回 HTML/XML，不是 JS"
    if sample.startswith((b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff", b"GIF8")):
        return False, [], "返回压缩包或图片，不是 JS"
    text = sample.decode("utf-8", "ignore")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        # A JSON config can contain the word function in strings; do not count it.
        try:
            json.loads(text)
            return False, [], "返回 JSON 配置，不是 JS 包"
        except Exception:
            pass
    markers = [marker for marker in JS_MARKERS if marker in text]
    if len(markers) < 2:
        return False, markers, "缺少足够 JS 特征"
    return True, markers, "JS 特征校验通过"


def syntax_check(body: bytes | None) -> dict:
    """Parse-only check, deliberately restricted to disposable Actions runners."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return {"status": "not_run", "detail": "未实跑；本机不执行不可信 JS"}
    if not body:
        return {"status": "not_run", "detail": "无 JS 内容可做语法检查"}
    with tempfile.NamedTemporaryFile(suffix=".js", delete=False) as handle:
        handle.write(body)
        path = handle.name
    try:
        proc = subprocess.run(
            ["node", "--check", path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
            env={"PATH": os.environ.get("PATH", "")},
            check=False,
        )
        if proc.returncode == 0:
            return {"status": "syntax_ok", "detail": "GitHub Actions 内 node --check 通过（未实跑）"}
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        return {
            "status": "syntax_error",
            "detail": detail[-1][:300] if detail else "node --check 失败（未实跑）",
        }
    except Exception as exc:
        return {"status": "not_run", "detail": f"语法检查未完成：{type(exc).__name__}: {exc}"}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def validate_endpoint(endpoint: dict, keep_body: bool) -> dict:
    md5_fetch = fetch_with_retry(endpoint["fill_url"], MAX_MD5_BYTES)
    js_fetch = fetch_with_retry(endpoint["js_url"], MAX_JS_BYTES, keep_body=keep_body)
    declared = None
    if md5_fetch.get("sample"):
        match = HEX_MD5_RE.search(md5_fetch["sample"].decode("utf-8", "ignore"))
        if match:
            declared = match.group(0).lower()
    js_ok, markers, reason = classify_js(js_fetch)
    http_status = js_fetch.get("http_status")
    if js_ok and http_status and 200 <= http_status < 300:
        status = "alive"
        status_label = "地址活 · JS有效（未实跑）"
        failure_kind = None
    elif http_status in (404, 410):
        status = "dead"
        status_label = "失效（地址不存在）"
        failure_kind = "http_not_found"
    elif http_status and 200 <= http_status < 300:
        status = "invalid"
        status_label = "失效（内容不对）"
        failure_kind = "invalid_content"
    else:
        status = "unconfirmed"
        status_label = "未确认（连不上或被拦截）"
        failure_kind = "unreachable"
    result = {
        "label": endpoint["label"],
        "fill_url": endpoint["fill_url"],
        "js_url": endpoint["js_url"],
        "status": status,
        "status_label": status_label,
        "failure_kind": failure_kind,
        "http_status": http_status,
        "final_url": js_fetch.get("final_url"),
        "content_type": js_fetch.get("content_type"),
        "size": js_fetch.get("size"),
        "md5": js_fetch.get("md5"),
        "declared_md5": declared,
        "md5_match": bool(declared and js_fetch.get("md5") and declared == js_fetch["md5"]),
        "md5_endpoint_http_status": md5_fetch.get("http_status"),
        "attempts": js_fetch.get("attempts"),
        "errors": js_fetch.get("errors") or [],
        "js_markers": markers,
        "validation_detail": reason,
        "elapsed_ms": js_fetch.get("elapsed_ms"),
        "runtime": syntax_check(js_fetch.get("body")) if keep_body else {
            "status": "not_run",
            "detail": "未实跑；本机不执行不可信 JS",
        },
    }
    return result


def validate_source(source: dict, keep_body: bool) -> dict:
    endpoints = [validate_endpoint(endpoint, keep_body) for endpoint in source["endpoints"]]
    alive = [endpoint for endpoint in endpoints if endpoint["status"] == "alive"]
    if alive:
        status = "alive"
        status_label = "活"
        recommended = alive[0]
    elif endpoints and all(endpoint["status"] in ("dead", "invalid") for endpoint in endpoints):
        status = "dead"
        status_label = "失效"
        recommended = endpoints[0]
    else:
        status = "unconfirmed"
        status_label = "未确认"
        recommended = endpoints[0]
    return {
        "id": source["id"],
        "name": source["name"],
        "status": status,
        "status_label": status_label,
        "fill_url": recommended["fill_url"],
        "js_url": recommended["js_url"],
        "config_url": source.get("config_url"),
        "homepage": source.get("homepage"),
        "source_note": source.get("source_note"),
        "size": recommended.get("size"),
        "md5": recommended.get("md5"),
        "declared_md5": recommended.get("declared_md5"),
        "md5_match": recommended.get("md5_match"),
        "site_count": None,
        "runtime_status": recommended["runtime"]["status"],
        "runtime_detail": recommended["runtime"]["detail"],
        "endpoints": endpoints,
    }


def load_previous() -> dict:
    if not LIST_PATH.exists():
        return {}
    try:
        data = json.loads(LIST_PATH.read_text(encoding="utf-8"))
        return {item["id"]: item for item in data.get("sources", [])}
    except Exception:
        return {}


def add_changes(sources: list[dict], previous: dict) -> list[dict]:
    changes = []
    for source in sources:
        old = previous.get(source["id"])
        if not old:
            source["change"] = "新增收录"
            changes.append({"id": source["id"], "name": source["name"], "change": "新增收录"})
            continue
        notes = []
        if old.get("status") != source["status"]:
            notes.append(f"状态 {old.get('status_label')} → {source['status_label']}")
        if old.get("md5") and source.get("md5") and old["md5"] != source["md5"]:
            notes.append("JS 包 MD5 已变化（源已更新）")
        source["change"] = "；".join(notes) if notes else "无变化"
        if notes:
            changes.append({"id": source["id"], "name": source["name"], "change": source["change"]})
    return changes


def human_size(size: int | None) -> str:
    if not size:
        return "-"
    if size >= 1024 * 1024:
        return f"{size / 1024 / 1024:.2f} MB"
    return f"{size / 1024:.1f} KB"


def render_readme(data: dict, registry: dict) -> str:
    summary = data["summary"]
    lines = [
        "# 猫爪 JS 源聚合",
        "",
        "已验证的猫爪 JS 整包源清单。把下表任意一条 `index.js.md5` 地址填入支持猫爪源的 App 即可；多个猫爪包不能合并进一个 TVBox config，所以这里发布的是可挑选的源清单，不是合并配置。",
        "",
        f"- 清单地址：https://cdn.jsdelivr.net/gh/mengkings/maozhua-js@main/list.json",
        f"- 最近验证：{data['generated_at']}（北京时间）",
        f"- 结果：活 {summary['alive']} / 未确认 {summary['unconfirmed']} / 失效 {summary['dead']}，共 {summary['total']} 家",
        "- 验证层级：①地址可达（失败间隔重试一次）②内容是真 JS 并计算 MD5。未实跑不可信 JS；站点数不编造。",
        "",
        "## 可直接填写的源",
        "",
        "| 状态 | 名称 | 填写地址 | JS 大小 | MD5 | 说明 |",
        "|---|---|---|---:|---|---|",
    ]
    for source in data["sources"]:
        note = source.get("source_note") or ""
        if source["status"] == "alive" and not source.get("md5_match"):
            note = (note + " " if note else "") + "声明 MD5 与实际包不一致，App 兼容性待实测。"
        lines.append(
            "| {status} | {name} | `{fill}` | {size} | `{md5}` | {note} |".format(
                status=source["status_label"],
                name=source["name"],
                fill=source["fill_url"],
                size=human_size(source.get("size")),
                md5=source.get("md5") or "-",
                note=note.replace("|", "\\|"),
            )
        )
    lines += [
        "",
        "## 本轮变化",
        "",
    ]
    if data["changes"]:
        for change in data["changes"]:
            lines.append(f"- {change['name']}：{change['change']}")
    else:
        lines.append("- 无变化")
    lines += [
        "",
        "## 核实后未收录",
        "",
    ]
    for item in registry.get("excluded_after_check", []):
        lines.append(f"- **{item['name']}**：{item['result']}")
    lines += [
        "",
        "## 自动更新",
        "",
        "`aggregate.py` 每 12 小时重新验证全部注册源，更新 `list.json` 与本页。状态变化、源包 MD5 变化会记录在清单的 `changes` 字段。",
        "",
        "源由各自作者维护，本仓库只做地址与内容校验，不保证站内片源质量。只添加你信任的源。",
        "",
    ]
    return "\n".join(lines)


def atomic_write(path: Path, content: str) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8")
    temp.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    registry = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    previous = load_previous()
    keep_body = os.environ.get("GITHUB_ACTIONS") == "true"
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        sources = list(executor.map(lambda source: validate_source(source, keep_body), registry["sources"]))

    order = {"alive": 0, "unconfirmed": 1, "dead": 2}
    # Stable sort keeps the curated registry order within each status.
    sources.sort(key=lambda item: order[item["status"]])
    changes = add_changes(sources, previous)
    generated = now_cst()
    summary = {
        "total": len(sources),
        "alive": sum(1 for source in sources if source["status"] == "alive"),
        "unconfirmed": sum(1 for source in sources if source["status"] == "unconfirmed"),
        "dead": sum(1 for source in sources if source["status"] == "dead"),
    }
    data = {
        "name": "猫爪 JS 源聚合",
        "generated_at": generated.strftime("%Y-%m-%d %H:%M:%S"),
        "timezone": "Asia/Shanghai",
        "validation": {
            "level": "address_and_js_content",
            "runtime_executed": False,
            "detail": "地址可达 + JS 内容/MD5 校验；未实跑不可信 JS，site_count 为 null。",
        },
        "summary": summary,
        "changes": changes,
        "sources": sources,
    }
    atomic_write(LIST_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    atomic_write(README_PATH, render_readme(data, registry))
    print(json.dumps({"generated_at": data["generated_at"], "summary": summary, "changes": changes}, ensure_ascii=False))
    for source in sources:
        print(
            f"{source['status_label']}\t{source['name']}\t{human_size(source.get('size'))}\t"
            f"{source.get('md5') or '-'}\t{source['fill_url']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
