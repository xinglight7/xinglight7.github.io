#!/usr/bin/env python3
"""VPN / IP purity checker with a local Windows GUI."""

from __future__ import annotations

import argparse
import ctypes
import html
import json
import os
import platform
import queue
import re
import ssl
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

import tkinter as tk
from tkinter import filedialog, messagebox, ttk


APP_TITLE = "VPN / IP 纯度检测"
VERSION = "1.3"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/141.0.0.0 Safari/537.36"
)
REQUEST_TIMEOUT = 20

COLORS = {
    "bg": "#070708",
    "header": "#0b0b0d",
    "surface": "#121215",
    "surface2": "#1d1d22",
    "surface3": "#29292f",
    "text": "#f7f7f5",
    "muted": "#9696a2",
    "accent": "#f7f7f5",
    "success": "#4ade80",
    "warning": "#f5b94f",
    "danger": "#fb7185",
}


def enable_high_dpi() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


@dataclass
class FetchResult:
    status: int
    body: str
    headers: dict[str, str]


@dataclass
class CheckRow:
    category: str
    item: str
    result: str
    detail: str = ""


@dataclass
class CheckReport:
    checked_at: datetime = field(default_factory=datetime.now)
    proxy_used: str = "直连 / TUN"
    exit_ip: str = "未知"
    country: str = "未知"
    region: str = "未知"
    city: str = "未知"
    isp: str = "未知"
    asn: str = "未知"
    dns_ip: str = "未知"
    dns_geo: str = "未知"
    ipv6: str = "未检测到"
    reference_score: int = 0
    grade: str = "检测失败"
    ip_summary: str = "未检测"
    claude_summary: str = "未检测"
    rows: list[CheckRow] = field(default_factory=list)
    technical_log: list[str] = field(default_factory=list)

    def build_text(self) -> str:
        lines = [
            "VPN / IP 纯度检测报告",
            "====================",
            f"检测时间：{self.checked_at:%Y-%m-%d %H:%M:%S}",
            f"代理路径：{self.proxy_used}",
            f"出口 IP：{self.exit_ip}",
            f"位置：{self.country} / {self.region} / {self.city}",
            f"运营商：{self.isp}",
            f"ASN：{self.asn}",
            f"本地参考分：{self.reference_score}/100（{self.grade}）",
            f"IP 结论：{self.ip_summary}",
            f"Claude 结论：{self.claude_summary}",
            f"DNS 解析器：{self.dns_ip}（{self.dns_geo}）",
            f"IPv6：{self.ipv6}",
            "",
            "详细结果",
            "--------",
        ]
        for row in self.rows:
            lines.append(f"[{row.category}] {row.item}：{row.result}")
            if row.detail:
                lines.append(f"  {row.detail}")
        lines.extend(
            [
                "",
                "重要说明",
                "--------",
                "此工具只检查公开 IP 信誉、网络连通性和可见的 Cloudflare/地区限制。",
                "无法访问 Anthropic 内部风控，也不能保证 Claude 账号不会被限制或封禁。",
                "IP 查询服务会看到被查询的出口 IP；报告不包含 Claude 登录凭据。",
            ]
        )
        if self.technical_log:
            lines.extend(["", "技术日志", "--------", *self.technical_log])
        return "\n".join(lines)


@dataclass
class SpeedResult:
    latency_ms: float | None = None
    download_mbps: float | None = None
    upload_mbps: float | None = None
    downloaded_bytes: int = 0
    uploaded_bytes: int = 0
    download_server: str = "OVH"
    upload_server: str = "Cloudflare"
    errors: list[str] = field(default_factory=list)

    def summary(self) -> str:
        download = "--" if self.download_mbps is None else f"{self.download_mbps:.1f}"
        upload = "--" if self.upload_mbps is None else f"{self.upload_mbps:.1f}"
        latency = "--" if self.latency_ms is None else f"{self.latency_ms:.0f}"
        return f"延迟 {latency} ms · 下载 {download} Mbps · 上传 {upload} Mbps"


class SpeedTester:
    DOWNLOAD_URL = "https://proof.ovh.net/files/10Mb.dat"
    LATENCY_URL = "https://proof.ovh.net/files/10Mb.dat"
    UPLOAD_URL = "https://speed.cloudflare.com/__up"

    def __init__(self, progress: Callable[[str], None]) -> None:
        self.progress = progress
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.user_agent = USER_AGENT

    def request(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
    ) -> urllib.response.addinfourl:
        all_headers = {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
        }
        if headers:
            all_headers.update(headers)
        request = urllib.request.Request(url, data=data, headers=all_headers)
        return self.opener.open(request, timeout=60)

    def measure_latency(self) -> float | None:
        self.progress("正在测试网络延迟…")
        samples = []
        for _ in range(5):
            try:
                started = time.perf_counter()
                with self.request(
                    self.LATENCY_URL,
                    headers={"Range": "bytes=0-0", "Cache-Control": "no-cache"},
                ) as response:
                    response.read(2)
                samples.append((time.perf_counter() - started) * 1000)
            except Exception:
                continue
        if not samples:
            return None
        samples.sort()
        if len(samples) >= 5:
            samples = samples[1:-1]
        return sum(samples) / len(samples)

    def measure_download(self) -> tuple[float | None, int]:
        self.progress("正在测试下载速度…")
        total = 5_000_000
        started = time.perf_counter()
        received = 0
        try:
            with self.request(
                self.DOWNLOAD_URL,
                headers={
                    "Range": f"bytes=0-{total - 1}",
                    "Cache-Control": "no-cache",
                },
            ) as response:
                while received < total:
                    chunk = response.read(min(65536, total - received))
                    if not chunk:
                        break
                    received += len(chunk)
        except Exception:
            if received == 0:
                raise
        elapsed = time.perf_counter() - started
        if received == 0 or elapsed <= 0:
            return None, received
        return received * 8 / elapsed / 1_000_000, received

    def measure_upload(self) -> tuple[float | None, int]:
        self.progress("正在测试上传速度…")
        payload = os.urandom(1_000_000)
        started = time.perf_counter()
        try:
            with self.request(
                self.UPLOAD_URL,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Cache-Control": "no-cache",
                },
                data=payload,
            ) as response:
                response.read(16)
        except Exception:
            raise
        elapsed = time.perf_counter() - started
        if elapsed <= 0:
            return None, len(payload)
        return len(payload) * 8 / elapsed / 1_000_000, len(payload)

    def run(self) -> SpeedResult:
        result = SpeedResult()
        try:
            result.latency_ms = self.measure_latency()
        except Exception as exc:
            result.errors.append(f"延迟测试：{exc}")
        try:
            result.download_mbps, result.downloaded_bytes = self.measure_download()
        except Exception as exc:
            result.errors.append(f"下载测试：{exc}")
        try:
            result.upload_mbps, result.uploaded_bytes = self.measure_upload()
        except Exception as exc:
            result.errors.append(f"上传测试：{exc}")
        self.progress("测速完成")
        return result


def system_proxy() -> str:
    """Return the current Windows HTTPS/HTTP proxy without opening a connection."""
    try:
        proxies = urllib.request.getproxies()
        value = proxies.get("https") or proxies.get("http") or ""
        if value and "://" not in value:
            value = f"http://{value}"
        return value
    except Exception:
        return ""


class CheckEngine:
    def __init__(
        self,
        proxy: str,
        status_callback: Callable[[str], None],
        row_callback: Callable[[CheckRow], None],
    ) -> None:
        self.proxy = proxy.strip()
        self.status_callback = status_callback
        self.row_callback = row_callback
        self.report = CheckReport()
        self.fraud_score: int | None = None
        self.proxycheck_risk: int | None = None
        self.ipquery_risk: int | None = None
        self.vpn_flag = False
        self.proxy_flag = False
        self.tor_flag = False
        self.datacenter_flag = False
        self.dns_mismatch = False
        self.claude_blocked = False
        self.blacklists: set[str] = set()

        if self.proxy:
            self.report.proxy_used = self.proxy
            handlers = [urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy})]
        else:
            self.report.proxy_used = "直连 / TUN"
            handlers = [urllib.request.ProxyHandler({})]
        self.opener = urllib.request.build_opener(*handlers)

    def add(self, category: str, item: str, result: str, detail: str = "") -> None:
        row = CheckRow(category, item, result, detail)
        self.report.rows.append(row)
        self.row_callback(row)

    def status(self, text: str) -> None:
        self.status_callback(text)

    def fetch(self, url: str) -> FetchResult:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
        )
        try:
            with self.opener.open(request, timeout=REQUEST_TIMEOUT) as response:
                body = response.read().decode("utf-8", "replace")
                return FetchResult(
                    response.status,
                    body,
                    {key.lower(): value for key, value in response.headers.items()},
                )
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            return FetchResult(
                exc.code,
                body,
                {key.lower(): value for key, value in exc.headers.items()},
            )

    def run(self) -> CheckReport:
        self.add("环境", "代理路径", self.report.proxy_used, "留空时使用直连或 Clash TUN 的系统路由")
        self.status("正在获取出口 IP…")
        ip = self.get_current_ip()
        if not ip:
            self.report.ip_summary = "无法获取出口 IP，请检查代理端口、Clash 状态和网络连接。"
            self.add("网络", "出口 IP", "失败", self.report.ip_summary)
            return self.report

        self.report.exit_ip = ip
        self.add("网络", "出口 IP", ip, "当前系统流量实际使用的公网出口")
        second_ip = self.get_second_ip()
        if second_ip:
            same = second_ip == ip
            self.add(
                "网络",
                "出口一致性",
                "一致" if same else "不一致",
                f"两个接口均返回 {ip}" if same else f"另一个接口返回 {second_ip}，可能存在轮换或分流",
            )

        self.status("正在查询 IP 归属与风险…")
        self.query_ipwhois(ip)
        self.query_ipquery(ip)
        self.query_proxycheck(ip)
        self.query_scamalytics(ip)
        self.status("正在检查 DNS 与 IPv6…")
        self.query_dns()
        self.query_ipv6()
        self.status("正在检查 Claude / Anthropic 可见限制…")
        self.query_claude()
        self.finalize()
        self.status("检测完成")
        return self.report

    def get_current_ip(self) -> str | None:
        for url in (
            "https://api.ipify.org?format=json",
            "https://api64.ipify.org?format=json",
            "https://ipwho.is/",
        ):
            try:
                response = self.fetch(url)
                if 200 <= response.status < 300:
                    data = json.loads(response.body)
                    if data.get("ip"):
                        return str(data["ip"])
            except Exception as exc:
                self.report.technical_log.append(f"取得 IP 失败：{url} - {exc}")
        return None

    def get_second_ip(self) -> str | None:
        try:
            response = self.fetch("https://ipwho.is/")
            if 200 <= response.status < 300:
                return str(json.loads(response.body).get("ip") or "") or None
        except Exception as exc:
            self.report.technical_log.append(f"出口一致性查询失败：{exc}")
        return None

    def query_ipwhois(self, ip: str) -> None:
        try:
            response = self.fetch(f"https://ipwho.is/{urllib.parse.quote(ip)}")
            if not 200 <= response.status < 300:
                return
            data = json.loads(response.body)
            if not data.get("success", False):
                return
            self.report.country = str(data.get("country") or self.report.country)
            self.report.region = str(data.get("region") or self.report.region)
            self.report.city = str(data.get("city") or self.report.city)
            connection = data.get("connection") or {}
            self.report.isp = str(connection.get("isp") or connection.get("org") or self.report.isp)
            if connection.get("asn"):
                self.report.asn = f"AS{connection['asn']}"
            self.add(
                "归属",
                "位置",
                f"{self.report.country} / {self.report.region} / {self.report.city}",
                "基于当前出口 IP 的地理定位",
            )
            self.add(
                "归属",
                "运营商",
                f"{self.report.isp}（{self.report.asn}）",
                "运营商名称和 ASN 由公开数据库返回",
            )
        except Exception as exc:
            self.report.technical_log.append(f"IPWho.is 查询失败：{exc}")

    def query_ipquery(self, ip: str) -> None:
        try:
            response = self.fetch(f"https://api.ipquery.io/{urllib.parse.quote(ip)}")
            if not 200 <= response.status < 300:
                return
            data = json.loads(response.body)
            risk = data.get("risk") or {}
            self.ipquery_risk = as_int(risk.get("risk_score"))
            self.vpn_flag |= bool(risk.get("is_vpn"))
            self.proxy_flag |= bool(risk.get("is_proxy"))
            self.tor_flag |= bool(risk.get("is_tor"))
            self.datacenter_flag |= bool(risk.get("is_datacenter"))
            flags = []
            if self.vpn_flag:
                flags.append("VPN")
            if self.proxy_flag:
                flags.append("代理")
            if self.tor_flag:
                flags.append("Tor")
            if self.datacenter_flag:
                flags.append("数据中心")
            self.add(
                "IP 信誉",
                "IPQuery",
                f"{self.ipquery_risk if self.ipquery_risk is not None else '未知'} / 100",
                "、".join(flags) if flags else "未发现 VPN/代理/Tor 标记",
            )
        except Exception as exc:
            self.report.technical_log.append(f"IPQuery 查询失败：{exc}")

    def query_proxycheck(self, ip: str) -> None:
        try:
            url = f"https://proxycheck.io/v2/{urllib.parse.quote(ip)}?vpn=1&asn=1&risk=1"
            response = self.fetch(url)
            if not 200 <= response.status < 300:
                return
            data = json.loads(response.body)
            record = data.get(ip)
            if not isinstance(record, dict):
                record = next((v for v in data.values() if isinstance(v, dict)), {})
            self.proxycheck_risk = as_int(record.get("risk"))
            proxy_status = str(record.get("proxy") or "未知")
            proxy_type = str(record.get("type") or "未知")
            self.proxy_flag |= proxy_status.lower() != "no"
            self.add(
                "IP 信誉",
                "ProxyCheck",
                f"风险 {self.proxycheck_risk if self.proxycheck_risk is not None else '未知'} / 100",
                f"代理：{proxy_status}；类型：{proxy_type}",
            )
        except Exception as exc:
            self.report.technical_log.append(f"ProxyCheck 查询失败：{exc}")

    def query_scamalytics(self, ip: str) -> None:
        try:
            response = self.fetch(f"https://scamalytics.com/ip/{urllib.parse.quote(ip)}")
            if not 200 <= response.status < 300:
                return
            plain = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", response.body)))
            match = re.search(r"Fraud Score:\s*(\d+)", plain, flags=re.I)
            if match:
                self.fraud_score = int(match.group(1))
            risk_label = "低风险" if "Low Risk" in plain else "高风险" if "High Risk" in plain else "未知"
            for name, present in re.findall(
                r"(Firehol|IP2ProxyLite|IPsum|Spamhaus|X4Bnet Spambot)\s+(Yes|No)",
                plain,
                flags=re.I,
            ):
                if present.lower() == "yes":
                    self.blacklists.add(name)
            vpn_no = "Anonymizing VPN No" in plain
            tor_no = "Tor Exit Node No" in plain
            server_yes = "Server Yes" in plain
            self.vpn_flag |= not vpn_no and "Anonymizing VPN Yes" in plain
            self.tor_flag |= not tor_no and "Tor Exit Node Yes" in plain
            self.datacenter_flag |= server_yes
            detail = [f"评级：{risk_label}"]
            if vpn_no:
                detail.append("匿名 VPN：否")
            if tor_no:
                detail.append("Tor：否")
            if server_yes:
                detail.append("服务器/机房：是")
            detail.append(
                f"公开黑名单：{', '.join(sorted(self.blacklists))}"
                if self.blacklists
                else "公开黑名单：未命中"
            )
            self.add(
                "IP 信誉",
                "Scamalytics",
                str(self.fraud_score) if self.fraud_score is not None else "未解析",
                "；".join(detail),
            )
        except Exception as exc:
            self.report.technical_log.append(f"Scamalytics 查询失败：{exc}")

    def query_dns(self) -> None:
        try:
            response = self.fetch("https://edns.ip-api.com/json")
            if not 200 <= response.status < 300:
                return
            dns = json.loads(response.body).get("dns") or {}
            self.report.dns_ip = str(dns.get("ip") or "未知")
            self.report.dns_geo = str(dns.get("geo") or "未知")
            dns_china = "china" in self.report.dns_geo.lower() or "中国" in self.report.dns_geo
            exit_china = "china" in self.report.country.lower() or "中国" in self.report.country
            self.dns_mismatch = dns_china and not exit_china
            self.add(
                "泄漏",
                "DNS 解析位置",
                "可能不一致" if self.dns_mismatch else "未见明显异常",
                f"{self.report.dns_ip}（{self.report.dns_geo}）",
            )
        except Exception as exc:
            self.report.technical_log.append(f"DNS 检测失败：{exc}")

    def query_ipv6(self) -> None:
        if ":" in self.report.exit_ip:
            self.report.ipv6 = self.report.exit_ip
            self.add(
                "泄漏",
                "IPv6 出口",
                self.report.ipv6,
                "当前代理出口本身就是 IPv6；请确认这是你选择的代理出口",
            )
            return
        try:
            response = self.fetch("https://api6.ipify.org?format=json")
            if 200 <= response.status < 300:
                value = str(json.loads(response.body).get("ip") or "")
                self.report.ipv6 = value if ":" in value else "未检测到"
            self.add(
                "泄漏",
                "IPv6 出口",
                self.report.ipv6,
                "当前未发现可通过代理访问的 IPv6"
                if self.report.ipv6 == "未检测到"
                else "检测到 IPv6；建议在代理设置中禁用 IPv6 以避免绕过",
            )
        except Exception as exc:
            self.report.ipv6 = "未检测到"
            self.add("泄漏", "IPv6 出口", "未检测到", "IPv6 请求失败或代理不支持 IPv6")
            self.report.technical_log.append(f"IPv6 检测失败：{exc}")

    def query_claude(self) -> None:
        challenge = False
        try:
            response = self.fetch("https://claude.ai/")
            body = response.body.lower()
            headers = "\n".join(f"{k}={v}" for k, v in response.headers.items())
            challenge = (
                response.status in (403, 429)
                or "cf-mitigated=challenge" in headers.lower()
                or "just a moment" in body
                or "attention required" in body
                or "enable javascript and cookies to continue" in body
            )
            web_result = (
                "Cloudflare/地区可能拦截"
                if challenge
                else "网页网络可达"
                if 200 <= response.status < 400
                else f"HTTP {response.status}"
            )
            self.add(
                "Claude",
                "网页入口",
                web_result,
                "网页可达不等于账号或 Anthropic 内部风控一定通过",
            )
        except Exception as exc:
            self.claude_blocked = True
            self.add("Claude", "网页入口", "连接失败", str(exc))
            self.report.technical_log.append(f"Claude 网页检测失败：{exc}")

        try:
            response = self.fetch("https://api.anthropic.com/v1/messages")
            body = response.body.lower()
            body_blocked = any(
                marker in body
                for marker in (
                    "unsupported_country_region_territory",
                    "not available in your country",
                    "access denied",
                    "blocked",
                )
            )
            self.claude_blocked |= challenge or body_blocked or response.status == 451
            api_result = (
                "地区/网络访问受限"
                if body_blocked or response.status == 451
                else f"API 可达（HTTP {response.status}，未登录/无密钥属正常）"
                if response.status in (401, 403, 405)
                else f"网络可达（HTTP {response.status}）"
            )
            self.add(
                "Claude",
                "Anthropic API",
                api_result,
                "API 返回 401/403 通常只表示缺少登录凭据，不代表 IP 被永久封禁",
            )
        except Exception as exc:
            self.claude_blocked = True
            self.add("Claude", "Anthropic API", "连接失败", str(exc))
            self.report.technical_log.append(f"Anthropic API 检测失败：{exc}")

        self.report.claude_summary = (
            "检测到可见的 Cloudflare、地区或网络限制。"
            if self.claude_blocked
            else "网络层未见明显阻断，但无法验证 Claude 账号内部风控。"
        )

    def finalize(self) -> None:
        risk_values = [
            value
            for value in (self.fraud_score, self.proxycheck_risk, self.ipquery_risk)
            if value is not None
        ]
        risk = max(risk_values, default=0)
        score = 100
        if risk >= 80:
            score -= 55
        elif risk >= 50:
            score -= 35
        elif risk >= 30:
            score -= 20
        elif risk >= 10:
            score -= 8
        if self.vpn_flag:
            score -= 8
        if self.proxy_flag:
            score -= 8
        if self.tor_flag:
            score -= 25
        if self.datacenter_flag:
            score -= 5
        if self.blacklists:
            score -= min(30, len(self.blacklists) * 10)
        if self.dns_mismatch:
            score -= 10
        if self.claude_blocked:
            score -= 10
        self.report.reference_score = max(0, min(100, score))
        self.report.grade = (
            "优秀"
            if self.report.reference_score >= 90
            else "良好"
            if self.report.reference_score >= 75
            else "一般"
            if self.report.reference_score >= 50
            else "风险较高"
        )

        summary = ["公开信誉风险低" if risk <= 10 else f"最高公开风险 {risk}/100"]
        summary.append("常见黑名单未命中" if not self.blacklists else f"黑名单：{', '.join(sorted(self.blacklists))}")
        if self.vpn_flag:
            summary.append("被标记为 VPN")
        if self.proxy_flag:
            summary.append("被标记为代理")
        if self.tor_flag:
            summary.append("被标记为 Tor")
        if self.datacenter_flag:
            summary.append("数据中心 IP")
        if self.dns_mismatch:
            summary.append("DNS 位置可能与出口不一致")
        self.report.ip_summary = "；".join(summary)
        self.add(
            "结论",
            "本地参考分",
            f"{self.report.reference_score}/100（{self.report.grade}）",
            "只根据公开检测结果计算，不代表 Claude 或网站内部风控评分",
        )


def as_int(value: object) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class ScoreGauge(tk.Canvas):
    def __init__(self, parent: tk.Widget, size: int = 136) -> None:
        super().__init__(
            parent,
            width=size,
            height=size,
            bg=COLORS["surface"],
            highlightthickness=0,
            borderwidth=0,
        )
        self.size = size
        self.set_score(0, "等待检测")

    def set_score(self, score: int, grade: str) -> None:
        self.delete("all")
        pad = 14
        end = self.size - pad
        self.create_oval(
            pad,
            pad,
            end,
            end,
            outline=COLORS["surface2"],
            width=10,
        )
        color = (
            COLORS["success"]
            if score >= 90
            else "#84cc16"
            if score >= 75
            else COLORS["warning"]
            if score >= 50
            else COLORS["danger"]
        )
        if score > 0:
            self.create_arc(
                pad,
                pad,
                end,
                end,
                start=90,
                extent=-(360 * score / 100),
                style="arc",
                outline=color,
                width=10,
            )
        self.create_text(
            self.size / 2,
            self.size / 2 - 7,
            text=str(score) if score else "--",
            fill=COLORS["text"],
            font=("Microsoft YaHei UI", 25, "bold"),
        )
        self.create_text(
            self.size / 2,
            self.size / 2 + 28,
            text=grade,
            fill=color if score else COLORS["muted"],
            font=("Microsoft YaHei UI", 9, "bold"),
        )


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_TITLE} v{VERSION}")
        self.geometry("1180x820")
        self.minsize(1000, 700)
        self.configure(bg=COLORS["bg"])
        self.tk.call("tk", "scaling", max(1.333, self.winfo_fpixels("1i") / 72))
        self.option_add("*tearOff", False)
        self.report: CheckReport | None = None
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.worker: threading.Thread | None = None
        self.speed_worker: threading.Thread | None = None
        self.font = ("Microsoft YaHei UI", 10)
        self._icon_small: tk.PhotoImage | None = None
        self._apply_window_icon()
        self._configure_styles()
        self._build_ui()
        self._set_proxy(system_proxy())
        self.after(80, self._poll_events)
        self.after(120, self._show_in_front)

    def _apply_window_icon(self) -> None:
        base = Path(__file__).resolve().parent
        png = base / "app_icon_64.png"
        ico = base / "app_icon.ico"
        try:
            if png.exists():
                self._icon_small = tk.PhotoImage(file=str(png))
                self.iconphoto(True, self._icon_small)
            if ico.exists():
                self.iconbitmap(default=str(ico))
        except Exception:
            pass

    def _show_in_front(self) -> None:
        self.deiconify()
        self.lift()
        self.focus_force()
        self.attributes("-topmost", True)
        self.after(700, lambda: self.attributes("-topmost", False))

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "TNotebook",
            background=COLORS["bg"],
            borderwidth=0,
        )
        style.configure(
            "TNotebook.Tab",
            background=COLORS["surface"],
            foreground=COLORS["muted"],
            padding=(18, 8),
            font=self.font,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", COLORS["surface2"])],
            foreground=[("selected", COLORS["text"])],
        )
        style.configure(
            "Treeview",
            background=COLORS["surface"],
            fieldbackground=COLORS["surface"],
            foreground=COLORS["text"],
            rowheight=34,
            font=self.font,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background=COLORS["surface2"],
            foreground=COLORS["text"],
            font=("Microsoft YaHei UI", 10, "bold"),
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", "#1d4ed8")],
            foreground=[("selected", COLORS["text"])],
        )
        style.configure(
            "Horizontal.TProgressbar",
            background=COLORS["accent"],
            troughcolor=COLORS["surface"],
            borderwidth=0,
        )

    def _build_ui(self) -> None:
        shell = tk.Frame(self, bg=COLORS["bg"])
        shell.pack(fill="both", expand=True)

        sidebar = tk.Frame(shell, bg=COLORS["header"], width=218)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand = tk.Frame(sidebar, bg=COLORS["header"])
        brand.pack(fill="x", padx=20, pady=(24, 28))
        if self._icon_small is not None:
            tk.Label(
                brand,
                image=self._icon_small,
                bg=COLORS["header"],
                borderwidth=0,
            ).pack(anchor="w")
        tk.Label(
            brand,
            text="PURITY MONITOR",
            bg=COLORS["header"],
            fg=COLORS["text"],
            font=("Segoe UI Semibold", 14, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(12, 1))
        tk.Label(
            brand,
            text="猫眼网络检测",
            bg=COLORS["header"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        ).pack(fill="x")

        self.nav_items: dict[str, tuple[tk.Frame, tk.Frame, tk.Label]] = {}
        nav_specs = [
            ("overview", "概览", "01"),
            ("report", "完整报告", "02"),
            ("speed", "网络测速", "03"),
            ("help", "检测说明", "04"),
        ]
        for key, title, number in nav_specs:
            nav = tk.Frame(sidebar, bg=COLORS["header"], height=46, cursor="hand2")
            nav.pack(fill="x", padx=12, pady=2)
            nav.pack_propagate(False)
            bar = tk.Frame(nav, bg=COLORS["header"], width=3)
            bar.pack(side="left", fill="y", padx=(0, 12))
            label = tk.Label(
                nav,
                text=f"{number}    {title}",
                bg=COLORS["header"],
                fg=COLORS["muted"],
                font=("Microsoft YaHei UI", 10),
                anchor="w",
                cursor="hand2",
            )
            label.pack(side="left", fill="both", expand=True)
            for widget in (nav, bar, label):
                widget.bind("<Button-1>", lambda _event, page=key: self._show_page(page))
            self.nav_items[key] = (nav, bar, label)

        sidebar_footer = tk.Frame(sidebar, bg=COLORS["header"])
        sidebar_footer.pack(side="bottom", fill="x", padx=20, pady=20)
        tk.Frame(sidebar_footer, bg=COLORS["surface2"], height=1).pack(fill="x", pady=(0, 12))
        tk.Label(
            sidebar_footer,
            text="本地检测 · 不上传报告",
            bg=COLORS["header"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 8),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            sidebar_footer,
            text=f"VERSION {VERSION}",
            bg=COLORS["header"],
            fg="#666672",
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        main = tk.Frame(shell, bg=COLORS["bg"])
        main.pack(side="left", fill="both", expand=True)

        topbar = tk.Frame(main, bg=COLORS["bg"], height=76)
        topbar.pack(fill="x", padx=28, pady=(18, 8))
        topbar.pack_propagate(False)
        tk.Label(
            topbar,
            text="网络纯净度",
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=("Microsoft YaHei UI", 22, "bold"),
            anchor="w",
        ).pack(side="left", anchor="n")
        tk.Label(
            topbar,
            text="检测出口信誉、DNS 泄漏与 Claude 网络可用性",
            bg=COLORS["bg"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        ).pack(side="left", padx=(16, 0), pady=(9, 0), anchor="n")

        self.status_var = tk.StringVar(value="准备就绪")
        self.status_label = tk.Label(
            topbar,
            textvariable=self.status_var,
            bg=COLORS["header"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            padx=14,
            pady=8,
        )
        self.status_label.pack(side="right", anchor="n")

        controls = tk.Frame(
            main,
            bg=COLORS["surface"],
            highlightbackground=COLORS["surface2"],
            highlightthickness=1,
        )
        controls.pack(fill="x", padx=28, pady=(0, 12))
        grid = tk.Frame(controls, bg=COLORS["surface"])
        grid.pack(fill="both", expand=True, padx=16, pady=12)
        grid.columnconfigure(0, weight=1)
        tk.Label(
            grid,
            text="代理地址  /  留空时使用 TUN 或直连",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 5))
        self.proxy_var = tk.StringVar()
        self.proxy_entry = tk.Entry(
            grid,
            textvariable=self.proxy_var,
            bg=COLORS["bg"],
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            relief="flat",
            font=self.font,
            highlightbackground=COLORS["surface2"],
            highlightcolor=COLORS["text"],
            highlightthickness=1,
        )
        self.proxy_entry.grid(row=1, column=0, sticky="ew", padx=(0, 8), ipady=7)
        self._button(grid, "读取代理", self._read_proxy, primary=False).grid(
            row=1, column=1, padx=(0, 8)
        )
        self.check_button = self._button(grid, "开始检测", self.start_check, primary=True)
        self.check_button.grid(row=1, column=2)

        footer = tk.Frame(grid, bg=COLORS["surface"])
        footer.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(9, 0))
        footer.columnconfigure(0, weight=1)
        self.progress = ttk.Progressbar(footer, mode="determinate", maximum=100)
        self.progress.grid(row=0, column=0, sticky="ew", padx=(0, 12))
        action_bar = tk.Frame(footer, bg=COLORS["surface"])
        action_bar.grid(row=0, column=1, sticky="e")
        self._button(action_bar, "复制", self.copy_report, primary=False).pack(side="left", padx=3)
        self._button(action_bar, "保存", self.save_report, primary=False).pack(side="left", padx=3)
        self._button(action_bar, "打开 Claude", self.open_claude, primary=False).pack(side="left", padx=(3, 0))

        self.page_host = tk.Frame(main, bg=COLORS["bg"])
        self.page_host.pack(fill="both", expand=True, padx=28, pady=(0, 24))
        self.pages: dict[str, tk.Frame] = {}
        self._build_summary_tab()
        self._build_report_tab()
        self._build_speed_tab()
        self._build_help_tab()
        self._show_page("overview")

    def _show_page(self, page_name: str) -> None:
        for page in self.pages.values():
            page.pack_forget()
        self.pages[page_name].pack(fill="both", expand=True)
        for key, (nav, bar, label) in self.nav_items.items():
            active = key == page_name
            background = COLORS["surface"] if active else COLORS["header"]
            nav.configure(bg=background)
            bar.configure(bg=COLORS["text"] if active else background)
            label.configure(
                bg=background,
                fg=COLORS["text"] if active else COLORS["muted"],
                font=("Microsoft YaHei UI", 10, "bold" if active else "normal"),
            )

    def _button(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None],
        primary: bool,
    ) -> tk.Button:
        bg = COLORS["text"] if primary else COLORS["surface2"]
        hover = "#dededb" if primary else COLORS["surface3"]
        fg = "#080809" if primary else COLORS["text"]
        button = tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=hover,
            activeforeground=fg,
            relief="flat",
            borderwidth=0,
            cursor="hand2",
            font=("Microsoft YaHei UI", 9, "bold" if primary else "normal"),
            padx=14,
            pady=7,
        )
        button.bind("<Enter>", lambda _event: button.configure(bg=hover))
        button.bind("<Leave>", lambda _event: button.configure(bg=bg))
        return button

    def _build_summary_tab(self) -> None:
        page = tk.Frame(self.page_host, bg=COLORS["bg"])
        self.pages["overview"] = page
        body = tk.Frame(page, bg=COLORS["bg"])
        body.pack(fill="both", expand=True)

        strip = tk.Frame(body, bg=COLORS["bg"], height=190)
        strip.pack(fill="x", pady=(0, 12))
        strip.pack_propagate(False)
        for column in range(3):
            strip.grid_columnconfigure(column, weight=1, uniform="summary")
        strip.grid_rowconfigure(0, weight=1)

        ip_card = tk.Frame(
            strip,
            bg=COLORS["surface"],
            highlightbackground=COLORS["surface2"],
            highlightthickness=1,
        )
        score_card = tk.Frame(
            strip,
            bg=COLORS["surface"],
            highlightbackground=COLORS["surface2"],
            highlightthickness=1,
        )
        claude_card = tk.Frame(
            strip,
            bg=COLORS["surface"],
            highlightbackground=COLORS["surface2"],
            highlightthickness=1,
        )
        ip_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        score_card.grid(row=0, column=1, sticky="nsew", padx=6)
        claude_card.grid(row=0, column=2, sticky="nsew", padx=(6, 0))

        self.ip_label = self._metric(ip_card, "出口 IP", "等待检测", 17, COLORS["text"])
        self.location_label = self._metric(ip_card, "", "位置和运营商将在这里显示", 10, COLORS["muted"])
        tk.Label(
            score_card,
            text="安全评分",
            bg=COLORS["surface"],
            fg=COLORS["accent"],
            font=("Microsoft YaHei UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 0))
        self.gauge = ScoreGauge(score_card, 136)
        self.gauge.pack(pady=(0, 1))
        self.score_label = tk.Label(
            score_card,
            text="公开 IP 信誉参考分",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
        )
        self.score_label.pack()
        self.claude_label = self._metric(claude_card, "Claude 可见检测", "尚未检测", 12, COLORS["muted"])
        self._metric(claude_card, "", "仅检测网络入口，不代表账号风控", 9, COLORS["muted"])

        summary = tk.Frame(body, bg=COLORS["surface"], width=315)
        summary.pack(side="left", fill="y", padx=(0, 12))
        summary.pack_propagate(False)
        self.risk_label = self._metric(summary, "IP 风险摘要", "尚未检测", 11, COLORS["text"])
        self.dns_label = self._metric(summary, "DNS / IPv6", "尚未检测", 10, COLORS["muted"])
        self._info_card(
            summary,
            "检查范围",
            "Scamalytics、ProxyCheck、IPQuery\n"
            "VPN/代理/Tor/机房标记\n"
            "常见黑名单、DNS 与 IPv6\n"
            "Claude 网页和 Anthropic API",
        )
        self._info_card(
            summary,
            "重要提示",
            "网页可访问不等于 Claude 账号一定安全。\n"
            "Anthropic 内部风控无法对外查询。",
        )

        table_frame = tk.Frame(body, bg=COLORS["surface"])
        table_frame.pack(side="left", fill="both", expand=True)
        columns = ("category", "item", "result", "detail")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        self.tree.heading("category", text="类别")
        self.tree.heading("item", text="项目")
        self.tree.heading("result", text="结果")
        self.tree.heading("detail", text="说明")
        self.tree.column("category", width=80, anchor="w")
        self.tree.column("item", width=135, anchor="w")
        self.tree.column("result", width=180, anchor="w")
        self.tree.column("detail", width=330, anchor="w")
        y_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.tree.tag_configure("good", foreground="#86efac")
        self.tree.tag_configure("warn", foreground="#fcd34d")
        self.tree.tag_configure("bad", foreground="#fca5a5")

    def _metric(
        self,
        parent: tk.Widget,
        title: str,
        value: str,
        size: int,
        color: str,
    ) -> tk.Label:
        if title:
            tk.Label(
                parent,
                text=title,
                bg=COLORS["surface"],
                fg=COLORS["accent"],
                font=("Microsoft YaHei UI", 9, "bold"),
                anchor="w",
            ).pack(fill="x", padx=18, pady=(17, 2))
        label = tk.Label(
            parent,
            text=value,
            bg=COLORS["surface"],
            fg=color,
            font=("Microsoft YaHei UI", size, "bold"),
            justify="left",
            anchor="w",
            wraplength=276,
        )
        label.pack(fill="x", padx=18, pady=(1, 4))
        return label

    def _info_card(self, parent: tk.Widget, title: str, text: str) -> None:
        tk.Label(
            parent,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["accent"],
            font=("Microsoft YaHei UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x", padx=18, pady=(16, 3))
        tk.Label(
            parent,
            text=text,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            justify="left",
            anchor="w",
            wraplength=276,
        ).pack(fill="x", padx=18)

    def _build_report_tab(self) -> None:
        page = tk.Frame(self.page_host, bg=COLORS["bg"])
        self.pages["report"] = page
        self.report_text = tk.Text(
            page,
            bg="#020617",
            fg="#e2e8f0",
            insertbackground="#e2e8f0",
            relief="flat",
            wrap="word",
            font=("Consolas", 10),
            padx=18,
            pady=16,
        )
        scroll = ttk.Scrollbar(page, orient="vertical", command=self.report_text.yview)
        self.report_text.configure(yscrollcommand=scroll.set)
        self.report_text.pack(side="left", fill="both", expand=True, padx=(14, 0), pady=14)
        scroll.pack(side="right", fill="y", pady=14, padx=(0, 14))
        self.report_text.insert("1.0", "点击“开始检测”生成报告。")
        self.report_text.configure(state="disabled")

    def _build_speed_tab(self) -> None:
        page = tk.Frame(self.page_host, bg=COLORS["bg"])
        self.pages["speed"] = page

        intro = tk.Frame(page, bg=COLORS["bg"])
        intro.pack(fill="x", pady=(2, 16))
        tk.Label(
            intro,
            text="原始网络测速",
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=("Microsoft YaHei UI", 17, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            intro,
            text="测速会绕过系统代理。为了得到真实宽带结果，请先关闭 Clash、VPN 和 TUN 模式。",
            bg=COLORS["bg"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        cards = tk.Frame(page, bg=COLORS["bg"])
        cards.pack(fill="x", pady=(0, 16))
        for column in range(3):
            cards.grid_columnconfigure(column, weight=1, uniform="speed")

        def metric_card(column: int, title: str, unit: str) -> tuple[tk.Label, tk.Frame]:
            card = tk.Frame(
                cards,
                bg=COLORS["surface"],
                highlightbackground=COLORS["surface2"],
                highlightthickness=1,
            )
            card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 7, 0 if column == 2 else 7))
            tk.Label(
                card,
                text=title,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=("Microsoft YaHei UI", 9, "bold"),
                anchor="w",
            ).pack(fill="x", padx=18, pady=(15, 2))
            value = tk.Label(
                card,
                text="--",
                bg=COLORS["surface"],
                fg=COLORS["text"],
                font=("Segoe UI Semibold", 28, "bold"),
                anchor="w",
            )
            value.pack(fill="x", padx=18)
            tk.Label(
                card,
                text=unit,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=("Microsoft YaHei UI", 9),
                anchor="w",
            ).pack(fill="x", padx=18, pady=(0, 16))
            return value, card

        self.speed_latency_value, _ = metric_card(0, "网络延迟", "毫秒 / ms")
        self.speed_download_value, _ = metric_card(1, "下载速度", "Mbps")
        self.speed_upload_value, _ = metric_card(2, "上传速度", "Mbps")

        action_card = tk.Frame(
            page,
            bg=COLORS["surface"],
            highlightbackground=COLORS["surface2"],
            highlightthickness=1,
        )
        action_card.pack(fill="x")
        action_inner = tk.Frame(action_card, bg=COLORS["surface"])
        action_inner.pack(fill="x", padx=18, pady=16)
        action_inner.columnconfigure(0, weight=1)

        self.speed_status_var = tk.StringVar(
            value="系统代理当前已开启，请先关闭 VPN/TUN 后再测速。"
            if system_proxy()
            else "可以进行原始直连测速。"
        )
        tk.Label(
            action_inner,
            textvariable=self.speed_status_var,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=(0, 12))
        self.speed_button = self._button(
            action_inner,
            "开始测速",
            self.start_speed_test,
            primary=True,
        )
        self.speed_button.grid(row=0, column=1, rowspan=2, sticky="e")
        self.speed_progress = ttk.Progressbar(
            action_inner,
            mode="determinate",
            maximum=100,
        )
        self.speed_progress.grid(row=1, column=0, sticky="ew", pady=(10, 0), padx=(0, 12))

        note = tk.Frame(page, bg=COLORS["bg"])
        note.pack(fill="x", pady=(18, 0))
        tk.Label(
            note,
            text="测试说明",
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=("Microsoft YaHei UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            note,
            text=(
                "延迟：连接 OVH 测速服务器的往返时间（5 次取中间值）\n"
                "下载：通过 OVH 下载 5 MB 数据\n"
                "上传：向 Cloudflare 上传 1 MB 随机数据\n"
                "测速使用独立直连连接，但 TUN 模式仍可能接管系统路由。"
            ),
            bg=COLORS["bg"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9),
            justify="left",
            anchor="nw",
        ).pack(fill="x", pady=(7, 0))

    def _build_help_tab(self) -> None:
        page = tk.Frame(self.page_host, bg=COLORS["bg"])
        self.pages["help"] = page
        text = (
            "检测内容\n"
            "• 当前系统代理、出口 IP 与位置\n"
            "• IPQuery、ProxyCheck、Scamalytics 公开信誉\n"
            "• 常见公开黑名单、VPN、代理、Tor、机房标记\n"
            "• DNS 解析位置与出口国家是否一致\n"
            "• IPv6 是否存在潜在绕过\n"
            "• Claude 网页是否出现 Cloudflare/地区拦截\n"
            "• Anthropic API 的网络可达性\n"
            "• 关闭 VPN/TUN 后测试直连延迟、下载和上传速度\n\n"
            "重要限制\n"
            "• Anthropic 的内部账号风控和封禁模型不可公开查询。\n"
            "• API 返回 401/403 常常只是因为没有登录或 API Key。\n"
            "• 网页网络可达不代表账号、设备指纹或支付方式一定安全。\n"
            "• 本工具不会登录 Claude、创建账号、绕过验证码或修改 VPN 配置。\n"
            "• 第三方信誉站点返回的结果可能存在延迟和误判。\n"
        )
        label = tk.Label(
            page,
            text=text,
            bg=COLORS["bg"],
            fg="#e2e8f0",
            font=("Microsoft YaHei UI", 10),
            justify="left",
            anchor="nw",
        )
        label.pack(fill="both", expand=True, padx=28, pady=22)

    def _read_proxy(self) -> None:
        value = system_proxy()
        self._set_proxy(value)
        self._set_status("已读取系统代理：" + value if value else "系统代理未启用，将按 TUN/直连模式检测")

    def _set_proxy(self, value: str) -> None:
        self.proxy_var.set(value)

    def start_speed_test(self) -> None:
        if self.speed_worker and self.speed_worker.is_alive():
            return
        self._show_page("speed")
        self.speed_button.configure(state="disabled")
        self.speed_latency_value.configure(text="--")
        self.speed_download_value.configure(text="--")
        self.speed_upload_value.configure(text="--")
        self.speed_progress.configure(mode="indeterminate")
        self.speed_progress.start(12)
        self.speed_status_var.set(
            "正在绕过系统代理进行直连测速；如 TUN 仍开启，请关闭后重新测试。"
            if system_proxy()
            else "正在进行直连测速，请保持网络空闲…"
        )
        self.speed_worker = threading.Thread(target=self._speed_worker, daemon=True)
        self.speed_worker.start()

    def _speed_worker(self) -> None:
        try:
            tester = SpeedTester(
                lambda text: self.events.put(("speed_status", text))
            )
            result = tester.run()
            self.events.put(("speed_done", result))
        except Exception as exc:
            self.events.put(("speed_error", exc))

    def start_check(self) -> None:
        if self.worker and self.worker.is_alive():
            return
        self.check_button.configure(state="disabled")
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._set_report_text("")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)
        self._set_status("开始检测…")
        proxy = self.proxy_var.get().strip()
        self.worker = threading.Thread(target=self._worker, args=(proxy,), daemon=True)
        self.worker.start()

    def _worker(self, proxy: str) -> None:
        try:
            engine = CheckEngine(
                proxy,
                lambda text: self.events.put(("status", text)),
                lambda row: self.events.put(("row", row)),
            )
            report = engine.run()
            self.events.put(("done", report))
        except Exception as exc:
            self.events.put(("error", exc))

    def _poll_events(self) -> None:
        try:
            while True:
                event, payload = self.events.get_nowait()
                if event == "status":
                    self._set_status(str(payload))
                elif event == "row":
                    row = payload
                    result_text = str(row.result)
                    tag = (
                        "bad"
                        if any(word in result_text for word in ("失败", "受限", "不一致", "拦截"))
                        else "warn"
                        if any(word in result_text for word in ("可能", "未知", "HTTP 4"))
                        else "good"
                    )
                    self.tree.insert(
                        "",
                        "end",
                        values=(row.category, row.item, row.result, row.detail),
                        tags=(tag,),
                    )
                elif event == "done":
                    self._finish(payload)
                elif event == "error":
                    self._fail(payload)
                elif event == "speed_status":
                    self.speed_status_var.set(str(payload))
                elif event == "speed_done":
                    self._finish_speed(payload)
                elif event == "speed_error":
                    self._fail_speed(payload)
        except queue.Empty:
            pass
        self.after(80, self._poll_events)

    def _finish(self, report: CheckReport) -> None:
        self.report = report
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.check_button.configure(state="normal")
        self.gauge.set_score(report.reference_score, report.grade)
        self.score_label.configure(text=f"公开 IP 信誉参考分 · {report.reference_score}/100")
        self.ip_label.configure(text=report.exit_ip)
        self.location_label.configure(
            text=f"{report.country} / {report.region} / {report.city}\n{report.isp} · {report.asn}"
        )
        self.claude_label.configure(
            text=report.claude_summary,
            fg=COLORS["success"] if "未见明显阻断" in report.claude_summary else COLORS["danger"],
        )
        self.risk_label.configure(text=report.ip_summary)
        self.dns_label.configure(
            text=f"DNS：{report.dns_ip}\n{report.dns_geo}\nIPv6：{report.ipv6}"
        )
        self._set_report_text(report.build_text())
        self._set_status(f"检测完成：IP 信誉 {report.grade}；{report.claude_summary}")

    def _finish_speed(self, result: SpeedResult) -> None:
        self.speed_progress.stop()
        self.speed_progress.configure(mode="determinate", value=0)
        self.speed_button.configure(state="normal")
        self.speed_latency_value.configure(
            text="--" if result.latency_ms is None else f"{result.latency_ms:.0f}"
        )
        self.speed_download_value.configure(
            text="--" if result.download_mbps is None else f"{result.download_mbps:.1f}"
        )
        self.speed_upload_value.configure(
            text="--" if result.upload_mbps is None else f"{result.upload_mbps:.1f}"
        )
        if result.errors:
            self.speed_status_var.set(
                result.summary() + "；部分项目失败：" + "；".join(result.errors)
            )
        else:
            self.speed_status_var.set(
                result.summary() + "。请确认测速期间 VPN/TUN 已关闭。"
            )
        self._set_status("网络测速完成")

    def _fail_speed(self, error: Exception) -> None:
        self.speed_progress.stop()
        self.speed_progress.configure(mode="determinate", value=0)
        self.speed_button.configure(state="normal")
        self.speed_status_var.set(f"测速失败：{error}")
        self._set_status(f"测速失败：{error}")

    def _fail(self, error: Exception) -> None:
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.check_button.configure(state="normal")
        self._set_status(f"检测失败：{error}")
        messagebox.showerror("检测失败", str(error), parent=self)

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)
        if "失败" in text or "错误" in text or "受限" in text:
            color = COLORS["danger"]
        elif "完成" in text or "已复制" in text or "已保存" in text:
            color = COLORS["success"]
        else:
            color = COLORS["muted"]
        self.status_label.configure(fg=color)

    def _set_report_text(self, text: str) -> None:
        self.report_text.configure(state="normal")
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", text or "正在检测…")
        self.report_text.configure(state="disabled")

    def copy_report(self) -> None:
        if not self.report:
            self._set_status("请先开始检测")
            return
        self.clipboard_clear()
        self.clipboard_append(self.report.build_text())
        self._set_status("报告已复制到剪贴板")

    def save_report(self) -> None:
        if not self.report:
            self._set_status("请先开始检测")
            return
        filename = filedialog.asksaveasfilename(
            parent=self,
            defaultextension=".txt",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
            initialfile=f"vpn-purity-{datetime.now():%Y%m%d-%H%M}.txt",
        )
        if filename:
            Path(filename).write_text(self.report.build_text(), encoding="utf-8")
            self._set_status(f"报告已保存：{filename}")

    def open_claude(self) -> None:
        webbrowser.open("https://claude.ai/")


def run_cli(args: argparse.Namespace) -> int:
    proxy = "" if args.direct else (args.proxy or system_proxy())
    report = CheckEngine(proxy, lambda _text: None, lambda _row: None).run()
    text = report.build_text()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"报告已保存：{args.output}")
    else:
        print(text)
    return 0 if report.exit_ip != "未知" else 2


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VPN / IP purity checker")
    parser.add_argument("--cli", action="store_true", help="run without GUI")
    parser.add_argument("--direct", action="store_true", help="ignore system proxy")
    parser.add_argument("--proxy", default="", help="HTTP proxy, for example http://127.0.0.1:10808")
    parser.add_argument("--output", default="", help="save the report to a text file")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.cli:
        raise SystemExit(run_cli(args))
    enable_high_dpi()
    try:
        app = App()
        app.mainloop()
    except Exception:
        log_path = Path(__file__).with_name("startup-error.log")
        log_path.write_text(traceback.format_exc(), encoding="utf-8")
        try:
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror(
                "VPN 纯度检测启动失败",
                f"启动失败，错误已写入：\n{log_path}\n\n{traceback.format_exc(limit=3)}",
                parent=root,
            )
            root.destroy()
        except Exception:
            pass


if __name__ == "__main__":
    main()
