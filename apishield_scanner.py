#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APIShield Scanner - Professional API Blackbox Testing Tool

Author: 0x66安全 Team
WeChat Official Account: 0x66安全 (ID: gh_e7b0ebced3de)
Version: 1.1.0
GitHub: https://github.com/0x66-security/apisheild-scanner

Purpose:
- Blackbox API discovery, manual testing, automated path scanning,
  authorization comparison, CORS checking, sensitive data detection,
  and report generation within authorized scope.
- Supports both GUI and CLI modes.

Security Principles:
1. Default to GET/HEAD/OPTIONS only, no active POST/PUT/PATCH/DELETE.
2. Restrict to same-domain as base-url to avoid scanning third-party targets.
3. Support concurrency, timeout, delay, retry, proxy, and TLS verification control.
4. Support Authorization/Cookie/public headers for authorized testing.
5. Risk markers are automated hints only, not vulnerability conclusions - manual review required.

CLI Examples:
python apishield_scanner.py --cli --targets https://example.com --auth-header "Bearer xxxxx"
python apishield_scanner.py --cli --targets https://example.com --proxy http://127.0.0.1:8080 --no-verify-tls
python apishield_scanner.py --gui
python apishield_scanner.py  # Show help information

Dependencies:
pip install requests
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
import threading
import queue
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urlencode

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import uuid


# =========================
# 大路径字典生成器
# =========================

CORE_PATHS = [
    # API 根路径 / 版本
    "/api", "/api/", "/api/v1", "/api/v2", "/api/v3", "/api/v4",
    "/rest", "/rest/", "/service", "/services", "/backend-api", "/gateway", "/openapi", "/open-api",
    "/graphql", "/api/graphql", "/gql",

    # 认证授权
    "/api/login", "/api/auth", "/api/token", "/api/logout", "/api/session", "/api/sessions",
    "/api/user", "/api/users", "/api/me", "/api/profile", "/api/account", "/api/accounts",
    "/login", "/logout", "/signin", "/signup", "/register", "/oauth", "/oauth/token",
    "/sso", "/cas", "/auth", "/auth/login", "/auth/token", "/auth/logout",

    # 文档 / 调试入口
    "/swagger", "/swagger/", "/swagger-ui", "/swagger-ui/", "/swagger-ui.html",
    "/swagger-resources", "/api-docs", "/api/docs", "/docs", "/redoc", "/openapi.json", "/swagger.json",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs", "/doc.html", "/knife4j", "/knife4j/",
    "/webjars/swagger-ui/index.html",

    # 健康检查 / 运维接口
    "/health", "/status", "/version", "/info", "/metrics", "/ping", "/live", "/ready",
    "/api/health", "/api/status", "/api/version", "/api/info", "/api/metrics",
    "/actuator", "/actuator/", "/actuator/health", "/actuator/info", "/actuator/env",
    "/actuator/metrics", "/actuator/mappings", "/actuator/beans", "/actuator/configprops",
    "/actuator/loggers", "/actuator/threaddump", "/actuator/heapdump",

    # 敏感文件 / 配置泄露
    "/robots.txt", "/sitemap.xml", "/.env", "/.env.local", "/.env.production", "/.env.dev", "/.env.test",
    "/config", "/config.json", "/config.yml", "/config.yaml", "/application.yml", "/application.yaml",
    "/application.properties", "/bootstrap.yml", "/bootstrap.properties", "/settings.py",
    "/backup", "/backup/", "/backups", "/dump", "/dump/", "/db", "/database", "/database/",
    "/.git/config", "/.git/HEAD", "/.svn/entries", "/WEB-INF/web.xml", "/server-status",

    # 管理后台 / 中间件常见路径
    "/admin", "/admin/", "/admin/login", "/admin/index", "/administrator", "/manage", "/management",
    "/manager", "/manager/html", "/console", "/dashboard", "/backend", "/system", "/system/login",
    "/nacos", "/nacos/", "/druid", "/druid/", "/grafana", "/grafana/",
    "/kibana", "/prometheus", "/jenkins", "/nexus", "/rabbitmq", "/xxl-job-admin",
]

API_PREFIXES = [
    "", "/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/v3",
    "/rest", "/openapi", "/gateway", "/backend-api", "/service", "/services",
    "/admin/api", "/mobile/api", "/web/api", "/app/api",
]

RESOURCE_NAMES = [
    "user", "users", "account", "accounts", "profile", "role", "roles", "permission", "permissions",
    "menu", "menus", "dept", "department", "departments", "org", "organization",
    "login", "logout", "auth", "token", "session", "captcha", "verify", "password", "reset-password",
    "config", "setting", "settings", "system", "dict", "dictionary", "notice", "notices",
    "message", "messages", "notification", "notifications", "news", "article", "articles",
    "file", "files", "upload", "uploads", "download", "downloads", "image", "images", "avatar",
    "data", "list", "detail", "search", "query", "export", "import", "report", "reports",
    "order", "orders", "product", "products", "goods", "item", "items", "category", "categories",
    "customer", "customers", "client", "clients", "member", "members", "staff", "employee", "employees",
    "log", "logs", "audit", "audits", "event", "events", "task", "tasks", "job", "jobs",
    "tenant", "tenants", "project", "projects", "ticket", "tickets", "comment", "comments",
    "payment", "payments", "pay", "refund", "invoice", "invoices", "bill", "billing",
    "device", "devices", "asset", "assets", "server", "servers", "host", "hosts",
    "monitor", "monitoring", "metric", "metrics", "alert", "alerts",
]

ACTION_NAMES = [
    "", "list", "get", "detail", "info", "search", "query", "page", "tree",
    "create", "add", "save", "update", "edit", "delete", "remove",
    "enable", "disable", "status", "check", "validate", "verify",
    "export", "import", "upload", "download", "sync", "refresh",
]

DOC_PATHS = [
    "/swagger-ui.html", "/swagger/index.html", "/swagger-ui/index.html", "/api-docs",
    "/v2/api-docs", "/v3/api-docs", "/openapi.json", "/swagger.json", "/redoc",
    "/doc.html", "/knife4j", "/knife4j/doc.html", "/api/swagger.json",
]

SENSITIVE_PATHS = [
    "/.env", "/.env.local", "/.env.production", "/.env.dev", "/.env.test",
    "/config.json", "/config.yml", "/config.yaml", "/application.yml", "/application.yaml",
    "/application.properties", "/bootstrap.yml", "/bootstrap.properties",
    "/database.yml", "/db.properties", "/jdbc.properties",
    "/.git/config", "/.git/HEAD", "/.svn/entries", "/WEB-INF/web.xml",
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/db.sql", "/dump.sql",
    "/logs", "/logs/app.log", "/log/app.log", "/error.log", "/debug.log",
]

ADMIN_PATHS = [
    "/admin", "/admin/", "/admin/login", "/admin/index", "/admin/dashboard",
    "/administrator", "/manage", "/management", "/manager", "/manager/html",
    "/console", "/backend", "/dashboard", "/control", "/system", "/sys",
    "/cms", "/portal", "/ops", "/operation", "/monitor",
]


DESTRUCTIVE_METHODS = {
    "POST", "PUT", "PATCH", "DELETE",  # 数据修改类
    "TRACE", "CONNECT", "COPY", "MOVE", "LOCK", "UNLOCK", "PROPFIND", "MKCOL",  # WebDAV/危险类
}


def is_dangerous_method(method: str) -> bool:
    """检查是否为危险方法"""
    return method.upper() in DESTRUCTIVE_METHODS


def normalize_path(path: str) -> str:
    path = (path or "").strip()
    if not path or path.startswith("#"):
        return ""
    if "://" in path:
        return path
    if not path.startswith("/"):
        path = "/" + path
    return path


def parse_targets(targets_input: str, scheme_mode: str = "both") -> List[str]:
    """解析目标列表，支持逗号分隔，自动补全协议
    
    Args:
        targets_input: 目标字符串，支持逗号分隔多个目标
        scheme_mode: 协议模式，'both'(http+https), 'http', 'https'
        
    Returns:
        目标URL列表，已补全协议并去重
        
    Examples:
        >>> parse_targets("192.168.1.10,example.com,https://abc.com", "both")
        ['http://192.168.1.10', 'https://192.168.1.10', 'http://example.com', 'https://example.com', 'https://abc.com']
    """
    if not targets_input or not targets_input.strip():
        return []
    
    result = []
    for target in targets_input.split(","):
        # 去除空格和结尾的 /
        target = target.strip().strip("/")
        if not target:
            continue
        
        # 如果已有协议，原样使用
        if target.startswith("http://") or target.startswith("https://"):
            result.append(target)
        else:
            # 没有协议，根据 scheme_mode 生成
            if scheme_mode == "both":
                result.append(f"http://{target}")
                result.append(f"https://{target}")
            elif scheme_mode == "http":
                result.append(f"http://{target}")
            elif scheme_mode == "https":
                result.append(f"https://{target}")
    
    # 去重，保持顺序
    return list(dict.fromkeys(result))


def generate_builtin_paths(target_count: int = 1000) -> List[str]:
    """生成内置路径字典。默认 1000 条，可扩展到 10000 条。"""
    paths: List[str] = []
    paths.extend(CORE_PATHS)
    paths.extend(DOC_PATHS)
    paths.extend(SENSITIVE_PATHS)
    paths.extend(ADMIN_PATHS)

    # API 资源 + 动作组合
    for prefix in API_PREFIXES:
        for res in RESOURCE_NAMES:
            paths.append(f"{prefix}/{res}")
            paths.append(f"{prefix}/{res}/")
            paths.append(f"{prefix}/{res}/list")
            paths.append(f"{prefix}/{res}/detail")
            paths.append(f"{prefix}/{res}/info")
            paths.append(f"{prefix}/{res}/search")
            paths.append(f"{prefix}/{res}/page")
            paths.append(f"{prefix}/{res}/export")
            paths.append(f"{prefix}/{res}/download")
            paths.append(f"{prefix}/{res}/upload")

    # 动作在前 / 资源在后
    for prefix in API_PREFIXES:
        for action in ["get", "list", "query", "search", "create", "update", "delete", "export", "import"]:
            for res in RESOURCE_NAMES:
                paths.append(f"{prefix}/{action}{res[:1].upper()}{res[1:]}")
                paths.append(f"{prefix}/{action}_{res}")
                paths.append(f"{prefix}/{action}-{res}")

    # ID / 参数型路径，主要用于发现路由行为；不默认附带危险参数
    for prefix in API_PREFIXES:
        for res in RESOURCE_NAMES:
            paths.append(f"{prefix}/{res}/1")
            paths.append(f"{prefix}/{res}/0")
            paths.append(f"{prefix}/{res}/test")
            paths.append(f"{prefix}/{res}/admin")
            paths.append(f"{prefix}/{res}/current")
            paths.append(f"{prefix}/{res}/me")

    # 常见框架和中间件
    middleware = [
        "nacos", "druid", "actuator", "grafana", "kibana", "prometheus", "jenkins", "nexus",
        "rabbitmq", "xxl-job-admin", "solr", "elasticsearch", "eureka", "consul",
        "apollo", "zabbix", "phpmyadmin", "pma",
    ]
    for m in middleware:
        paths.extend([f"/{m}", f"/{m}/", f"/{m}/login", f"/{m}/admin", f"/{m}/console"])

    # 静态和上传目录
    static_dirs = ["static", "assets", "public", "upload", "uploads", "files", "download", "downloads", "img", "image", "images", "css", "js"]
    for d in static_dirs:
        paths.extend([f"/{d}", f"/{d}/", f"/{d}/index.html", f"/{d}/test.txt", f"/{d}/config.json"])

    # 按需补足到 1000/10000：生成更深层 API 路径
    if target_count > len(paths):
        environments = ["dev", "test", "uat", "prod", "stage", "staging", "internal", "private", "public"]
        modules = ["admin", "system", "base", "common", "business", "biz", "core", "open", "internal", "thirdparty"]
        for prefix in API_PREFIXES:
            for env in environments:
                for module in modules:
                    for res in RESOURCE_NAMES:
                        paths.append(f"{prefix}/{env}/{module}/{res}")
                        paths.append(f"{prefix}/{module}/{env}/{res}")
                        paths.append(f"{prefix}/{module}/{res}/list")
                        paths.append(f"{prefix}/{module}/{res}/detail")
                        if len(paths) >= target_count:
                            break
                    if len(paths) >= target_count:
                        break
                if len(paths) >= target_count:
                    break
            if len(paths) >= target_count:
                break

    # 去重、过滤空值、按目标数量截断
    normalized = []
    seen = set()
    for p in paths:
        p = normalize_path(p)
        if p and p not in seen:
            seen.add(p)
            normalized.append(p)
        if len(normalized) >= target_count:
            break
    return normalized


def load_paths(paths_file: Optional[str] = None, target_count: int = 1000) -> List[str]:
    paths = generate_builtin_paths(target_count)
    if paths_file:
        with open(paths_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                p = normalize_path(line)
                if p:
                    paths.append(p)
    return list(dict.fromkeys(paths))


# =========================
# 核心测试引擎
# =========================

SENSITIVE_PATTERNS = {
    "possible_token_or_secret": re.compile(r"(?i)(access[_-]?token|refresh[_-]?token|secret|api[_-]?key|private[_-]?key|password|passwd|pwd|client[_-]?secret)"),
    "jwt_like": re.compile(r"eyJ[a-zA-Z0-9_=-]+\.eyJ[a-zA-Z0-9_=-]+\.[a-zA-Z0-9_=-]+"),
    "email": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "phone_cn_like": re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    "id_card_cn_like": re.compile(r"(?<!\d)\d{17}[0-9Xx](?!\d)"),
    "stack_trace": re.compile(r"(?i)(traceback|stack trace|java\.lang\.|exception|at\s+[\w.$]+\(|org\.springframework|sql syntax|mysql|postgresql|oracle error)"),
}


@dataclass
class ToolConfig:
    base_url: str = ""
    auth_header: str = ""
    cookie: str = ""
    extra_headers: Dict[str, str] = None
    user_agent: str = "Authorized-API-Blackbox-Tester-Merged/1.0"
    proxy: str = ""
    verify_tls: bool = True
    timeout: int = 10
    retries: int = 1
    threads: int = 20
    delay: float = 0.05
    allow_out_of_scope: bool = False
    allow_destructive_methods: bool = False
    output_dir: str = "api_test_output"

    def build_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {}
        headers["User-Agent"] = self.user_agent
        if self.extra_headers:
            headers.update(self.extra_headers)
        if self.auth_header:
            headers["Authorization"] = self.auth_header
        if self.cookie:
            headers["Cookie"] = self.cookie
        if extra:
            headers.update(extra)
        return headers


@dataclass
class TestResult:
    id: str
    time: str
    mode: str
    method: str
    url: str
    status_code: str
    elapsed_ms: int
    content_length: int
    title: str
    content_type: str
    server: str
    location: str
    risk_flags: str
    note: str
    response_sample: str


def parse_header_json_or_lines(text: str) -> Dict[str, str]:
    text = (text or "").strip()
    if not text:
        return {}
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return {str(k): str(v) for k, v in obj.items()}
    except Exception:
        pass

    headers = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise ValueError(f"Header 格式错误，应为 Key: Value：{line}")
        k, v = line.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def parse_header_items(items: Optional[List[str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if not items:
        return headers
    for item in items:
        if ":" not in item:
            raise ValueError(f"Header 格式错误，应为 'Key: Value'：{item}")
        k, v = item.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def build_session(config: ToolConfig) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=config.retries,
        connect=config.retries,
        read=config.retries,
        status=0,
        backoff_factor=0.3,
        allowed_methods=frozenset(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=100, pool_maxsize=100)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.verify = config.verify_tls
    if config.proxy:
        session.proxies.update({"http": config.proxy, "https": config.proxy})
    return session


def build_url(base_url: str, path_or_url: str) -> str:
    path_or_url = (path_or_url or "").strip()
    if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
        return path_or_url
    return urljoin(base_url.rstrip("/") + "/", path_or_url.lstrip("/"))


def in_scope(base_url: str, target_url: str, strict_host: bool = True) -> bool:
    if not strict_host:
        return True
    return urlparse(base_url).hostname == urlparse(target_url).hostname


def extract_title(text: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.I | re.S)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120]


def analyse_response(resp: requests.Response, sample_text: str) -> Tuple[str, str]:
    flags = []
    body_to_check = sample_text[:20000]
    for name, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(body_to_check):
            flags.append(name)

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    if "access-control-allow-origin" in headers_lower:
        acao = headers_lower.get("access-control-allow-origin", "")
        acac = headers_lower.get("access-control-allow-credentials", "")
        if acao == "*" and acac.lower() == "true":
            flags.append("risky_cors_wildcard_credentials")
        else:
            flags.append("cors_enabled")

    missing = []
    for h in ["x-content-type-options", "x-frame-options", "content-security-policy"]:
        if h not in headers_lower:
            missing.append(h)
    note = "missing_security_headers=" + ",".join(missing) if missing else ""
    return ";".join(sorted(set(flags))), note


def test_cors(session: requests.Session, url: str, headers: Dict[str, str], timeout: int) -> List[TestResult]:
    """单独测试 CORS 配置，发送带 Origin 头的请求（测试 OPTIONS 和 GET）"""
    evil_origin = "https://evil.example.com"
    cors_headers = headers.copy()
    cors_headers["Origin"] = evil_origin
    
    results = []
    
    # 测试多种方法：OPTIONS 和 GET
    test_methods = ["OPTIONS", "GET"]
    
    for method in test_methods:
        start = time.time()
        try:
            # 构造请求头
            request_headers = cors_headers.copy()
            
            # OPTIONS 请求需要添加标准的预检头
            if method == "OPTIONS":
                request_headers["Access-Control-Request-Method"] = "GET"
                request_headers["Access-Control-Request-Headers"] = "Authorization, Content-Type"
            
            resp = session.request(
                method=method,
                url=url,
                headers=request_headers,
                timeout=timeout,
                allow_redirects=False
            )
            elapsed = int((time.time() - start) * 1000)
            
            # 分析 CORS 响应头
            cors_flags = []
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            acao = headers_lower.get("access-control-allow-origin", "")
            acac = headers_lower.get("access-control-allow-credentials", "").lower()
            
            # 检查是否反射了恶意 Origin
            if acao == evil_origin:
                cors_flags.append("cors_reflects_origin")
            elif acao == "*":
                cors_flags.append("cors_wildcard")
            
            # 检查是否允许携带凭证
            if acac == "true":
                cors_flags.append("cors_allow_credentials")
            
            # 组合风险标记（按风险等级排序）
            if "cors_wildcard" in cors_flags and "cors_allow_credentials" in cors_flags:
                # 最高风险：通配符 + 凭证
                risk_flags = "risky_cors_wildcard_credentials"
            elif "cors_reflects_origin" in cors_flags and "cors_allow_credentials" in cors_flags:
                # 高风险：反射 Origin + 凭证（更常见的攻击场景）
                risk_flags = "risky_cors_reflects_origin_credentials"
            elif cors_flags:
                # 中等风险：单独的 CORS 问题
                risk_flags = ";".join(cors_flags)
            else:
                # 无风险
                risk_flags = ""
            
            note = f"CORS测试({method}): Origin={evil_origin}, ACAO={acao}, ACAC={acac}"
            
            results.append(TestResult(
                id=str(uuid.uuid4()),
                time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                mode="cors_test",
                method=method,
                url=url,
                status_code=str(resp.status_code),
                elapsed_ms=elapsed,
                content_length=len(resp.content or b""),
                title="",
                content_type=resp.headers.get("Content-Type", ""),
                server=resp.headers.get("Server", ""),
                location=resp.headers.get("Location", ""),
                risk_flags=risk_flags,
                note=note,
                response_sample="",
            ))
        except Exception as exc:
            elapsed = int((time.time() - start) * 1000)
            results.append(TestResult(
                id=str(uuid.uuid4()),
                time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                mode="cors_test",
                method=method,
                url=url,
                status_code="ERROR",
                elapsed_ms=elapsed,
                content_length=0,
                title="",
                content_type="",
                server="",
                location="",
                risk_flags="",
                note=f"CORS测试({method})失败: {str(exc)[:500]}",
                response_sample="",
            ))
    
    return results


def request_once(
    session: requests.Session,
    method: str,
    url: str,
    headers: Dict[str, str],
    timeout: int,
    body: Optional[str] = None,
    mode: str = "request",
) -> TestResult:
    start = time.time()
    method = method.upper()
    try:
        kwargs = {
            "headers": headers,
            "timeout": timeout,
            "allow_redirects": False,
            "stream": True,  # 启用流式读取
        }
        if body is not None and method in DESTRUCTIVE_METHODS:
            content_type = headers.get("Content-Type", headers.get("content-type", ""))
            if "application/json" in content_type.lower():
                kwargs["json"] = json.loads(body) if body.strip() else None
            else:
                kwargs["data"] = body

        resp = session.request(method=method, url=url, **kwargs)
        elapsed = int((time.time() - start) * 1000)
        
        # 只读取前 64KB 响应内容用于分析
        max_body_bytes = 64 * 1024
        raw = b""
        
        try:
            for chunk in resp.iter_content(chunk_size=8192):
                if not chunk:
                    break
                raw += chunk
                if len(raw) >= max_body_bytes:
                    raw = raw[:max_body_bytes]
                    break
        except Exception:
            raw = b""
        
        # 获取 Content-Length 头部
        content_length_header = resp.headers.get("Content-Length")
        if content_length_header and content_length_header.isdigit():
            content_length = int(content_length_header)
        else:
            content_length = len(raw)
        
        content_type = resp.headers.get("Content-Type", "")
        server = resp.headers.get("Server", "")
        location = resp.headers.get("Location", "")

        # 解码响应内容
        try:
            encoding = resp.encoding or "utf-8"
            full_text_for_check = raw.decode(encoding, errors="ignore")[:20000]  # 用于敏感信息检测（扩大到 20000 字符）
            sample_text = full_text_for_check[:2000]  # 用于展示和标题提取
        except Exception:
            full_text_for_check = "<binary or undecodable response>"
            sample_text = "<binary or undecodable response>"

        risk_flags, note = analyse_response(resp, full_text_for_check)  # 使用完整文本进行检测
        title = extract_title(sample_text)  # 使用样本文本提取标题

        return TestResult(
            id=str(uuid.uuid4()),
            time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            mode=mode,
            method=method,
            url=url,
            status_code=str(resp.status_code),
            elapsed_ms=elapsed,
            content_length=content_length,
            title=title,
            content_type=content_type,
            server=server,
            location=location,
            risk_flags=risk_flags,
            note=note,
            response_sample=sample_text.replace("\r", " ").replace("\n", " ")[:1000],
        )
    except Exception as exc:
        elapsed = int((time.time() - start) * 1000)
        return TestResult(
            id=str(uuid.uuid4()),
            time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            mode=mode,
            method=method,
            url=url,
            status_code="ERROR",
            elapsed_ms=elapsed,
            content_length=0,
            title="",
            content_type="",
            server="",
            location="",
            risk_flags="",  # request_error 不计入安全风险，单独统计
            note="request_error: " + str(exc)[:500],
            response_sample="",
        )


def html_escape(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def create_live_result_writer(output_dir: str):
    """创建实时结果写入器，支持 JSONL 格式
    
    Returns:
        (jsonl_path, write_result_func, close_writer_func)
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    jsonl_path = out / f"live_results_{stamp}.jsonl"
    f = jsonl_path.open("a", encoding="utf-8")
    lock = threading.Lock()

    def write_result(result: TestResult):
        with lock:
            if f.closed:
                return  # 文件已关闭，静默跳过
            f.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")
            f.flush()

    def close_writer():
        with lock:
            f.close()

    return str(jsonl_path), write_result, close_writer


def load_results_from_jsonl(jsonl_path: str) -> List[TestResult]:
    """从 JSONL 文件加载结果列表"""
    results = []
    with open(jsonl_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                results.append(TestResult(**obj))
            except Exception:
                continue
    return results


def write_outputs(results: List[TestResult], output_dir: str) -> Tuple[str, str, str]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = out / f"api_test_results_{stamp}.json"
    csv_path = out / f"api_test_results_{stamp}.csv"
    html_path = out / f"api_test_report_{stamp}.html"

    data = [asdict(r) for r in results]
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    fields = list(TestResult.__dataclass_fields__.keys())
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(data)

    summary = {
        "total": len(results),
        "2xx_3xx": sum(1 for r in results if r.status_code.isdigit() and 200 <= int(r.status_code) < 400),
        "401_403": sum(1 for r in results if r.status_code in {"401", "403"}),
        "4xx_other": sum(1 for r in results if r.status_code.isdigit() and 400 <= int(r.status_code) < 500 and r.status_code not in {"401", "403"}),
        "5xx": sum(1 for r in results if r.status_code.isdigit() and 500 <= int(r.status_code) < 600),
        "error": sum(1 for r in results if r.status_code == "ERROR"),
        "risk_flagged": sum(1 for r in results if r.risk_flags),
    }

    rows = "\n".join(
        f"<tr><td>{html_escape(r.time)}</td><td>{html_escape(r.mode)}</td><td>{html_escape(r.method)}</td>"
        f"<td>{html_escape(r.status_code)}</td><td>{r.elapsed_ms}</td><td>{r.content_length}</td>"
        f"<td>{html_escape(r.url)}</td><td>{html_escape(r.risk_flags)}</td><td>{html_escape(r.note)}</td>"
        f"<td>{html_escape(r.response_sample[:200])}</td></tr>" for r in results
    )
    html = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>API 黑盒测试报告</title>
<style>
body{{font-family:Arial,'Microsoft YaHei',sans-serif;margin:24px;color:#222}}
table{{border-collapse:collapse;width:100%;font-size:12px}}
td,th{{border:1px solid #ddd;padding:6px;vertical-align:top;word-break:break-all}}
th{{background:#f3f3f3}}
.summary span{{display:inline-block;margin:6px 16px 6px 0;padding:6px 10px;background:#f6f8fa;border-radius:6px}}
.notice{{background:#fff7e6;border:1px solid #ffd591;padding:10px;border-radius:6px;margin:12px 0}}
</style></head>
<body>
<h1>API 黑盒测试报告</h1>
<div class="notice">说明：risk_flags 为自动化提示，不等同于漏洞结论，需要结合业务、权限和授权范围人工复核。</div>
<div class="summary">{''.join(f'<span><b>{html_escape(str(k))}</b>: {html_escape(str(v))}</span>' for k,v in summary.items())}</div>
<h2>结果明细</h2>
<table><thead><tr><th>时间</th><th>模式</th><th>方法</th><th>状态码</th><th>耗时ms</th><th>大小</th><th>URL</th><th>风险提示</th><th>备注</th><th>响应样本</th></tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
    html_path.write_text(html, encoding="utf-8")
    return str(json_path), str(csv_path), str(html_path)


def is_interesting_result(r: TestResult, success_codes: Optional[set] = None) -> bool:
    # 优先判断：有风险标记的结果始终显示
    if r.risk_flags:
        return True
    # 其次判断：状态码在用户设置的有效状态码中
    if success_codes and r.status_code.isdigit() and int(r.status_code) in success_codes:
        return True
    # 最后判断：状态码在默认有效集合中
    return r.status_code in {"200", "201", "202", "204", "301", "302", "307", "308", "401", "403", "405", "500"}


def discover_paths(
    config: ToolConfig,
    paths: List[str],
    methods: List[str],
    body: Optional[str] = None,
    success_codes: Optional[set] = None,
    progress_callback=None,
    stop_event: Optional[threading.Event] = None,
) -> List[TestResult]:
    if not config.base_url:
        raise ValueError("base_url 不能为空")
    parsed = urlparse(config.base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("base_url 必须是完整 URL，例如 https://example.com")

    methods = [m.strip().upper() for m in methods if m.strip()]
    # 使用扩展的危险方法列表
    dangerous_in_methods = DESTRUCTIVE_METHODS.intersection(methods)
    if dangerous_in_methods and not config.allow_destructive_methods:
        raise ValueError(f"当前 methods 包含 {','.join(dangerous_in_methods)}。为避免误操作，请开启 allow_destructive_methods。")

    targets: List[Tuple[str, str]] = []
    for path in paths:
        url = build_url(config.base_url, path)
        if in_scope(config.base_url, url, strict_host=not config.allow_out_of_scope):
            for method in methods:
                targets.append((method, url))

    headers = config.build_headers()
    results: List[TestResult] = []
    results_lock = threading.Lock()
    total = len(targets)
    completed = 0
    completed_lock = threading.Lock()

    task_queue = queue.Queue()
    for item in targets:
        task_queue.put(item)

    def worker():
        """队列式 worker，每次请求前检查 stop_event，使用独立 session"""
        nonlocal completed
        # 为每个 worker 线程创建独立 session
        session = build_session(config)
        try:
            while True:
                if stop_event and stop_event.is_set():
                    break
                try:
                    item = task_queue.get_nowait()
                except queue.Empty:
                    break
                method, url = item
                if config.delay > 0:
                    time.sleep(config.delay)
                result = request_once(session, method, url, headers, config.timeout, body=body, mode="discover")
                with results_lock:
                    results.append(result)
                with completed_lock:
                    completed += 1
                current_completed = completed
                if progress_callback:
                    progress_callback(current_completed, total, result)
                task_queue.task_done()
        finally:
            # 确保 session 一定会被关闭
            session.close()

    with ThreadPoolExecutor(max_workers=config.threads) as executor:
        futures = [executor.submit(worker) for _ in range(config.threads)]
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as e:
                print(f"[worker error] {e}", file=sys.stderr)
    return results


def auth_compare(
    config: ToolConfig,
    source_results: List[TestResult],
    limit: int = 100,
    progress_callback=None,
    stop_event: Optional[threading.Event] = None,
) -> List[TestResult]:
    session = build_session(config)
    try:
        headers = config.build_headers()
        headers.pop("Authorization", None)
        headers.pop("Cookie", None)

        accessible = [r for r in source_results if r.status_code.isdigit() and 200 <= int(r.status_code) < 400]
        accessible = accessible[:limit]
        results = []
        total = len(accessible)

        for idx, r in enumerate(accessible, 1):
            if stop_event and stop_event.is_set():
                break
            cmp_result = request_once(session, r.method, r.url, headers, config.timeout, mode="auth_compare_without_auth")
            if cmp_result.status_code.isdigit() and 200 <= int(cmp_result.status_code) < 400:
                cmp_result.risk_flags = ";".join(filter(None, [cmp_result.risk_flags, "accessible_without_auth"]))
                cmp_result.note = (cmp_result.note + "; " if cmp_result.note else "") + "授权对比：去掉 Authorization/Cookie 后仍可访问，需人工确认是否为公开接口。"
            results.append(cmp_result)
            if progress_callback:
                progress_callback(idx, total, cmp_result)
        return results
    finally:
        # 确保 session 一定会被关闭
        session.close()


def scan_single_target_worker(
    target_url: str,
    base_config: ToolConfig,
    paths: List[str],
    methods: List[str],
    success_codes: set,
    body: Optional[str],
    auth_compare_enabled: bool,
    auth_compare_limit: int,
) -> List[TestResult]:
    """扫描单个目标的 worker 函数（用于多进程）
    
    注意：此函数必须是全局函数，才能被 ProcessPoolExecutor pickle
    多进程模式下禁用进度回调，直接返回结果列表
    """
    return scan_single_target_worker_with_progress(
        target_url,
        base_config,
        paths,
        methods,
        success_codes,
        body,
        auth_compare_enabled,
        auth_compare_limit,
        progress_callback=None,
    )


def scan_single_target_worker_with_progress(
    target_url: str,
    base_config: ToolConfig,
    paths: List[str],
    methods: List[str],
    success_codes: set,
    body: Optional[str],
    auth_compare_enabled: bool,
    auth_compare_limit: int,
    progress_callback=None,
    stop_event: Optional[threading.Event] = None,
) -> List[TestResult]:
    """扫描单个目标的 worker 函数（支持进度回调）"""
    target_config = ToolConfig(
        base_url=target_url.rstrip("/"),
        auth_header=base_config.auth_header,
        cookie=base_config.cookie,
        extra_headers=base_config.extra_headers,
        user_agent=base_config.user_agent,
        proxy=base_config.proxy,
        verify_tls=base_config.verify_tls,
        timeout=base_config.timeout,
        retries=base_config.retries,
        threads=base_config.threads,
        delay=base_config.delay,
        allow_out_of_scope=base_config.allow_out_of_scope,
        allow_destructive_methods=base_config.allow_destructive_methods,
        output_dir=base_config.output_dir,
    )

    # 多进程模式下不传递进度回调（避免 pickle 问题，且 CLI 不需要实时进度）
    discover_results = discover_paths(
        target_config,
        paths,
        methods,
        body=body,
        success_codes=success_codes,
        progress_callback=progress_callback,
        stop_event=stop_event,
    )

    all_results = list(discover_results)

    if (target_config.auth_header or target_config.cookie) and auth_compare_enabled:
        cmp_results = auth_compare(
            target_config,
            discover_results,
            limit=auth_compare_limit,
            progress_callback=progress_callback,
            stop_event=stop_event,
        )
        all_results.extend(cmp_results)

    return all_results


# =========================
# CLI 模式
# =========================

def print_result_line(r: TestResult, show_all: bool, success_codes: Optional[set] = None) -> None:
    """原始行式输出（保留以兼容）"""
    if show_all or is_interesting_result(r, success_codes):
        flags = f" flags={r.risk_flags}" if r.risk_flags else ""
        # 显示完整 URL，不截断
        print(f"[{r.status_code:>5}] {r.mode:<24} {r.method:<7} {r.elapsed_ms:>5}ms {r.content_length:>7} {r.url}{flags}")


def print_results_table(results: List[TestResult], show_all: bool = False, success_codes: Optional[set] = None) -> None:
    """以表格形式输出结果"""
    if not results:
        print("\n[*] 无结果数据")
        return
    
    # 过滤结果
    filtered = [r for r in results if show_all or is_interesting_result(r, success_codes)]
    if not filtered:
        print("\n[*] 无匹配的结果")
        return
    
    # 定义表头和列宽
    headers = ["时间", "模式", "方法", "状态码", "耗时ms", "大小", "URL"]
    col_widths = [20, 12, 8, 8, 8, 8, 60]
    
    # 打印表头
    print("\n" + "=" * 125)
    header_line = ""
    for i, header in enumerate(headers):
        header_line += header.ljust(col_widths[i])
    print(header_line)
    print("=" * 125)
    
    # 打印数据行
    for r in filtered:
        time_str = r.time if hasattr(r, 'time') and r.time else "-"
        mode_str = r.mode if hasattr(r, 'mode') and r.mode else "-"
        method_str = r.method if hasattr(r, 'method') and r.method else "-"
        status_str = r.status_code if hasattr(r, 'status_code') and r.status_code else "-"
        elapsed_str = str(r.elapsed_ms) if hasattr(r, 'elapsed_ms') else "0"
        size_str = str(r.content_length) if hasattr(r, 'content_length') else "0"
        url_str = r.url if hasattr(r, 'url') and r.url else "-"
        
        # 截断过长的URL
        if len(url_str) > col_widths[6]:
            url_str = url_str[:col_widths[6]-3] + "..."
        
        row = ""
        row += time_str.ljust(col_widths[0])
        row += mode_str.ljust(col_widths[1])
        row += method_str.ljust(col_widths[2])
        row += status_str.ljust(col_widths[3])
        row += elapsed_str.ljust(col_widths[4])
        row += size_str.ljust(col_widths[5])
        row += url_str.ljust(col_widths[6])
        
        # 风险标记用不同颜色显示
        if r.risk_flags:
            flags_str = f" [RISK: {r.risk_flags}]"
            row += f"\033[91m{flags_str}\033[0m"
        
        print(row)
    
    print("=" * 125)
    print(f"[*] 共 {len(filtered)} 条结果（总计 {len(results)} 条）\n")


def run_cli(args: argparse.Namespace) -> int:
    # 解析目标列表
    targets_input = args.targets or args.base_url
    if not targets_input:
        print("[!] CLI 模式必须提供 --targets 或 --base-url", file=sys.stderr)
        return 2
    
    targets = parse_targets(targets_input, scheme_mode=args.scheme_mode)
    if not targets:
        print("[!] 无法解析目标列表", file=sys.stderr)
        return 2
    
    # 限制 processes 和 threads
    if args.processes > 16:
        print("[!] --processes 不建议超过 16", file=sys.stderr)
        return 2
    if args.threads > 50:
        print("[!] --threads 不建议超过 50", file=sys.stderr)
        return 2
    
    config = ToolConfig(
        base_url="",  # 将在每个目标中设置
        auth_header=args.auth_header or "",
        cookie=args.cookie or "",
        extra_headers=parse_header_items(args.header),
        user_agent=args.user_agent,
        proxy=args.proxy or "",
        verify_tls=args.verify_tls,
        timeout=args.timeout,
        retries=args.retries,
        threads=args.threads,
        delay=args.delay,
        allow_out_of_scope=args.allow_out_of_scope,
        allow_destructive_methods=args.allow_destructive_methods,
        output_dir=args.output_dir,
    )

    if not config.verify_tls:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    dict_size = args.dict_size
    paths = load_paths(args.paths_file, target_count=dict_size)
    if args.limit and args.limit > 0:
        paths = paths[:args.limit]

    methods = [m.strip().upper() for m in args.methods.split(",") if m.strip()]
    success_codes = {int(x.strip()) for x in args.success_codes.split(",") if x.strip().isdigit()}
    
    total_requests = len(targets) * len(paths) * len(methods)

    if not args.yes:
        print("=" * 70)
        print("APIShield Scanner Task Confirmation")
        print(f"目标数量: {len(targets)}")
        # 检查是否有自动补全协议的目标
        original_targets = targets_input.split(",")
        has_scheme_auto = any(
            not t.strip().startswith("http://") and not t.strip().startswith("https://") and t.strip()
            for t in original_targets
        )
        if has_scheme_auto and args.scheme_mode == "both":
            print("⚠️  未指定协议的目标会同时测试 http 和 https，请求量会翻倍。")
            print("   可使用 --scheme-mode http 或 --scheme-mode https 只测试一种协议。")
        print(f"前 20 个目标: {', '.join(targets[:20])}")
        if len(targets) > 20:
            print(f"... 还有 {len(targets) - 20} 个目标")
        print(f"字典路径数: {len(paths)}")
        print(f"方法: {','.join(methods)}")
        print(f"预计请求数: {total_requests}")
        print(f"并发: processes={args.processes}, threads={config.threads}")
        print(f"超时: {config.timeout}s，延迟: {config.delay}s")
        print("请确认所有目标属于授权测试范围。输入 YES 继续或 NO 取消：", end="")
        confirm = input().strip().lower()
        if confirm not in ["yes", "y"]:
            print("已取消。")
            return 1

    print(f"[*] 开始测试，{len(targets)} 个目标，字典 {len(paths)} 条，方法 {','.join(methods)}")
    print("[*] 按 Ctrl+C 可以随时取消扫描\n")
    
    # 创建实时结果写入器
    live_path, write_live_result, close_live_writer = create_live_result_writer(config.output_dir)
    print(f"[*] 实时结果文件: {live_path}")
    
    start_all = time.time()
    all_results: List[TestResult] = []
    results_lock = threading.Lock()
    
    # 创建停止事件，用于 Ctrl+C 中断
    stop_event = threading.Event()
    
    # 注册 Ctrl+C 信号处理
    def signal_handler(sig, frame):
        print("\n\n[*] 收到 Ctrl+C，正在停止扫描，请等待当前请求超时或结束...")
        stop_event.set()
        raise KeyboardInterrupt
    
    import signal
    signal.signal(signal.SIGINT, signal_handler)

    try:
        if args.processes == 1:
            # 单进程模式，逐个目标扫描
            for idx, target in enumerate(targets, 1):
                if stop_event.is_set():
                    print("\n[*] 扫描已取消")
                    break
                    
                print(f"[*] [{idx}/{len(targets)}] 扫描目标: {target}")
                print(f"[*] 预计请求数: {len(paths) * len(methods)}，请耐心等待...")
                
                # 显示实时进度
                import sys as _sys
                completed = 0
                total = len(paths) * len(methods)
                
                def progress_callback(current, total_req, result=None):
                    nonlocal completed
                    completed = current

                    # 实时写入 JSONL 文件
                    if result:
                        write_live_result(result)

                    # 实时打印命中的结果（类似 dirsearch）
                    if result and (args.show_all or is_interesting_result(result, success_codes)):
                        flags = f" flags={result.risk_flags}" if result.risk_flags else ""
                        print(
                            f"\n[{result.status_code:>5}] "
                            f"{result.content_length:>7}B "
                            f"{result.method:<7} "
                            f"{result.url}{flags}",
                            flush=True
                        )

                    # 每 100 个请求更新一次进度
                    if current % 100 == 0 or current == total_req:
                        percent = (current / total_req * 100) if total_req > 0 else 0
                        print(f"\r[*] 进度: {current}/{total_req} ({percent:.1f}%)", end="", flush=True)
                
                target_results = scan_single_target_worker_with_progress(
                    target,
                    config,
                    paths,
                    methods,
                    success_codes,
                    args.body,
                    args.auth_compare,
                    args.auth_compare_limit,
                    progress_callback,
                    stop_event,
                )
                print()  # 换行
                
                with results_lock:
                    all_results.extend(target_results)
                # 打印进度（单目标模式不再逐行打印，而是在最后统一打印表格）
                print(f"[*] 目标 {target} 完成，获得 {len(target_results)} 条结果")
        else:
            # 多进程模式
            print(f"[*] 使用 {args.processes} 个进程并行扫描 {len(targets)} 个目标")
            try:
                with ProcessPoolExecutor(max_workers=args.processes) as executor:
                    future_to_target = {
                        executor.submit(
                            scan_single_target_worker,
                            target,
                            config,
                            paths,
                            methods,
                            success_codes,
                            args.body,
                            args.auth_compare,
                            args.auth_compare_limit,
                        ): target
                        for target in targets
                    }
                    completed = 0
                    for future in as_completed(future_to_target):
                        if stop_event.is_set():
                            print("\n[*] 扫描已取消")
                            break
                        target = future_to_target[future]
                        completed += 1
                        try:
                            target_results = future.result()
                            with results_lock:
                                all_results.extend(target_results)
                            print(f"[*] [{completed}/{len(targets)}] 目标 {target} 完成，获得 {len(target_results)} 条结果")
                        except Exception as e:
                            print(f"[!] 目标 {target} 扫描失败: {e}", file=sys.stderr)
            except KeyboardInterrupt:
                # 多进程模式下 Ctrl+C 处理
                print("\n[*] 多进程模式下已启动的任务可能需要等待当前请求超时...")
                executor.shutdown(wait=False, cancel_futures=True)
                raise
    except KeyboardInterrupt:
        print("\n\n[*] 收到中断信号，扫描已取消")
        # 关闭实时写入器
        close_live_writer()
        return 1

    # 关闭实时写入器
    close_live_writer()
    
    # 从 JSONL 加载所有结果
    print(f"\n[*] 从实时结果文件加载数据...")
    all_results = load_results_from_jsonl(live_path)
    print(f"[*] 共加载 {len(all_results)} 条结果")
    
    json_path, csv_path, html_path = write_outputs(all_results, config.output_dir)
    used = round(time.time() - start_all, 2)

    # dirsearch 风格的简洁输出
    print()
    print("=" * 70)
    print(f"[*] 扫描完成，用时 {used}s")
    print(f"[*] 总结果: {len(all_results)} 条")
    
    # 统计有价值的结果
    interesting = [r for r in all_results if is_interesting_result(r, success_codes)]
    if interesting:
        print(f"[*] 有价值结果: {len(interesting)} 条")
    
    print(f"[*] 报告已保存:")
    print(f"    JSON: {json_path}")
    print(f"    CSV : {csv_path}")
    print(f"    HTML: {html_path}")
    print("[*] 提示：risk_flags 只是自动化提示，不等同于漏洞结论，需要结合业务和授权范围人工复核。")
    print("=" * 70)
    return 0


# =========================
# GUI 模式
# =========================

class APITesterGUI:
    def __init__(self, root):
        import tkinter as tk
        from tkinter import ttk

        self.tk = tk
        self.ttk = ttk
        self.root = root
        self.root.title("APIShield Scanner - 0x66安全 Team")
        self.root.geometry("1280x820")

        self.results_lock = threading.Lock()
        self.test_results: List[TestResult] = []
        self.stop_event = threading.Event()
        # 字典分离：builtin_paths（内置）、custom_paths（导入）、current_paths（最终合并）
        self.builtin_paths: List[str] = []
        self.custom_paths: List[str] = []
        self.current_paths: List[str] = []
        # auto_running 状态，防止重复启动
        self.auto_running = False
        # 批量刷新相关 - 使用 Queue 保证线程安全
        self._pending_results: queue.Queue = queue.Queue()
        self._refresh_job = None
        self._flush_batch_size = 100  # 每次刷新最多处理 100 条
        
        # 主线程轮询器配置
        self._poll_interval = 200  # 毫秒
        
        # 手动模式增强功能
        self.request_history: List[Dict] = []  # 请求历史
        self.max_history = 50  # 最大历史记录数
        self.env_vars: Dict[str, str] = {}  # 环境变量
        self.favorites: List[Dict] = []  # 收藏的请求
        
        # 进度追踪（线程安全）
        self._progress_discover_total = 0      # 总发现请求数
        self._progress_discover_completed = 0  # 已完成发现请求数
        self._progress_auth_compare_total = 0     # 总授权对比请求数
        self._progress_auth_compare_completed = 0 # 已完成授权对比请求数
        self._current_phase = "discover"  # 当前阶段: discover / auth_compare
        self._progress_lock = threading.Lock()  # 保护进度变量的锁
        
        # 状态文本追踪（线程安全）
        self._status_text = ""  # 当前状态文本
        self._status_lock = threading.Lock()  # 保护状态文本的锁
        
        # GUI 显示限制（避免卡顿）
        self.max_ui_results = 5000  # Treeview 最多显示最近 5000 条结果

        self.setup_ui()
        self.load_builtin_dict()
        # 启动主线程轮询器
        self._start_poller()

    def setup_ui(self):
        tk = self.tk
        ttk = self.ttk

        main = ttk.Frame(self.root, padding=8)
        main.pack(fill=tk.BOTH, expand=True)

        notebook = ttk.Notebook(main)
        notebook.pack(fill=tk.BOTH, expand=True)

        self.config_tab = ttk.Frame(notebook)
        self.manual_tab = ttk.Frame(notebook)
        self.auto_tab = ttk.Frame(notebook)
        self.results_tab = ttk.Frame(notebook)

        notebook.add(self.config_tab, text="全局配置")
        notebook.add(self.manual_tab, text="手动模式")
        notebook.add(self.auto_tab, text="自动模式/接口发现")
        notebook.add(self.results_tab, text="结果与报告")

        self.setup_config_tab()
        self.setup_manual_tab()
        self.setup_auto_tab()
        self.setup_results_tab()

    def setup_config_tab(self):
        tk = self.tk
        ttk = self.ttk

        frame = ttk.LabelFrame(self.config_tab, text="全局配置", padding=10)
        frame.pack(fill=tk.X, padx=10, pady=10)

        self.single_base_url_var = tk.StringVar(value="")  # 单目标，用于手动模式、CORS 单目标测试
        self.batch_targets_var = tk.StringVar(value="")    # 批量目标，用于自动扫描
        self.auth_var = tk.StringVar(value="")
        self.cookie_var = tk.StringVar(value="")
        self.proxy_var = tk.StringVar(value="")
        self.output_dir_var = tk.StringVar(value="api_test_output")
        self.threads_var = tk.StringVar(value="20")
        self.timeout_var = tk.StringVar(value="10")
        self.delay_var = tk.StringVar(value="0.05")
        self.retries_var = tk.StringVar(value="1")
        self.verify_tls_var = tk.BooleanVar(value=True)
        self.allow_out_scope_var = tk.BooleanVar(value=False)
        self.allow_destructive_var = tk.BooleanVar(value=False)

        rows = [
            ("Authorization", self.auth_var),
            ("Cookie", self.cookie_var),
            ("Proxy", self.proxy_var),
            ("输出目录", self.output_dir_var),
        ]
        
        # 单目标 Base URL（用于手动模式、CORS 测试）
        ttk.Label(frame, text="单目标 Base URL:").grid(row=0, column=0, sticky=tk.W, pady=5)
        ttk.Entry(
            frame,
            textvariable=self.single_base_url_var,
            width=95
        ).grid(row=0, column=1, columnspan=5, sticky=tk.W+tk.E, pady=5, padx=5)
        
        # 批量目标（用于自动扫描）
        ttk.Label(frame, text="批量目标:").grid(row=1, column=0, sticky=tk.W, pady=5)
        target_frame = ttk.Frame(frame)
        target_frame.grid(row=1, column=1, columnspan=5, sticky=tk.W+tk.E, pady=5, padx=5)
        
        ttk.Entry(
            target_frame,
            textvariable=self.batch_targets_var,
            width=85
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        ttk.Button(
            target_frame,
            text="📁 导入",
            command=self.import_targets_file
        ).pack(side=tk.LEFT)
        
        for i, (label, var) in enumerate(rows, start=2):  # 从 row=2 开始，因为 row=0,1 已被目标输入框占用
            ttk.Label(frame, text=label + ":").grid(row=i, column=0, sticky=tk.W, pady=5)
            ttk.Entry(frame, textvariable=var, width=95).grid(row=i, column=1, columnspan=5, sticky=tk.W+tk.E, pady=5, padx=5)

        ttk.Label(frame, text="并发:").grid(row=6, column=0, sticky=tk.W, pady=5)  # Authorization=2, Cookie=3, Proxy=4, 输出目录=5, 并发=6
        ttk.Entry(frame, textvariable=self.threads_var, width=8).grid(row=6, column=1, sticky=tk.W, pady=5, padx=5)
        ttk.Label(frame, text="超时:").grid(row=6, column=2, sticky=tk.W, pady=5)
        ttk.Entry(frame, textvariable=self.timeout_var, width=8).grid(row=6, column=3, sticky=tk.W, pady=5, padx=5)
        ttk.Label(frame, text="延迟:").grid(row=6, column=4, sticky=tk.W, pady=5)
        ttk.Entry(frame, textvariable=self.delay_var, width=8).grid(row=6, column=5, sticky=tk.W, pady=5, padx=5)

        ttk.Label(frame, text="重试:").grid(row=7, column=0, sticky=tk.W, pady=5)  # 重试=7
        ttk.Entry(frame, textvariable=self.retries_var, width=8).grid(row=7, column=1, sticky=tk.W, pady=5, padx=5)
        ttk.Checkbutton(frame, text="校验 TLS 证书", variable=self.verify_tls_var).grid(row=7, column=2, sticky=tk.W, pady=5)
        ttk.Checkbutton(frame, text="允许跳出 Base URL 同域", variable=self.allow_out_scope_var).grid(row=7, column=3, sticky=tk.W, pady=5)
        ttk.Checkbutton(frame, text="允许危险方法", variable=self.allow_destructive_var).grid(row=7, column=4, columnspan=2, sticky=tk.W, pady=5)

        headers_frame = ttk.LabelFrame(self.config_tab, text="公共 Header（支持 JSON 或每行 Key: Value）", padding=10)
        headers_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        from tkinter import scrolledtext
        self.global_headers_text = scrolledtext.ScrolledText(headers_frame, height=12)
        self.global_headers_text.pack(fill=tk.BOTH, expand=True)
        self.global_headers_text.insert(tk.END, '{\n  "Content-Type": "application/json"\n}')

        tips = ttk.Label(
            self.config_tab,
            text="说明：建议默认只使用 GET/HEAD/OPTIONS。危险方法（POST/PUT/PATCH/DELETE/TRACE/CONNECT 等）可能改变业务数据或造成安全风险，仅在明确授权和测试环境下开启。",
            foreground="orange"
        )
        tips.pack(fill=tk.X, padx=10, pady=5)

    def setup_manual_tab(self):
        tk = self.tk
        ttk = self.ttk
        from tkinter import scrolledtext

        # === 顶部工具栏 ===
        toolbar = ttk.Frame(self.manual_tab)
        toolbar.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Button(toolbar, text="📜 历史", command=self.show_request_history).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="⭐ 收藏", command=self.show_favorites).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🌍 环境变量", command=self.show_env_vars).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="📋 导出 cURL", command=self.export_curl).pack(side=tk.LEFT, padx=2)
        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, padx=10, fill=tk.Y)
        ttk.Button(toolbar, text="🗑️ 清空历史", command=self.clear_history).pack(side=tk.LEFT, padx=2)

        # === 请求配置区 ===
        req = ttk.LabelFrame(self.manual_tab, text="请求配置", padding=10)
        req.pack(fill=tk.X, padx=10, pady=5)

        self.manual_url_var = tk.StringVar(value="/api")
        self.manual_method_var = tk.StringVar(value="GET")

        # URL 和方法
        url_frame = ttk.Frame(req)
        url_frame.pack(fill=tk.X, pady=5)
        
        # Base URL (单目标，用于手动模式和CORS测试)
        ttk.Label(url_frame, text="Base URL:").pack(side=tk.LEFT, padx=(0, 5))
        ttk.Entry(url_frame, textvariable=self.single_base_url_var, width=30).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        ttk.Label(url_frame, text="方法:").pack(side=tk.LEFT, padx=(0, 5))
        self.manual_method_entry = ttk.Entry(url_frame, textvariable=self.manual_method_var, width=12)
        self.manual_method_entry.pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(url_frame, text="▼", command=lambda: self.show_method_suggestions()).pack(side=tk.LEFT, padx=(0, 10))
        
        ttk.Label(url_frame, text="URL:").pack(side=tk.LEFT, padx=(0, 5))
        ttk.Entry(url_frame, textvariable=self.manual_url_var, width=60).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        
        # Query 参数
        query_frame = ttk.LabelFrame(req, text="Query 参数 (每行 key=value)", padding=5)
        query_frame.pack(fill=tk.X, pady=5)
        self.manual_query_text = scrolledtext.ScrolledText(query_frame, height=3, font=("Consolas", 9))
        self.manual_query_text.pack(fill=tk.X)
        self.manual_query_text.insert(tk.END, "# 示例:\n# page=1\n# limit=10")

        # Headers
        headers = ttk.LabelFrame(req, text="Headers (JSON 或 Key: Value 格式)", padding=5)
        headers.pack(fill=tk.X, pady=5)
        self.manual_headers_text = scrolledtext.ScrolledText(headers, height=4, font=("Consolas", 9))
        self.manual_headers_text.pack(fill=tk.X)
        self.manual_headers_text.insert(tk.END, '{\n  "Content-Type": "application/json"\n}')

        # Body
        body = ttk.LabelFrame(req, text="Request Body (支持 JSON/Form)", padding=5)
        body.pack(fill=tk.X, pady=5)
        self.manual_body_text = scrolledtext.ScrolledText(body, height=6, font=("Consolas", 9))
        self.manual_body_text.pack(fill=tk.X)

        # 按钮区
        btn_frame = ttk.Frame(req)
        btn_frame.pack(fill=tk.X, pady=8)
        ttk.Button(btn_frame, text="🚀 发送请求", command=self.send_manual_request, style="Accent.TButton").pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="💾 收藏", command=self.save_to_favorites).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="🔄 重置", command=self.reset_manual_form).pack(side=tk.LEFT, padx=5)

        # === 响应区 ===
        resp = ttk.LabelFrame(self.manual_tab, text="响应结果", padding=10)
        resp.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # 响应工具栏
        resp_toolbar = ttk.Frame(resp)
        resp_toolbar.pack(fill=tk.X, pady=(0, 5))
        ttk.Label(resp_toolbar, text="状态:").pack(side=tk.LEFT, padx=(0, 5))
        self.resp_status_var = tk.StringVar(value="-")
        ttk.Label(resp_toolbar, textvariable=self.resp_status_var, foreground="blue").pack(side=tk.LEFT, padx=(0, 15))
        
        ttk.Label(resp_toolbar, text="耗时:").pack(side=tk.LEFT, padx=(0, 5))
        self.resp_time_var = tk.StringVar(value="-")
        ttk.Label(resp_toolbar, textvariable=self.resp_time_var).pack(side=tk.LEFT, padx=(0, 15))
        
        ttk.Button(resp_toolbar, text="🎨 格式化 JSON", command=self.format_response_json).pack(side=tk.LEFT, padx=5)
        ttk.Button(resp_toolbar, text="📄 原始视图", command=self.show_raw_response).pack(side=tk.LEFT, padx=5)
        ttk.Button(resp_toolbar, text="🗑️ 清空", command=lambda: self.manual_response_text.delete("1.0", tk.END)).pack(side=tk.RIGHT, padx=5)
        
        self.manual_response_text = scrolledtext.ScrolledText(resp, font=("Consolas", 9))
        self.manual_response_text.pack(fill=tk.BOTH, expand=True)
        
        # 保存最后一次响应的原始数据
        self.last_response_data = None

    def show_method_suggestions(self):
        """显示 HTTP 方法下拉建议列表"""
        from tkinter import Menu
        # 创建右键菜单
        menu = Menu(self.manual_method_entry, tearoff=0)
        # 常用方法
        common_methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
        for method in common_methods:
            menu.add_command(label=method, command=lambda m=method: self.set_method(m))
        # 其他方法
        menu.add_separator()
        other_methods = ["TRACE", "CONNECT", "COPY", "MOVE", "LOCK", "UNLOCK", "PROPFIND", "MKCOL"]
        for method in other_methods:
            menu.add_command(label=method, command=lambda m=method: self.set_method(m))
        # 显示菜单
        menu.post(self.manual_method_entry.winfo_rootx(), self.manual_method_entry.winfo_rooty() + self.manual_method_entry.winfo_height())

    def set_method(self, method: str):
        """设置请求方法"""
        self.manual_method_var.set(method)

    def setup_auto_tab(self):
        tk = self.tk
        ttk = self.ttk
        from tkinter import scrolledtext

        cfg = ttk.LabelFrame(self.auto_tab, text="自动模式 / 接口发现", padding=10)
        cfg.pack(fill=tk.X, padx=10, pady=10)

        self.dict_size_var = tk.StringVar(value="10000")
        self.methods_var = tk.StringVar(value="GET,HEAD,OPTIONS")
        self.success_codes_var = tk.StringVar(value="200,201,202,204,301,302,307,308,401,403,405")
        self.auth_compare_var = tk.BooleanVar(value=True)
        self.auth_compare_limit_var = tk.StringVar(value="100")
        # 独立的显示全部选项，作为筛选条件之一
        self.auto_show_all_var = tk.BooleanVar(value=False)

        ttk.Label(cfg, text="内置字典数量:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.dict_size_combo = ttk.Combobox(cfg, textvariable=self.dict_size_var, values=["1000", "3000", "5000", "10000"], width=10, state="readonly")
        self.dict_size_combo.grid(row=0, column=1, sticky=tk.W, padx=5)
        self.dict_size_combo.bind("<<ComboboxSelected>>", lambda e: self.load_builtin_dict())
        ttk.Button(cfg, text="加载内置字典", command=self.load_builtin_dict).grid(row=0, column=2, padx=5)
        ttk.Button(cfg, text="导入字典", command=self.import_paths_file).grid(row=0, column=3, padx=5)
        self.path_count_var = tk.StringVar(value="字典: 0 条")
        ttk.Label(cfg, textvariable=self.path_count_var).grid(row=0, column=4, sticky=tk.W, padx=10)

        ttk.Label(cfg, text="方法:").grid(row=1, column=0, sticky=tk.W, pady=5)
        ttk.Entry(cfg, textvariable=self.methods_var, width=30).grid(row=1, column=1, columnspan=2, sticky=tk.W, padx=5)
        ttk.Label(cfg, text="有效状态码:").grid(row=1, column=3, sticky=tk.W, pady=5)
        ttk.Entry(cfg, textvariable=self.success_codes_var, width=35).grid(row=1, column=4, sticky=tk.W, padx=5)

        ttk.Checkbutton(cfg, text="发现可访问接口后做未授权对比", variable=self.auth_compare_var).grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=5)
        ttk.Label(cfg, text="对比上限:").grid(row=2, column=2, sticky=tk.W, pady=5)
        ttk.Entry(cfg, textvariable=self.auth_compare_limit_var, width=8).grid(row=2, column=3, sticky=tk.W, padx=5)
        ttk.Checkbutton(cfg, text="显示全部结果", variable=self.auto_show_all_var).grid(row=2, column=4, sticky=tk.W)

        preview = ttk.LabelFrame(self.auto_tab, text="字典预览（前 200 条）", padding=10)
        preview.pack(fill=tk.X, padx=10, pady=5)
        self.paths_preview_text = scrolledtext.ScrolledText(preview, height=8)
        self.paths_preview_text.pack(fill=tk.X)

        control = ttk.Frame(self.auto_tab)
        control.pack(fill=tk.X, padx=10, pady=8)
        # 保存按钮引用，用于禁用/启用
        self.start_btn = ttk.Button(control, text="开始自动测试", command=self.start_auto_test)
        self.start_btn.pack(side=tk.LEFT, padx=5)
        self.stop_btn = ttk.Button(control, text="停止", command=self.stop_auto_test)
        self.stop_btn.pack(side=tk.LEFT, padx=5)
        ttk.Button(control, text="CORS 测试", command=self.run_cors_test).pack(side=tk.LEFT, padx=5)
        ttk.Button(control, text="导出全部结果", command=self.export_all_results).pack(side=tk.LEFT, padx=5)
        ttk.Button(control, text="导出筛选结果", command=self.export_filtered_auto_results).pack(side=tk.LEFT, padx=5)
        self.auto_status_var = tk.StringVar(value="就绪")
        ttk.Label(control, text="状态:").pack(side=tk.LEFT, padx=5)
        ttk.Label(control, textvariable=self.auto_status_var).pack(side=tk.LEFT, padx=5)

        self.progress_var = tk.DoubleVar(value=0)
        ttk.Progressbar(self.auto_tab, variable=self.progress_var, maximum=100).pack(fill=tk.X, padx=10, pady=5)

        # 自动模式结果筛选/搜索
        auto_filter = ttk.LabelFrame(self.auto_tab, text="自动模式结果筛选 / 搜索", padding=8)
        auto_filter.pack(fill=tk.X, padx=10, pady=5)
        self.auto_search_var = tk.StringVar(value="")
        self.auto_status_filter_var = tk.StringVar(value="全部")
        self.auto_risk_filter_var = tk.StringVar(value="全部")
        ttk.Label(auto_filter, text="关键词:").pack(side=tk.LEFT, padx=4)
        ttk.Entry(auto_filter, textvariable=self.auto_search_var, width=32).pack(side=tk.LEFT, padx=4)
        ttk.Label(auto_filter, text="状态码:").pack(side=tk.LEFT, padx=4)
        ttk.Combobox(auto_filter, textvariable=self.auto_status_filter_var, values=["全部", "2xx/3xx", "401/403", "4xx", "5xx", "ERROR"], width=10, state="readonly").pack(side=tk.LEFT, padx=4)
        ttk.Label(auto_filter, text="风险:").pack(side=tk.LEFT, padx=4)
        ttk.Combobox(auto_filter, textvariable=self.auto_risk_filter_var, values=["全部", "仅风险", "无风险"], width=8, state="readonly").pack(side=tk.LEFT, padx=4)
        ttk.Button(auto_filter, text="应用筛选", command=self.refresh_auto_result_view).pack(side=tk.LEFT, padx=8)
        ttk.Button(auto_filter, text="清空筛选", command=self.clear_auto_filters).pack(side=tk.LEFT, padx=4)

        # 自动模式本页实时输出结果：不用切换到"结果与报告"也能看到扫描结果
        auto_result_frame = ttk.LabelFrame(self.auto_tab, text="自动模式实时结果（双击查看详情）", padding=8)
        auto_result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        columns = ("time", "mode", "method", "status", "ms", "size", "url", "risk")
        self.auto_result_tree = ttk.Treeview(auto_result_frame, columns=columns, show="headings", height=12)
        mapping = {
            "time": "时间", "mode": "模式", "method": "方法", "status": "状态码",
            "ms": "耗时ms", "size": "大小", "url": "URL", "risk": "风险提示"
        }
        widths = {"time": 140, "mode": 160, "method": 70, "status": 70, "ms": 70, "size": 70, "url": 560, "risk": 260}
        for c in columns:
            self.auto_result_tree.heading(c, text=mapping[c])
            self.auto_result_tree.column(c, width=widths[c], minwidth=50, stretch=(c == "url"))
        auto_y = ttk.Scrollbar(auto_result_frame, orient=tk.VERTICAL, command=self.auto_result_tree.yview)
        auto_x = ttk.Scrollbar(auto_result_frame, orient=tk.HORIZONTAL, command=self.auto_result_tree.xview)
        self.auto_result_tree.configure(yscrollcommand=auto_y.set, xscrollcommand=auto_x.set)
        self.auto_result_tree.grid(row=0, column=0, sticky="nsew")
        auto_y.grid(row=0, column=1, sticky="ns")
        auto_x.grid(row=1, column=0, sticky="ew")
        auto_result_frame.rowconfigure(0, weight=1)
        auto_result_frame.columnconfigure(0, weight=1)
        self.auto_result_tree.bind("<Double-1>", self.show_detail)

    def setup_results_tab(self):
        tk = self.tk
        ttk = self.ttk

        stats = ttk.LabelFrame(self.results_tab, text="统计", padding=10)
        stats.pack(fill=tk.X, padx=10, pady=5)
        self.total_var = tk.StringVar(value="总计: 0")
        self.ok_var = tk.StringVar(value="2xx/3xx: 0")
        self.risk_var = tk.StringVar(value="风险提示: 0")
        self.error_var = tk.StringVar(value="错误: 0")
        for v in [self.total_var, self.ok_var, self.risk_var, self.error_var]:
            ttk.Label(stats, textvariable=v).pack(side=tk.LEFT, padx=12)
        ttk.Button(stats, text="清空结果", command=self.clear_results).pack(side=tk.RIGHT, padx=5)
        ttk.Button(stats, text="导出全部结果", command=self.export_all_results).pack(side=tk.RIGHT, padx=5)
        ttk.Button(stats, text="导出筛选结果", command=self.export_filtered_all_results).pack(side=tk.RIGHT, padx=5)

        result_filter = ttk.LabelFrame(self.results_tab, text="整体结果筛选 / 搜索", padding=8)
        result_filter.pack(fill=tk.X, padx=10, pady=5)
        self.result_search_var = tk.StringVar(value="")
        self.result_status_filter_var = tk.StringVar(value="全部")
        self.result_mode_filter_var = tk.StringVar(value="全部")
        self.result_risk_filter_var = tk.StringVar(value="全部")
        # 独立的显示全部选项
        self.result_show_all_var = tk.BooleanVar(value=False)
        ttk.Label(result_filter, text="关键词:").pack(side=tk.LEFT, padx=4)
        ttk.Entry(result_filter, textvariable=self.result_search_var, width=32).pack(side=tk.LEFT, padx=4)
        ttk.Label(result_filter, text="状态码:").pack(side=tk.LEFT, padx=4)
        ttk.Combobox(result_filter, textvariable=self.result_status_filter_var, values=["全部", "2xx/3xx", "401/403", "4xx", "5xx", "ERROR"], width=10, state="readonly").pack(side=tk.LEFT, padx=4)
        ttk.Label(result_filter, text="模式:").pack(side=tk.LEFT, padx=4)
        ttk.Combobox(result_filter, textvariable=self.result_mode_filter_var, values=["全部", "manual", "discover", "auth_compare_without_auth", "cors_test"], width=28, state="readonly").pack(side=tk.LEFT, padx=4)
        ttk.Label(result_filter, text="风险:").pack(side=tk.LEFT, padx=4)
        ttk.Combobox(result_filter, textvariable=self.result_risk_filter_var, values=["全部", "仅风险", "无风险"], width=8, state="readonly").pack(side=tk.LEFT, padx=4)
        ttk.Checkbutton(result_filter, text="显示全部", variable=self.result_show_all_var).pack(side=tk.LEFT, padx=8)
        ttk.Button(result_filter, text="应用筛选", command=self.refresh_result_view).pack(side=tk.LEFT, padx=8)
        ttk.Button(result_filter, text="清空筛选", command=self.clear_result_filters).pack(side=tk.LEFT, padx=4)

        columns = ("time", "mode", "method", "status", "ms", "size", "url", "risk")
        result_frame = ttk.Frame(self.results_tab)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.result_tree = ttk.Treeview(result_frame, columns=columns, show="headings", height=25)
        mapping = {
            "time": "时间", "mode": "模式", "method": "方法", "status": "状态码",
            "ms": "耗时ms", "size": "大小", "url": "URL", "risk": "风险提示"
        }
        widths = {"time": 140, "mode": 160, "method": 70, "status": 70, "ms": 70, "size": 70, "url": 620, "risk": 260}
        for c in columns:
            self.result_tree.heading(c, text=mapping[c])
            self.result_tree.column(c, width=widths[c], minwidth=50, stretch=(c == "url"))
        scrollbar_y = ttk.Scrollbar(result_frame, orient=tk.VERTICAL, command=self.result_tree.yview)
        scrollbar_x = ttk.Scrollbar(result_frame, orient=tk.HORIZONTAL, command=self.result_tree.xview)
        self.result_tree.configure(yscrollcommand=scrollbar_y.set, xscrollcommand=scrollbar_x.set)
        self.result_tree.grid(row=0, column=0, sticky="nsew")
        scrollbar_y.grid(row=0, column=1, sticky="ns")
        scrollbar_x.grid(row=1, column=0, sticky="ew")
        result_frame.rowconfigure(0, weight=1)
        result_frame.columnconfigure(0, weight=1)
        self.result_tree.bind("<Double-1>", self.show_detail)

    def result_to_values(self, result: TestResult):
        return (
            result.time, result.mode, result.method, result.status_code, result.elapsed_ms,
            result.content_length, result.url, result.risk_flags
        )

    def status_match(self, result: TestResult, status_filter: str) -> bool:
        if status_filter == "全部":
            return True
        if status_filter == "ERROR":
            return result.status_code == "ERROR"
        if not result.status_code.isdigit():
            return False
        code = int(result.status_code)
        if status_filter == "2xx/3xx":
            return 200 <= code < 400
        if status_filter == "401/403":
            return code in (401, 403)
        if status_filter == "4xx":
            return 400 <= code < 500
        if status_filter == "5xx":
            return 500 <= code < 600
        return True

    def risk_match(self, result: TestResult, risk_filter: str) -> bool:
        if risk_filter == "全部":
            return True
        if risk_filter == "仅风险":
            return bool(result.risk_flags)
        if risk_filter == "无风险":
            return not bool(result.risk_flags)
        return True

    def keyword_match(self, result: TestResult, keyword: str) -> bool:
        keyword = (keyword or "").strip().lower()
        if not keyword:
            return True
        haystack = " ".join([
            result.time, result.mode, result.method, result.status_code, result.url,
            result.risk_flags, result.note, result.content_type, result.server, result.response_sample
        ]).lower()
        return keyword in haystack

    def should_show_auto_result(self, result: TestResult) -> bool:
        """筛选基于全量数据，不受 show_all 影响"""
        if result.mode not in {"discover", "auth_compare_without_auth", "cors_test"}:
            return False
        if not self.keyword_match(result, self.auto_search_var.get()):
            return False
        if not self.status_match(result, self.auto_status_filter_var.get()):
            return False
        if not self.risk_match(result, self.auto_risk_filter_var.get()):
            return False
        # 显示全部/仅有效结果作为独立筛选条件
        if not self.auto_show_all_var.get() and not is_interesting_result(result, self.parse_success_codes()):
            return False
        return True

    def should_show_result(self, result: TestResult) -> bool:
        """筛选基于全量数据，不受 show_all 影响"""
        mode_filter = self.result_mode_filter_var.get()
        if mode_filter != "全部" and result.mode != mode_filter:
            return False
        if not self.keyword_match(result, self.result_search_var.get()):
            return False
        if not self.status_match(result, self.result_status_filter_var.get()):
            return False
        if not self.risk_match(result, self.result_risk_filter_var.get()):
            return False
        # 显示全部/仅有效结果作为独立筛选条件
        if not self.result_show_all_var.get() and not is_interesting_result(result, self.parse_success_codes()):
            return False
        return True

    def refresh_auto_result_view(self):
        if not hasattr(self, "auto_result_tree"):
            return
        for item in self.auto_result_tree.get_children():
            self.auto_result_tree.delete(item)
        with self.results_lock:
            # 只取最近 max_ui_results 条结果
            results = list(self.test_results)[-self.max_ui_results:]
        
        shown = 0
        for r in results:
            if self.should_show_auto_result(r):
                self._insert_result_row(self.auto_result_tree, r)
                shown += 1
        
        # 显示提示信息
        total_in_memory = len(self.test_results)
        if total_in_memory >= self.max_ui_results:
            self.auto_status_var.set(
                f"当前界面显示 {shown} 条，最多保留最近 {self.max_ui_results} 条；全量结果请查看导出文件"
            )

    def refresh_result_view(self):
        if not hasattr(self, "result_tree"):
            return
        for item in self.result_tree.get_children():
            self.result_tree.delete(item)
        with self.results_lock:
            # 只取最近 max_ui_results 条结果
            results = list(self.test_results)[-self.max_ui_results:]
        
        shown = 0
        for r in results:
            if self.should_show_result(r):
                self._insert_result_row(self.result_tree, r)
                shown += 1

    def clear_auto_filters(self):
        self.auto_search_var.set("")
        self.auto_status_filter_var.set("全部")
        self.auto_risk_filter_var.set("全部")
        self.refresh_auto_result_view()

    def clear_result_filters(self):
        self.result_search_var.set("")
        self.result_status_filter_var.set("全部")
        self.result_mode_filter_var.set("全部")
        self.result_risk_filter_var.set("全部")
        self.refresh_result_view()

    def get_config(self, for_batch: bool = False) -> ToolConfig:
        extra_headers = parse_header_json_or_lines(
            self.global_headers_text.get("1.0", self.tk.END)
        )

        if for_batch:
            base_url_value = self.batch_targets_var.get().strip()
        else:
            base_url_value = self.single_base_url_var.get().strip()

        return ToolConfig(
            base_url=base_url_value.rstrip("/"),
            auth_header=self.auth_var.get().strip(),
            cookie=self.cookie_var.get().strip(),
            extra_headers=extra_headers,
            proxy=self.proxy_var.get().strip(),
            verify_tls=self.verify_tls_var.get(),
            timeout=max(1, min(120, int(float(self.timeout_var.get() or "10")))),
            retries=max(0, min(5, int(float(self.retries_var.get() or "1")))),
            threads=max(1, min(50, int(float(self.threads_var.get() or "10")))),
            delay=max(0.0, float(self.delay_var.get() or "0")),
            allow_out_of_scope=self.allow_out_scope_var.get(),
            allow_destructive_methods=self.allow_destructive_var.get(),
            output_dir=self.output_dir_var.get().strip() or "api_test_output",
        )

    def load_builtin_dict(self):
        """加载内置字典，只刷新 builtin_paths，不影响 custom_paths"""
        try:
            size = int(self.dict_size_var.get()) if hasattr(self, "dict_size_var") else 10000
        except Exception:
            size = 10000
        # 只刷新 builtin_paths
        self.builtin_paths = generate_builtin_paths(size)
        # current_paths = builtin_paths + custom_paths 去重
        seen = set(self.builtin_paths)
        merged = list(self.builtin_paths)
        for p in self.custom_paths:
            if p not in seen:
                seen.add(p)
                merged.append(p)
        self.current_paths = merged
        if hasattr(self, "path_count_var"):
            self.path_count_var.set(f"内置: {len(self.builtin_paths)} 条, 自定义: {len(self.custom_paths)} 条, 总计: {len(self.current_paths)} 条")
            self.update_paths_preview()

    def import_targets_file(self):
        """从 txt 文件导入目标列表（支持换行或逗号分隔）"""
        from tkinter import filedialog, messagebox
        
        filepath = filedialog.askopenfilename(
            title="导入目标列表",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")]
        )
        
        if not filepath:
            return
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            # 逐行解析，支持每行一个目标，也支持一行内用逗号分隔多个目标
            targets = []
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                # 如果本行包含逗号，则按逗号拆分；否则整行作为一个目标
                if ',' in line:
                    parts = [p.strip() for p in line.split(',') if p.strip()]
                    targets.extend(parts)
                else:
                    targets.append(line)
            
            if not targets:
                messagebox.showwarning("提示", "文件中没有找到有效的目标")
                return
            
            # 去重
            unique_targets = list(dict.fromkeys(targets))
            
            # 获取当前已有的目标
            current_targets = self.batch_targets_var.get().strip()
            
            if current_targets:
                # 合并到现有目标
                existing = [t.strip() for t in current_targets.split(',') if t.strip()]
                all_targets = existing + unique_targets
                # 再次去重
                all_targets = list(dict.fromkeys(all_targets))
                result = ','.join(all_targets)
            else:
                result = ','.join(unique_targets)
            
            # 更新输入框
            self.batch_targets_var.set(result)
            
            messagebox.showinfo(
                "成功",
                f"已导入 {len(unique_targets)} 个目标\n"
                f"当前共有 {len(result.split(','))} 个目标"
            )
            
        except Exception as e:
            messagebox.showerror("错误", f"导入失败：{str(e)}")

    def import_paths_file(self):
        """导入自定义字典，只追加到 custom_paths，不覆盖 builtin_paths"""
        from tkinter import filedialog, messagebox
        filepath = filedialog.askopenfilename(title="导入路径字典", filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not filepath:
            return
        try:
            imported = []
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    p = normalize_path(line)
                    if p:
                        imported.append(p)
            # 只追加到 custom_paths
            seen = set(self.custom_paths)
            for p in imported:
                if p not in seen:
                    seen.add(p)
                    self.custom_paths.append(p)
            # 重新合并 current_paths
            seen = set(self.builtin_paths)
            merged = list(self.builtin_paths)
            for p in self.custom_paths:
                if p not in seen:
                    seen.add(p)
                    merged.append(p)
            self.current_paths = merged
            self.path_count_var.set(f"内置: {len(self.builtin_paths)} 条, 自定义: {len(self.custom_paths)} 条, 总计: {len(self.current_paths)} 条")
            self.update_paths_preview()
            messagebox.showinfo("成功", f"已导入 {len(imported)} 条，当前总计 {len(self.current_paths)} 条")
        except Exception as e:
            messagebox.showerror("错误", f"导入失败：{e}")

    def update_paths_preview(self):
        self.paths_preview_text.delete("1.0", self.tk.END)
        for p in self.current_paths[:200]:
            self.paths_preview_text.insert(self.tk.END, p + "\n")
        if len(self.current_paths) > 200:
            self.paths_preview_text.insert(self.tk.END, f"\n... 还有 {len(self.current_paths) - 200} 条路径")

    def _insert_result_row(self, tree, result: TestResult):
        # 使用 id 作为 iid，避免同一秒同一 URL 多方法请求导致详情错位
        tree.insert("", self.tk.END, iid=result.id, values=self.result_to_values(result))
        # 自动滚动到最新结果，方便实时观察
        children = tree.get_children()
        if children:
            tree.see(children[-1])

    def add_result(self, result: TestResult):
        """添加结果到队列，由主线程定期处理（工作线程调用）"""
        # 实时写入 JSONL 文件
        if hasattr(self, "write_live_result"):
            self.write_live_result(result)
        
        # GUI 只缓存有价值结果，避免内存过大
        if self.should_keep_in_memory(result):
            self._pending_results.put(result)

    def should_keep_in_memory(self, result: TestResult) -> bool:
        """判断是否应该将结果保留在内存中（用于 GUI 显示）
        
        策略：
        - 有风险标记的始终保留
        - 常见有价值状态码保留
        - 其他结果只写入 JSONL，不占用内存
        """
        # 有风险标记的保留
        if result.risk_flags:
            return True
        
        # 常见有价值状态码保留
        valuable_codes = {"200", "201", "202", "204", "301", "302", "307", "308", 
                         "401", "403", "405", "500"}
        if result.status_code in valuable_codes:
            return True
        
        return False

    def update_stats(self):
        with self.results_lock:
            results = list(self.test_results)
        total = len(results)
        ok = sum(1 for r in results if r.status_code.isdigit() and 200 <= int(r.status_code) < 400)
        risk = sum(1 for r in results if r.risk_flags)
        error = sum(1 for r in results if r.status_code == "ERROR")
        self.total_var.set(f"总计: {total}")
        self.ok_var.set(f"2xx/3xx: {ok}")
        self.risk_var.set(f"风险提示: {risk}")
        self.error_var.set(f"错误: {error}")

    def parse_success_codes(self) -> set:
        return {int(x.strip()) for x in self.success_codes_var.get().split(",") if x.strip().isdigit()}

    def send_manual_request(self):
        from tkinter import messagebox
        try:
            config = self.get_config()
            method = self.manual_method_var.get().upper()
            if is_dangerous_method(method) and not config.allow_destructive_methods:
                dangerous_list = ", ".join(sorted(DESTRUCTIVE_METHODS))
                messagebox.showwarning("安全提醒", f"当前方法 {method} 可能改变业务数据或造成安全风险，请先在全局配置中勾选\u201c允许危险方法\u201d。\n\n危险方法包括：{dangerous_list}")
                return
            
            # 处理 URL（支持环境变量替换）
            url_path = self.manual_url_var.get().strip()
            url_path = self.replace_env_vars(url_path)
            
            # 严格校验 Base URL
            if not config.base_url and not url_path.startswith(("http://", "https://")):
                messagebox.showwarning("配置错误", "请先填写 Base URL，或在手动请求 URL 中填写完整 http/https 地址。")
                return
            
            if config.base_url:
                parsed_base = urlparse(config.base_url)
                if parsed_base.scheme not in {"http", "https"} or not parsed_base.netloc:
                    messagebox.showwarning("配置错误", "Base URL 必须是完整地址，例如：https://example.com")
                    return
            
            url = build_url(config.base_url, url_path)
            
            # 添加 Query 参数
            query_text = self.manual_query_text.get("1.0", self.tk.END).strip()
            if query_text:
                query_params = []
                for line in query_text.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#') and '=' in line:
                        key, value = line.split('=', 1)
                        key = self.replace_env_vars(key.strip())
                        value = self.replace_env_vars(value.strip())
                        query_params.append((key, value))
                
                if query_params:
                    separator = '&' if '?' in url else '?'
                    url += separator + urlencode(query_params, doseq=True)
            
            # 只有当 Base URL 不为空时，才进行同域校验
            if config.base_url and not in_scope(config.base_url, url, strict_host=not config.allow_out_of_scope):
                messagebox.showwarning("范围提醒", "该 URL 不在 Base URL 同域范围内。")
                return
            
            # 处理 Headers（支持环境变量）
            headers_text = self.manual_headers_text.get("1.0", self.tk.END)
            headers_text = self.replace_env_vars(headers_text)
            temp_headers = parse_header_json_or_lines(headers_text)
            headers = config.build_headers(extra=temp_headers)
            
            # 处理 Body（支持环境变量）
            body_text = self.manual_body_text.get("1.0", self.tk.END).strip()
            body_text = self.replace_env_vars(body_text)
            body = body_text or None
        except Exception as e:
            messagebox.showerror("配置错误", str(e))
            return

        self.manual_response_text.delete("1.0", self.tk.END)
        self.manual_response_text.insert(self.tk.END, "🚀 正在发送请求...\n")

        def task():
            if not config.verify_tls:
                try:
                    import urllib3
                    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
                except Exception:
                    pass
            session = build_session(config)
            try:
                result = request_once(session, method, url, headers, config.timeout, body=body, mode="manual")
                self.root.after(0, self.show_manual_response, result)
                self.root.after(0, self.add_result, result)
            finally:
                # 确保 session 一定会被关闭
                session.close()

        threading.Thread(target=task, daemon=True).start()
    
    def replace_env_vars(self, text: str) -> str:
        """替换文本中的环境变量 {{variable_name}}"""
        import re
        pattern = r'\{\{(\w+)\}\}'
        
        def replacer(match):
            var_name = match.group(1)
            return self.env_vars.get(var_name, match.group(0))
        
        return re.sub(pattern, replacer, text)

    def show_manual_response(self, result: TestResult):
        """显示手动请求的响应结果（增强版）"""
        # 更新状态栏
        self.resp_status_var.set(result.status_code)
        self.resp_time_var.set(f"{result.elapsed_ms}ms")
        
        # 保存原始响应数据
        self.last_response_data = result
        
        # 构建响应文本
        text = (
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"📊 响应信息\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"时间: {result.time}\n"
            f"URL: {result.url}\n"
            f"方法: {result.method}\n"
            f"状态码: {result.status_code}\n"
            f"耗时: {result.elapsed_ms}ms\n"
            f"大小: {result.content_length} bytes\n"
            f"Content-Type: {result.content_type}\n"
            f"Server: {result.server}\n"
            f"Location: {result.location}\n"
            f"风险提示: {result.risk_flags if result.risk_flags else '无'}\n"
            f"备注: {result.note if result.note else '无'}\n\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"📝 响应内容\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"{result.response_sample}"
        )
        
        self.manual_response_text.delete("1.0", self.tk.END)
        self.manual_response_text.insert(self.tk.END, text)
        
        # 添加到历史记录
        self.add_to_history(result)
    
    def add_to_history(self, result: TestResult):
        """添加请求到历史记录"""
        history_item = {
            'time': result.time,
            'method': result.method,
            'url': result.url,
            'status': result.status_code,
            'elapsed': result.elapsed_ms,
            'headers': self.manual_headers_text.get("1.0", self.tk.END).strip(),
            'body': self.manual_body_text.get("1.0", self.tk.END).strip(),
            'query': self.manual_query_text.get("1.0", self.tk.END).strip(),
        }
        
        self.request_history.insert(0, history_item)
        
        # 限制历史记录数量
        if len(self.request_history) > self.max_history:
            self.request_history.pop()
    
    def show_request_history(self):
        """显示请求历史窗口"""
        from tkinter import Toplevel, Listbox, Scrollbar
        
        if not self.request_history:
            from tkinter import messagebox
            messagebox.showinfo("提示", "暂无历史记录")
            return
        
        win = Toplevel(self.root)
        win.title("请求历史")
        win.geometry("800x500")
        
        # 列表框
        list_frame = self.ttk.Frame(win)
        list_frame.pack(fill=self.tk.BOTH, expand=True, padx=10, pady=10)
        
        scrollbar = Scrollbar(list_frame)
        scrollbar.pack(side=self.tk.RIGHT, fill=self.tk.Y)
        
        history_list = Listbox(list_frame, yscrollcommand=scrollbar.set, font=("Consolas", 9))
        history_list.pack(side=self.tk.LEFT, fill=self.tk.BOTH, expand=True)
        scrollbar.config(command=history_list.yview)
        
        # 填充历史数据
        for idx, item in enumerate(self.request_history):
            display = f"[{item['status']}] {item['method']} {item['url']} ({item['elapsed']}ms) - {item['time']}"
            history_list.insert(self.tk.END, display)
        
        # 双击重发
        def on_double_click(event):
            selection = history_list.curselection()
            if selection:
                idx = selection[0]
                self.load_history_item(idx)
                win.destroy()
        
        history_list.bind('<Double-Button-1>', on_double_click)
        
        # 按钮
        btn_frame = self.ttk.Frame(win)
        btn_frame.pack(fill=self.tk.X, padx=10, pady=5)
        self.ttk.Button(btn_frame, text="重发选中", command=lambda: on_double_click(None)).pack(side=self.tk.LEFT, padx=5)
        self.ttk.Button(btn_frame, text="关闭", command=win.destroy).pack(side=self.tk.RIGHT, padx=5)
    
    def load_history_item(self, index: int):
        """从历史记录加载请求"""
        if 0 <= index < len(self.request_history):
            item = self.request_history[index]
            self.manual_method_var.set(item['method'])
            self.manual_url_var.set(item['url'])
            self.manual_headers_text.delete("1.0", self.tk.END)
            self.manual_headers_text.insert(self.tk.END, item['headers'])
            self.manual_body_text.delete("1.0", self.tk.END)
            self.manual_body_text.insert(self.tk.END, item['body'])
            self.manual_query_text.delete("1.0", self.tk.END)
            self.manual_query_text.insert(self.tk.END, item['query'])
    
    def save_to_favorites(self):
        """收藏当前请求"""
        from tkinter import simpledialog, messagebox
        
        name = simpledialog.askstring("收藏请求", "请输入收藏名称：")
        if not name:
            return
        
        favorite = {
            'name': name,
            'time': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'method': self.manual_method_var.get(),
            'url': self.manual_url_var.get(),
            'headers': self.manual_headers_text.get("1.0", self.tk.END).strip(),
            'body': self.manual_body_text.get("1.0", self.tk.END).strip(),
            'query': self.manual_query_text.get("1.0", self.tk.END).strip(),
        }
        
        self.favorites.append(favorite)
        messagebox.showinfo("成功", f"已收藏: {name}")
    
    def show_favorites(self):
        """显示收藏列表"""
        from tkinter import Toplevel, Listbox, Scrollbar
        
        if not self.favorites:
            from tkinter import messagebox
            messagebox.showinfo("提示", "暂无收藏")
            return
        
        win = Toplevel(self.root)
        win.title("收藏的请求")
        win.geometry("600x400")
        
        list_frame = ttk.Frame(win)
        list_frame.pack(fill=self.tk.BOTH, expand=True, padx=10, pady=10)
        
        scrollbar = Scrollbar(list_frame)
        scrollbar.pack(side=self.tk.RIGHT, fill=self.tk.Y)
        
        fav_list = Listbox(list_frame, yscrollcommand=scrollbar.set, font=("Microsoft YaHei", 10))
        fav_list.pack(side=self.tk.LEFT, fill=self.tk.BOTH, expand=True)
        scrollbar.config(command=fav_list.yview)
        
        for idx, item in enumerate(self.favorites):
            fav_list.insert(self.tk.END, f"⭐ {item['name']} - {item['method']} {item['url']}")
        
        def on_double_click(event):
            selection = fav_list.curselection()
            if selection:
                idx = selection[0]
                self.load_favorite_item(idx)
                win.destroy()
        
        fav_list.bind('<Double-Button-1>', on_double_click)
        
        btn_frame = ttk.Frame(win)
        btn_frame.pack(fill=self.tk.X, padx=10, pady=5)
        ttk.Button(btn_frame, text="加载选中", command=lambda: on_double_click(None)).pack(side=self.tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="关闭", command=win.destroy).pack(side=self.tk.RIGHT, padx=5)
    
    def load_favorite_item(self, index: int):
        """加载收藏的请求"""
        if 0 <= index < len(self.favorites):
            item = self.favorites[index]
            self.manual_method_var.set(item['method'])
            self.manual_url_var.set(item['url'])
            self.manual_headers_text.delete("1.0", self.tk.END)
            self.manual_headers_text.insert(self.tk.END, item['headers'])
            self.manual_body_text.delete("1.0", self.tk.END)
            self.manual_body_text.insert(self.tk.END, item['body'])
            self.manual_query_text.delete("1.0", self.tk.END)
            self.manual_query_text.insert(self.tk.END, item['query'])
    
    def show_env_vars(self):
        """显示环境变量管理窗口"""
        from tkinter import Toplevel
        
        win = Toplevel(self.root)
        win.title("环境变量管理")
        win.geometry("600x400")
        
        # 说明
        info_label = self.ttk.Label(win, text="环境变量可用于在请求中引用，格式: {{variable_name}}", 
                              foreground="gray")
        info_label.pack(padx=10, pady=5)
        
        # 编辑区
        edit_frame = self.ttk.LabelFrame(win, text="变量列表 (每行 key=value)", padding=10)
        edit_frame.pack(fill=self.tk.BOTH, expand=True, padx=10, pady=5)
        
        from tkinter import scrolledtext
        env_text = scrolledtext.ScrolledText(edit_frame, height=15, font=("Consolas", 9))
        env_text.pack(fill=self.tk.BOTH, expand=True)
        
        # 加载现有变量
        env_lines = [f"{k}={v}" for k, v in self.env_vars.items()]
        env_text.insert(self.tk.END, "\n".join(env_lines))
        
        # 按钮
        btn_frame = self.ttk.Frame(win)
        btn_frame.pack(fill=self.tk.X, padx=10, pady=5)
                
        def save_vars():
            lines = env_text.get("1.0", self.tk.END).strip().split("\n")
            new_vars = {}
            for line in lines:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    key, value = line.split('=', 1)
                    new_vars[key.strip()] = value.strip()
            self.env_vars = new_vars
            from tkinter import messagebox
            messagebox.showinfo("成功", f"已保存 {len(new_vars)} 个变量")
            win.destroy()
                
        self.ttk.Button(btn_frame, text="💾 保存", command=save_vars).pack(side=self.tk.LEFT, padx=5)
        self.ttk.Button(btn_frame, text="❌ 取消", command=win.destroy).pack(side=self.tk.RIGHT, padx=5)
    
    def export_curl(self):
        """导出当前请求为 cURL 命令"""
        from tkinter import messagebox
        
        method = self.manual_method_var.get()
        url = self.manual_url_var.get()
        base_url = self.single_base_url_var.get().strip().rstrip("/")
        
        if not base_url:
            messagebox.showwarning("提示", "请先在全局配置中设置 Base URL")
            return
        
        full_url = build_url(base_url, url)
        
        # 构建 cURL 命令
        curl_cmd = f"curl -X {method} '{full_url}'"
        
        # 添加 Headers
        headers_text = self.manual_headers_text.get("1.0", self.tk.END).strip()
        if headers_text:
            try:
                headers = parse_header_json_or_lines(headers_text)
                for key, value in headers.items():
                    curl_cmd += f" \\\n  -H '{key}: {value}'"
            except:
                pass
        
        # 添加 Body
        body_text = self.manual_body_text.get("1.0", self.tk.END).strip()
        if body_text and method.upper() in ['POST', 'PUT', 'PATCH']:
            curl_cmd += f" \\\n  -d '{body_text}'"
        
        # 复制到剪贴板
        self.root.clipboard_clear()
        self.root.clipboard_append(curl_cmd)
        
        messagebox.showinfo("成功", "cURL 命令已复制到剪贴板！\n\n" + curl_cmd[:200] + "...")
    
    def format_response_json(self):
        """格式化 JSON 响应"""
        if not self.last_response_data:
            from tkinter import messagebox
            messagebox.showinfo("提示", "暂无响应数据")
            return
        
        response_text = self.last_response_data.response_sample
        
        try:
            # 尝试解析 JSON
            import json
            data = json.loads(response_text)
            formatted = json.dumps(data, indent=2, ensure_ascii=False)
            
            self.manual_response_text.delete("1.0", self.tk.END)
            self.manual_response_text.insert(self.tk.END, formatted)
        except:
            from tkinter import messagebox
            messagebox.showwarning("提示", "响应内容不是有效的 JSON 格式")
    
    def show_raw_response(self):
        """显示原始响应"""
        if not self.last_response_data:
            from tkinter import messagebox
            messagebox.showinfo("提示", "暂无响应数据")
            return
        
        result = self.last_response_data
        text = (
            f"时间: {result.time}\n模式: {result.mode}\nURL: {result.url}\n方法: {result.method}\n"
            f"状态码: {result.status_code}\n耗时: {result.elapsed_ms}ms\n大小: {result.content_length}\n"
            f"Content-Type: {result.content_type}\nServer: {result.server}\nLocation: {result.location}\n"
            f"风险提示: {result.risk_flags}\n备注: {result.note}\n\n响应样本:\n{result.response_sample}"
        )
        
        self.manual_response_text.delete("1.0", self.tk.END)
        self.manual_response_text.insert(self.tk.END, text)
    
    def reset_manual_form(self):
        """重置手动表单"""
        self.manual_method_var.set("GET")
        self.manual_url_var.set("/api")
        self.manual_headers_text.delete("1.0", self.tk.END)
        self.manual_headers_text.insert(self.tk.END, '{\n  "Content-Type": "application/json"\n}')
        self.manual_body_text.delete("1.0", self.tk.END)
        self.manual_query_text.delete("1.0", self.tk.END)
        self.manual_query_text.insert(self.tk.END, "# 示例:\n# page=1\n# limit=10")
        self.resp_status_var.set("-")
        self.resp_time_var.set("-")
        self.last_response_data = None
    
    def clear_history(self):
        """清空历史记录"""
        from tkinter import messagebox
        if messagebox.askyesno("确认", "确定要清空所有历史记录吗？"):
            self.request_history.clear()
            messagebox.showinfo("成功", "历史记录已清空")

    def start_auto_test(self):
        from tkinter import messagebox
        # 检查是否已在运行，防止重复启动
        if self.auto_running:
            messagebox.showwarning("提示", "扫描任务正在进行中，请等待完成或点击停止")
            return
        try:
            config = self.get_config(for_batch=True)
            # 检查目标：优先使用批量目标，如果没有则使用单目标
            batch_targets_input = self.batch_targets_var.get().strip()
            single_base_url = self.single_base_url_var.get().strip()
            
            if not batch_targets_input and not single_base_url:
                messagebox.showwarning("配置错误", "请填写批量目标列表或单目标 Base URL")
                return
            
            # 解析目标列表
            if batch_targets_input:
                targets = parse_targets(batch_targets_input)
            else:
                # 单目标模式：将单个 URL 作为目标列表
                targets = [single_base_url]
            
            if not targets:
                messagebox.showwarning("配置错误", "无法解析目标列表")
                return
            
            methods = [m.strip().upper() for m in self.methods_var.get().split(",") if m.strip()]
            # 检查危险方法
            dangerous_methods = DESTRUCTIVE_METHODS.intersection(methods)
            if dangerous_methods and not config.allow_destructive_methods:
                messagebox.showwarning("安全提醒", f"当前方法包含危险方法 {','.join(dangerous_methods)}，请先在全局配置中勾选\u201c允许危险方法\u201d。")
                return
            # 每次启动自动测试前，都按当前下拉框选择重新加载内置字典
            self.load_builtin_dict()
            
            # 计算预计请求数
            total_requests = len(targets) * len(self.current_paths) * len(methods)
            
            # 确认对话框
            confirm_msg = (
                f"API 黑盒测试任务确认\n\n"
                f"目标数量: {len(targets)}\n"
                f"前 5 个目标:\n" + "\n".join(targets[:5]) + (f"\n... 还有 {len(targets) - 5} 个" if len(targets) > 5 else "") + "\n\n"
                f"字典路径数: {len(self.current_paths)}\n"
                f"方法: {','.join(methods)}\n"
                f"预计请求数: {total_requests}\n\n"
                f"请确认所有目标属于授权测试范围。是否继续？"
            )
            if not messagebox.askyesno("授权确认", confirm_msg):
                return
            
            # 创建实时结果写入器
            self.live_result_path, self.write_live_result, self.close_live_writer = create_live_result_writer(config.output_dir)
            print(f"[GUI] 实时结果文件: {self.live_result_path}")
            
            self.stop_event.clear()
            self.progress_var.set(0)
            self.auto_status_var.set("运行中...")
            self.auto_running = True
            # 禁用开始按钮
            if hasattr(self, "start_btn"):
                self.start_btn.config(state="disabled")
        except Exception as e:
            messagebox.showerror("配置错误", str(e))
            return

        if not config.verify_tls:
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass

        def task():
            try:
                all_results = []
                total_targets = len(targets)
                
                # 设置发现阶段的总请求数（供主线程轮询器读取）
                with self._progress_lock:
                    self._progress_discover_total = len(targets) * len(self.current_paths) * len(methods)
                    self._progress_discover_completed = 0
                    self._progress_auth_compare_total = 0
                    self._progress_auth_compare_completed = 0
                    self._current_phase = "discover"  # discover / auth_compare
                
                for target_idx, target_url in enumerate(targets, 1):
                    if self.stop_event.is_set():
                        break
                    
                    # 为每个目标创建独立的配置
                    target_config = ToolConfig(
                        base_url=target_url.rstrip("/"),
                        auth_header=config.auth_header,
                        cookie=config.cookie,
                        extra_headers=config.extra_headers,
                        user_agent=config.user_agent,
                        proxy=config.proxy,
                        verify_tls=config.verify_tls,
                        timeout=config.timeout,
                        retries=config.retries,
                        threads=config.threads,
                        delay=config.delay,
                        allow_out_of_scope=config.allow_out_of_scope,
                        allow_destructive_methods=config.allow_destructive_methods,
                        output_dir=config.output_dir,
                    )
                    
                    # 状态文本更新（通过共享变量，由主线程轮询器读取）
                    with self._status_lock:
                        self._status_text = f"运行中... [{target_idx}/{total_targets}] 当前目标: {target_url}"
                    
                    def progress(done, total, result):
                        # 只将结果放入队列，并更新共享进度变量
                        self._pending_results.put(result)
                        with self._progress_lock:
                            if self._current_phase == "discover":
                                self._progress_discover_completed += 1
                    
                    target_results = discover_paths(
                        target_config,
                        self.current_paths,
                        methods,
                        success_codes=self.parse_success_codes(),
                        progress_callback=progress,
                        stop_event=self.stop_event,
                    )
                    all_results.extend(target_results)
                    
                    # 授权对比（更新进度条，显示状态文本）
                    if (target_config.auth_header or target_config.cookie) and self.auth_compare_var.get() and not self.stop_event.is_set():
                        limit = int(float(self.auth_compare_limit_var.get() or "100"))
                        
                        # 切换到授权对比阶段
                        with self._progress_lock:
                            self._current_phase = "auth_compare"
                            self._progress_auth_compare_total = min(limit, len(target_results))
                            self._progress_auth_compare_completed = 0
                        
                        with self._status_lock:
                            self._status_text = f"未授权对比中... 目标: {target_url}（最多 {limit} 条）"
                        
                        def auth_progress(done, total, result):
                            # 授权对比阶段：将结果放入队列，并更新进度
                            self._pending_results.put(result)
                            with self._progress_lock:
                                self._progress_auth_compare_completed += 1
                        
                        cmp_results = auth_compare(target_config, target_results, limit=limit, progress_callback=auth_progress, stop_event=self.stop_event)
                        all_results.extend(cmp_results)
                        
                        # 授权对比完成后，切换回 discover 阶段（为下一个目标做准备）
                        with self._progress_lock:
                            self._current_phase = "discover"
                    
                    with self._status_lock:
                        self._status_text = f"[{target_idx}/{total_targets}] 目标 {target_url} 完成"
                
                # 所有阶段完成后设置进度条为 100%
                with self._status_lock:
                    self._status_text = "完成" if not self.stop_event.is_set() else "已停止"
                self.root.after(0, self.progress_var.set, 100)
            except Exception as e:
                error_msg = f"错误: {e}"
                print(f"[GUI task error] {e}", file=sys.stderr)
                import traceback
                traceback.print_exc()
                with self._status_lock:
                    self._status_text = error_msg
            finally:
                # 任务完成后恢复按钮状态
                self.root.after(0, self._finish_auto_test)

        threading.Thread(target=task, daemon=True).start()

    def _start_poller(self):
        """启动主线程轮询器，定期处理结果队列和进度更新"""
        self._poll_results()

    def _poll_results(self):
        """主线程中定期执行，处理待刷新结果和更新进度条"""
        # 1. 批量处理结果队列
        self._do_flush()
        
        # 2. 更新进度条和状态文本（从共享变量读取）
        self._update_progress_from_shared()
        
        # 继续下一次轮询
        self.root.after(self._poll_interval, self._poll_results)

    def _update_progress_from_shared(self):
        """从共享变量读取进度并更新 UI（必须在主线程调用）"""
        # 更新进度条
        with self._progress_lock:
            phase = self._current_phase
            discover_completed = self._progress_discover_completed
            discover_total = self._progress_discover_total
            auth_completed = self._progress_auth_compare_completed
            auth_total = self._progress_auth_compare_total
        
        # 根据阶段计算进度百分比
        if phase == "discover":
            if discover_total > 0:
                pct = (discover_completed / discover_total) * 100
                self.progress_var.set(pct)
        elif phase == "auth_compare":
            if auth_total > 0:
                pct = (auth_completed / auth_total) * 100
                self.progress_var.set(pct)
        
        # 更新状态文本
        with self._status_lock:
            status = self._status_text
        if status:
            self.auto_status_var.set(status)

    def _schedule_flush(self):
        """如果队列中还有大量结果，安排下一次快速刷新"""
        if self._refresh_job is None:
            self._refresh_job = self.root.after(50, self._do_flush)

    def _do_flush(self):
        """执行批量刷新，每次最多处理 _flush_batch_size 条"""
        self._refresh_job = None
        results_to_add = []
        # 从 Queue 中取出最多 _flush_batch_size 条结果
        for _ in range(self._flush_batch_size):
            try:
                result = self._pending_results.get_nowait()
                results_to_add.append(result)
            except queue.Empty:
                break
        
        # 添加到 test_results 并刷新界面
        for result in results_to_add:
            self.add_result_direct(result)
        
        # 批量处理后统一更新统计信息，避免频繁刷新
        if results_to_add:
            self.update_stats()
        
        # 如果还有剩余结果，安排下一轮刷新
        if not self._pending_results.empty():
            self._schedule_flush()

    def add_result_direct(self, result: TestResult):
        """直接添加结果，限制 GUI 内存结果数量"""
        # 实时写入 JSONL 文件
        if hasattr(self, "write_live_result"):
            self.write_live_result(result)
        
        with self.results_lock:
            self.test_results.append(result)
            # 限制内存中的结果数量，避免内存过大
            if len(self.test_results) > self.max_ui_results:
                self.test_results = self.test_results[-self.max_ui_results:]
        
        if hasattr(self, "auto_result_tree") and self.should_show_auto_result(result):
            self._insert_result_row_limited(self.auto_result_tree, result)
        if hasattr(self, "result_tree") and self.should_show_result(result):
            self._insert_result_row_limited(self.result_tree, result)

    def _insert_result_row_limited(self, tree, result: TestResult):
        """插入结果行并限制 Treeview 显示数量"""
        self._insert_result_row(tree, result)
        
        # 如果超过最大显示数量，删除最旧的行
        children = tree.get_children()
        if len(children) > self.max_ui_results:
            remove_count = len(children) - self.max_ui_results
            for item in children[:remove_count]:
                tree.delete(item)

    def _finish_auto_test(self):
        """任务完成后恢复按钮状态"""
        self.auto_running = False
        if hasattr(self, "start_btn"):
            self.start_btn.config(state="normal")
        
        # 先处理完所有待处理的结果，再关闭写入器
        # 给一小段时间让所有工作线程完成写入
        import time
        time.sleep(0.1)  # 等待可能的异步写入完成
        
        # 关闭实时写入器
        if hasattr(self, "close_live_writer"):
            try:
                self.close_live_writer()
                print(f"[GUI] 实时结果已保存: {self.live_result_path}")
            except Exception as e:
                print(f"[GUI] 关闭实时写入器失败: {e}")
        
        # 刷新统计信息
        self.update_stats()

    def stop_auto_test(self):
        self.stop_event.set()
        self.auto_status_var.set("正在停止...")

    def run_cors_test(self):
        """运行 CORS 测试，支持单目标和批量目标"""
        from tkinter import messagebox

        if self.auto_running:
            messagebox.showwarning("提示", "当前已有自动扫描任务运行，请先停止或等待完成")
            return

        try:
            config = self.get_config(for_batch=False)

            targets_input = ""
            if hasattr(self, "batch_targets_var"):
                targets_input = self.batch_targets_var.get().strip()

            if not targets_input and hasattr(self, "single_base_url_var"):
                targets_input = self.single_base_url_var.get().strip()

            if not targets_input:
                messagebox.showwarning("提示", "请先设置测试目标")
                return

            targets = parse_targets(targets_input, scheme_mode="both")
            if not targets:
                messagebox.showwarning("提示", "无法解析测试目标")
                return

            cors_limit = 50
            test_paths = self.current_paths[:cors_limit]

            if not test_paths:
                messagebox.showwarning("提示", "没有可测试的路径")
                return

            test_items = []
            for target in targets:
                for path in test_paths:
                    test_items.append((target, build_url(target, path)))

            total_paths = len(self.current_paths)
            confirm = messagebox.askyesno(
                "CORS 测试确认",
                f"目标数量：{len(targets)}\n"
                f"每个目标测试路径数：{len(test_paths)}\n"
                f"预计 URL 数量：{len(test_items)}\n\n"
                f"当前字典共有 {total_paths} 条路径，CORS 测试默认只测试前 {cors_limit} 条路径。\n\n"
                f"是否继续？"
            )
            if not confirm:
                return

        except Exception as e:
            messagebox.showerror("配置错误", str(e))
            return

        self.auto_running = True
        self.stop_event.clear()
        self.auto_status_var.set(f"CORS 测试中. 0/{len(test_items)}")

        def task():
            completed = 0
            try:
                headers = config.build_headers()
                total = len(test_items)

                for target, url in test_items:
                    if self.stop_event.is_set():
                        break

                    target_config = ToolConfig(
                        base_url=target.rstrip("/"),
                        auth_header=config.auth_header,
                        cookie=config.cookie,
                        extra_headers=config.extra_headers,
                        user_agent=config.user_agent,
                        proxy=config.proxy,
                        verify_tls=config.verify_tls,
                        timeout=config.timeout,
                        retries=config.retries,
                        threads=config.threads,
                        delay=config.delay,
                        allow_out_of_scope=config.allow_out_of_scope,
                        allow_destructive_methods=config.allow_destructive_methods,
                        output_dir=config.output_dir,
                    )

                    session = build_session(target_config)
                    try:
                        cors_results = test_cors(session, url, headers, target_config.timeout)
                        for result in cors_results:
                            self.root.after(0, self.add_result_direct, result)
                    finally:
                        session.close()

                    completed += 1
                    self.root.after(
                        0,
                        self.auto_status_var.set,
                        f"CORS 测试中. {completed}/{total} 当前目标: {target}"
                    )

                self.root.after(
                    0,
                    self.auto_status_var.set,
                    f"CORS 测试完成: {completed}/{len(test_items)}"
                )
                # CORS 测试完成后更新统计信息
                self.root.after(0, self.update_stats)

            except Exception as e:
                self.root.after(0, messagebox.showerror, "CORS 测试错误", str(e))
            finally:
                # 无论成功或失败，都要恢复运行状态
                self.root.after(0, self._finish_auto_test)

        threading.Thread(target=task, daemon=True).start()

    def clear_results(self):
        from tkinter import messagebox
        # 检查是否有任务在运行
        if self.auto_running:
            messagebox.showwarning("提示", "当前有任务正在运行，请先停止扫描后再清空结果")
            return
        
        with self.results_lock:
            self.test_results.clear()
        
        # 清空待刷新队列，防止旧结果被刷回来
        while not self._pending_results.empty():
            try:
                self._pending_results.get_nowait()
            except queue.Empty:
                break
        
        # 取消待执行的刷新任务
        if self._refresh_job is not None:
            self.root.after_cancel(self._refresh_job)
            self._refresh_job = None
        
        for tree_name in ["result_tree", "auto_result_tree"]:
            tree = getattr(self, tree_name, None)
            if tree is not None:
                for item in tree.get_children():
                    tree.delete(item)
        self.update_stats()

    def _do_export(self, results: List[TestResult], desc: str):
        """执行导出操作"""
        from tkinter import messagebox
        if not results:
            messagebox.showwarning("提示", f"没有{desc}可导出")
            return
        try:
            config = self.get_config()
            json_path, csv_path, html_path = write_outputs(results, config.output_dir)
            messagebox.showinfo("导出成功", f"{desc}\nJSON: {json_path}\nCSV: {csv_path}\nHTML: {html_path}")
        except Exception as e:
            messagebox.showerror("导出失败", str(e))

    def export_all_results(self):
        """导出全部结果"""
        with self.results_lock:
            results = list(self.test_results)
        self._do_export(results, "全部结果")

    def export_filtered_auto_results(self):
        """导出自动模式筛选结果（使用 should_show_auto_result）"""
        with self.results_lock:
            results = list(self.test_results)
        filtered = [r for r in results if self.should_show_auto_result(r)]
        self._do_export(filtered, "自动模式筛选结果")

    def export_filtered_all_results(self):
        """导出全局筛选结果（使用 should_show_result）"""
        with self.results_lock:
            results = list(self.test_results)
        filtered = [r for r in results if self.should_show_result(r)]
        self._do_export(filtered, "筛选结果")

    def show_detail(self, event):
        tree = event.widget
        selected = tree.selection()
        if not selected:
            return
        # 使用 iid（id字段）匹配，避免同一秒同一URL多方法请求导致详情错位
        item_id = selected[0]
        matched = None
        with self.results_lock:
            for r in self.test_results:
                if r.id == item_id:
                    matched = r
                    break
        if not matched:
            return
        from tkinter import Toplevel, scrolledtext
        win = Toplevel(self.root)
        win.title("结果详情")
        win.geometry("760x520")
        text = scrolledtext.ScrolledText(win, wrap=self.tk.WORD)
        text.pack(fill=self.tk.BOTH, expand=True, padx=10, pady=10)
        text.insert(self.tk.END, json.dumps(asdict(matched), ensure_ascii=False, indent=2))


def run_gui() -> int:
    try:
        import tkinter as tk
    except Exception as e:
        print(f"[!] 当前环境无法启动 GUI：{e}", file=sys.stderr)
        return 1
    root = tk.Tk()
    APITesterGUI(root)
    root.mainloop()
    return 0


# =========================
# 参数入口
# =========================

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="APIShield Scanner",
        description="APIShield Scanner - Professional API Blackbox Testing Tool (GUI + CLI)",
        epilog="""
Examples:
  python apishield_scanner.py --gui                                    # Start GUI
  python apishield_scanner.py --cli -u example.com                     # Quick scan
  python apishield_scanner.py --cli -u target.com -t 30 -d 0.03       # High performance scan
  python apishield_scanner.py --cli -u a.com,b.com -p 2 -t 20         # Multi-target parallel scan
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--gui", "-g", action="store_true", help="Start GUI graphical interface mode")
    mode.add_argument("--cli", "-c", action="store_true", help="Start CLI command-line automatic mode")

    parser.add_argument("--targets", "-u", help="Target list, supports comma-separated multiple targets. If no protocol, auto-generates http:// and https:// versions. e.g.: 192.168.1.10,example.com,https://abc.com")
    parser.add_argument("--base-url", help="[DEPRECATED] Target base URL, use --targets/-u instead. e.g. https://example.com")
    parser.add_argument("--paths-file", "-w", help="Custom path dictionary file, one path per line; merges with built-in paths")
    parser.add_argument("--dict-size", "-D", type=int, default=1000, help="Built-in path dictionary size, default 1000")
    parser.add_argument("--methods", "-m", default="GET", help="HTTP methods, default GET")
    parser.add_argument("--success-codes", "-s", default="200,201,202,204,301,302,307,308,401,403,405", help="Status codes considered valuable")
    parser.add_argument("--allow-destructive-methods", action="store_true", help="Allow dangerous methods: POST/PUT/PATCH/DELETE/TRACE/CONNECT/WebDAV")
    parser.add_argument("--body", "-b", default=None, help="Request body string for POST/PUT/PATCH/DELETE, not sent by default")

    parser.add_argument("--auth-header", "-H", help="Authorization header content, e.g. 'Bearer xxxxx' or 'Basic xxxxx'")
    parser.add_argument("--cookie", "-C", help="Cookie content, e.g. 'SESSION=xxx; token=yyy'")
    parser.add_argument("--header", "-e", action="append", help="Additional request headers, repeatable, e.g. -e 'X-Test: 1'")
    parser.add_argument("--user-agent", "-A", default="APIShield-Scanner/1.0", help="User-Agent string")

    parser.add_argument("--processes", "-p", type=int, default=1, help="Number of parallel processes for target scanning, default 1, recommended range 1-16")
    parser.add_argument("--threads", "-t", type=int, default=20, help="Concurrent threads per target, default 20")
    parser.add_argument("--timeout", "-T", type=int, default=5, help="Request timeout in seconds, default 5")
    parser.add_argument("--delay", "-d", type=float, default=0, help="Delay before each request in seconds, default 0")
    parser.add_argument("--retries", "-r", type=int, default=1, help="Retry count on network errors, default 1")
    parser.add_argument("--limit", "-l", type=int, default=0, help="Maximum number of paths to use, 0 means unlimited")

    tls = parser.add_mutually_exclusive_group()
    tls.add_argument("--verify-tls", dest="verify_tls", action="store_true", default=True, help="Verify TLS certificates, enabled by default")
    tls.add_argument("--no-verify-tls", dest="verify_tls", action="store_false", help="Skip TLS verification, suitable for self-signed certificates")
    parser.add_argument("--proxy", "-x", help="Proxy address, e.g. http://127.0.0.1:8080, useful for Burp Suite integration")
    parser.add_argument("--allow-out-of-scope", action="store_true", help="Allow requests outside base-url domain scope, disabled by default")

    parser.add_argument("--auth-compare", action="store_true", default=True, help="Perform unauthorized comparison when Authorization/Cookie exists, enabled by default")
    parser.add_argument("--no-auth-compare", dest="auth_compare", action="store_false", help="Disable unauthorized comparison")
    parser.add_argument("--auth-compare-limit", type=int, default=100, help="Maximum number of endpoints for authorization comparison, default 100")

    parser.add_argument("--output-dir", "-o", default="api_test_output", help="Output directory, default api_test_output")
    parser.add_argument("--show-all", action="store_true", help="Print all request results; default shows only valuable results")
    parser.add_argument("--scheme-mode", default="both", choices=["both", "http", "https"], help="Protocol mode for targets without protocol: both(http+https)/http/https, default both")
    parser.add_argument("--yes", "-y", action="store_true", help="Skip authorization confirmation prompt, suitable for batch processing")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    # 不带参数时显示帮助信息（类似 dirsearch）
    if not args.gui and not args.cli:
        parser.print_help()
        return 0

    if args.gui:
        return run_gui()

    if args.cli:
        if not args.targets and not args.base_url:
            print("[!] CLI 模式必须提供 --targets 或 --base-url", file=sys.stderr)
            return 2
        if args.processes < 1 or args.processes > 16:
            print("[!] --processes 建议在 1-16 之间", file=sys.stderr)
            return 2
        if args.threads < 1 or args.threads > 50:
            print("[!] --threads 建议在 1-50 之间", file=sys.stderr)
            return 2
        if args.timeout < 1 or args.timeout > 120:
            print("[!] --timeout 建议在 1-120 秒之间", file=sys.stderr)
            return 2
        if args.delay < 0:
            print("[!] --delay 不能小于 0", file=sys.stderr)
            return 2
        return run_cli(args)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
