"""Kiểm soát ứng dụng đa tín hiệu (Multi-Signal App Identity — F2):
Ưu tiên đối chiếu:
  1. Chữ ký Authenticode `publisher` + PE `original_filename` / `product_name`
     (vượt qua cả cập nhật tự động đổi SHA-256 lẫn đổi tên tệp .exe).
  2. Mã băm `sha256` hoặc `sha256_list` (chặn ứng dụng không ký số bị đổi tên).
  3. Tên tiến trình `process_name` (có hỗ trợ `parent_process_names` để phân biệt
     `javaw.exe` do `MinecraftLauncher.exe` khởi chạy với công cụ học tập Java).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

import psutil

from agent.shared.constants import SYSTEM_PROTECTED_PROCESSES


@dataclass(frozen=True)
class PEAppIdentity:
    """Siêu dữ liệu định danh tệp PE & chữ ký Authenticode (chỉ đọc metadata hệ thống — NT2)."""

    original_filename: str | None = None
    product_name: str | None = None
    company_name: str | None = None
    publisher: str | None = None
    authenticode_verified: bool = False


@dataclass(frozen=True)
class AppDecision:
    allowed: bool
    process_name: str
    sha256: str | None
    matched_by: str | None = None  # "publisher_identity" | "sha256" | "name_parent" | "name" | None
    reason: str = ""
    rule_label: str = ""
    rule_process_name: str = ""
    discovered_new_sha256: str | None = None
    publisher: str | None = None
    original_filename: str | None = None
    product_name: str | None = None
    group: str = ""


@lru_cache(maxsize=1024)
def _sha256_cached(exe_path: str, mtime_ns: int, size_bytes: int) -> str:
    """Tính SHA-256 của tệp thực thi có cache LRU theo (path, mtime, size) để tối ưu CPU (M4)."""
    _ = (mtime_ns, size_bytes)
    h = hashlib.sha256()
    with open(exe_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def compute_file_sha256(exe_path: str | Path | None) -> str | None:
    if not exe_path:
        return None
    try:
        p = str(exe_path)
        st = os.stat(p)
        return _sha256_cached(p, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _extract_pe_version_strings(exe_path: str) -> tuple[str | None, str | None, str | None]:
    """Đọc OriginalFilename, ProductName, CompanyName bằng win32api.GetFileVersionInfo."""
    if sys.platform != "win32":
        return None, None, None
    try:
        import win32api  # type: ignore[import-untyped]
    except Exception:
        return None, None, None

    try:
        translations: list[tuple[int, int]] = []
        try:
            raw_trans = win32api.GetFileVersionInfo(exe_path, r"\VarFileInfo\Translation")
            if raw_trans:
                translations.extend(raw_trans)
        except Exception:
            pass
        # Fallback ngôn ngữ phổ biến (US English Unicode / ANSI)
        for pair in ((0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)):
            if pair not in translations:
                translations.append(pair)

        orig_name: str | None = None
        prod_name: str | None = None
        comp_name: str | None = None
        for lang, codepage in translations:
            prefix = f"\\StringFileInfo\\{lang:04X}{codepage:04X}\\"
            if not orig_name:
                try:
                    val = win32api.GetFileVersionInfo(exe_path, prefix + "OriginalFilename")
                    if val and str(val).strip():
                        orig_name = str(val).strip()
                except Exception:
                    pass
            if not prod_name:
                try:
                    val = win32api.GetFileVersionInfo(exe_path, prefix + "ProductName")
                    if val and str(val).strip():
                        prod_name = str(val).strip()
                except Exception:
                    pass
            if not comp_name:
                try:
                    val = win32api.GetFileVersionInfo(exe_path, prefix + "CompanyName")
                    if val and str(val).strip():
                        comp_name = str(val).strip()
                except Exception:
                    pass
            if orig_name and prod_name and comp_name:
                break
        return orig_name, prod_name, comp_name
    except Exception:
        return None, None, None


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.c_void_p),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


def _verify_authenticode_signature(exe_path: str) -> bool:
    """Xác thực chữ ký Authenticode ngoại tuyến (không gửi truy vấn mạng ra ngoài) qua WinVerifyTrust."""
    if sys.platform != "win32":
        return False
    try:
        wintrust = ctypes.windll.wintrust  # type: ignore[attr-defined]
        wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(_WINTRUST_DATA)]
        wintrust.WinVerifyTrust.restype = wintypes.LONG

        # WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        action_guid = _GUID(
            0x00AAC56B,
            0xCD44,
            0x11D0,
            (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
        )
        file_info = _WINTRUST_FILE_INFO(
            cbStruct=ctypes.sizeof(_WINTRUST_FILE_INFO),
            pcwszFilePath=exe_path,
            hFile=None,
            pgKnownSubject=None,
        )
        # WTD_UI_NONE=2, WTD_REVOKE_NONE=0, WTD_CHOICE_FILE=1, WTD_STATEACTION_VERIFY=1,
        # WTD_CACHE_ONLY_URL_RETRIEVAL=0x1000 | WTD_REVOCATION_CHECK_NONE=0x10
        wtd = _WINTRUST_DATA(
            cbStruct=ctypes.sizeof(_WINTRUST_DATA),
            pPolicyCallbackData=None,
            pSIPClientData=None,
            dwUIChoice=2,
            fdwRevocationChecks=0,
            dwUnionChoice=1,
            pFile=ctypes.pointer(file_info),
            dwStateAction=1,
            hWVTStateData=None,
            pwszURLReference=None,
            dwProvFlags=0x00001010,
            dwUIContext=0,
            pSignatureSettings=None,
        )
        status = int(wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wtd)))
        # Đóng handle state data sạch sẽ (WTD_STATEACTION_CLOSE = 2)
        wtd.dwStateAction = 2
        wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wtd))
        return status == 0
    except Exception:
        return False


def _extract_authenticode_publisher(exe_path: str) -> tuple[str | None, bool]:
    """Trích xuất tên nhà phát hành (Signer Simple Display Name) qua CryptQueryObject + WinVerifyTrust."""
    if sys.platform != "win32":
        return None, False
    try:
        crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
        crypt32.CryptQueryObject.argtypes = [
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        crypt32.CryptQueryObject.restype = wintypes.BOOL
        crypt32.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p
        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD
        crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
        crypt32.CertFreeCertificateContext.restype = wintypes.BOOL
        crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        crypt32.CertCloseStore.restype = wintypes.BOOL
        crypt32.CryptMsgClose.argtypes = [ctypes.c_void_p]
        crypt32.CryptMsgClose.restype = wintypes.BOOL

        encoding = wintypes.DWORD(0)
        content_type = wintypes.DWORD(0)
        format_type = wintypes.DWORD(0)
        h_store = ctypes.c_void_p()
        h_msg = ctypes.c_void_p()

        # CERT_QUERY_OBJECT_FILE=1, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED=1024, CERT_QUERY_FORMAT_FLAG_BINARY=2
        ok = crypt32.CryptQueryObject(
            1,
            ctypes.c_wchar_p(exe_path),
            1024,
            2,
            0,
            ctypes.byref(encoding),
            ctypes.byref(content_type),
            ctypes.byref(format_type),
            ctypes.byref(h_store),
            ctypes.byref(h_msg),
            None,
        )
        if not ok or not h_store.value:
            return None, False

        publisher: str | None = None
        try:
            cert_ctx = crypt32.CertEnumCertificatesInStore(h_store, None)
            best_candidates: list[str] = []
            while cert_ctx:
                buf = ctypes.create_unicode_buffer(256)
                # CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
                length = crypt32.CertGetNameStringW(cert_ctx, 4, 0, None, buf, 256)
                if length > 1 and buf.value.strip():
                    best_candidates.append(buf.value.strip())
                cert_ctx = crypt32.CertEnumCertificatesInStore(h_store, cert_ctx)
            # Lọc bỏ tên CA trung gian phổ biến nếu có chứng chỉ leaf
            ca_keywords = ("root", "authority", "digicert", "sectigo", "globalsign", "verisign", "entrust", "timestamp")
            for cand in best_candidates:
                if not any(k in cand.lower() for k in ca_keywords):
                    publisher = cand
                    break
            if not publisher and best_candidates:
                publisher = best_candidates[0]
        finally:
            if h_store.value:
                crypt32.CertCloseStore(h_store, 0)
            if h_msg.value:
                crypt32.CryptMsgClose(h_msg)

        if not publisher:
            return None, False
        verified = _verify_authenticode_signature(exe_path)
        return publisher, verified
    except Exception:
        return None, False


@lru_cache(maxsize=1024)
def _inspect_pe_identity_cached(exe_path: str, mtime_ns: int, size_bytes: int) -> PEAppIdentity:
    """Đọc PE VersionInfo + Authenticode Publisher có cache LRU theo (path, mtime, size) (M4 ~0% CPU)."""
    _ = (mtime_ns, size_bytes)
    orig_name, prod_name, comp_name = _extract_pe_version_strings(exe_path)
    signer_pub, verified = _extract_authenticode_publisher(exe_path)
    return PEAppIdentity(
        original_filename=orig_name,
        product_name=prod_name,
        company_name=comp_name,
        publisher=signer_pub or (comp_name if verified else None),
        authenticode_verified=verified,
    )


def inspect_pe_identity(exe_path: str | Path | None) -> PEAppIdentity:
    """Trả về thông tin định danh PE & chữ ký Authenticode của tệp thực thi (cached)."""
    if not exe_path:
        return PEAppIdentity()
    try:
        p = str(exe_path)
        st = os.stat(p)
        return _inspect_pe_identity_cached(p, st.st_mtime_ns, st.st_size)
    except OSError:
        return PEAppIdentity()


def _rule_hash_set(rule: dict[str, Any]) -> set[str]:
    hashes: set[str] = set()
    single = str(rule.get("sha256") or "").strip().lower()
    if len(single) == 64:
        hashes.add(single)
    for item in rule.get("sha256_list") or []:
        h = str(item or "").strip().lower()
        if len(h) == 64:
            hashes.add(h)
    return hashes


def _rule_needs_pe_inspection(rule: dict[str, Any]) -> bool:
    return bool(
        str(rule.get("publisher") or "").strip()
        and (
            str(rule.get("original_filename") or "").strip()
            or str(rule.get("product_name") or "").strip()
        )
    )


def _match_priority_1_publisher_identity(rule: dict[str, Any], pe_info: PEAppIdentity) -> bool:
    """Ưu tiên 1: Xác thực Authenticode publisher + (original_filename HOẶC product_name)."""
    if not pe_info.authenticode_verified:
        return False
    rule_pub = str(rule.get("publisher") or "").strip().lower()
    rule_orig = str(rule.get("original_filename") or "").strip().lower()
    rule_prod = str(rule.get("product_name") or "").strip().lower()
    if not rule_pub or not (rule_orig or rule_prod):
        return False

    pe_pub = (pe_info.publisher or "").strip().lower()
    if not pe_pub or pe_pub != rule_pub:
        return False

    pe_orig = (pe_info.original_filename or "").strip().lower()
    pe_prod = (pe_info.product_name or "").strip().lower()
    orig_match = bool(rule_orig) and bool(pe_orig) and pe_orig == rule_orig
    prod_match = bool(rule_prod) and bool(pe_prod) and pe_prod == rule_prod
    return orig_match or prod_match


def _match_priority_2_hash(rule: dict[str, Any], file_hash: str | None) -> bool:
    """Ưu tiên 2: Đối chiếu sha256 hoặc sha256_list (bắt ứng dụng không ký số bị đổi tên)."""
    if not file_hash:
        return False
    return file_hash.lower() in _rule_hash_set(rule)


def _match_priority_3_name_and_parent(
    rule: dict[str, Any],
    norm_name: str,
    norm_parent: str | None,
) -> tuple[bool, str]:
    """Ưu tiên 3: Đối chiếu process_name (tôn trọng parent_process_names nếu luật có quy định)."""
    rule_name = str(rule.get("process_name") or "").strip().lower()
    if not rule_name or norm_name != rule_name:
        return False, ""
    raw_parents = rule.get("parent_process_names") or []
    allowed_parents = {str(p).strip().lower() for p in raw_parents if str(p).strip()}
    if allowed_parents:
        if norm_parent and norm_parent in allowed_parents:
            return True, "name_parent"
        return False, ""
    return True, "name"


class AppController:
    """Quét tiến trình định kỳ và đối chiếu đa tín hiệu (Authenticode/PE -> SHA-256 -> Name+Parent)."""

    def __init__(
        self,
        *,
        pe_inspector: Callable[[str | Path | None], PEAppIdentity] | None = None,
        sha256_fn: Callable[[str | Path | None], str | None] | None = None,
    ) -> None:
        self._pe_inspector = pe_inspector or inspect_pe_identity
        self._sha256_fn = sha256_fn or compute_file_sha256

    def _build_decision_for_rule(
        self,
        *,
        rule: dict[str, Any],
        norm_name: str,
        file_hash: str | None,
        matched_by: str,
        pe_info: PEAppIdentity,
        group_used_seconds: dict[str, float] | None,
        group_budgets: dict[str, int] | None = None,
    ) -> AppDecision | None:
        action = str(rule.get("action", "")).lower()
        rule_name = str(rule.get("process_name", "")).strip().lower()
        label = str(rule.get("label") or rule.get("product_name") or rule_name or "Ứng dụng")
        group_key = str(rule.get("group") or rule.get("label") or "games").strip().lower()

        discovered_new_sha256: str | None = None
        if matched_by == "publisher_identity" and file_hash and file_hash not in _rule_hash_set(rule):
            discovered_new_sha256 = file_hash

        common_kwargs: dict[str, Any] = {
            "process_name": norm_name,
            "sha256": file_hash,
            "matched_by": matched_by,
            "rule_label": label,
            "rule_process_name": rule_name or norm_name,
            "discovered_new_sha256": discovered_new_sha256,
            "publisher": pe_info.publisher or rule.get("publisher"),
            "original_filename": pe_info.original_filename or rule.get("original_filename"),
            "product_name": pe_info.product_name or rule.get("product_name"),
            "group": str(rule.get("group") or ""),
        }

        if action == "allow":
            return AppDecision(allowed=True, **common_kwargs)

        if action == "budget":
            budget_min = rule.get("group_budget_min")
            if budget_min is None and group_budgets is not None:
                gb = group_budgets.get(group_key)
                if gb is not None and int(gb) > 0:
                    budget_min = int(gb)
            used_sec = float((group_used_seconds or {}).get(group_key, 0.0))
            if budget_min is not None and int(budget_min) > 0 and used_sec >= int(budget_min) * 60:
                return AppDecision(
                    allowed=False,
                    reason=(
                        f"Nhóm {label} ({norm_name}) đã dùng hết ngân sách {int(budget_min)} phút hôm nay "
                        f"theo thỏa thuận của Bố/Mẹ."
                    ),
                    **common_kwargs,
                )
            return AppDecision(allowed=True, **common_kwargs)

        if action == "block":
            return AppDecision(
                allowed=False,
                reason=f"Ứng dụng {label} ({norm_name}) đang tạm dừng theo thỏa thuận của Bố/Mẹ.",
                **common_kwargs,
            )

        return None

    def evaluate_process(
        self,
        process_name: str,
        exe_path: str | Path | None,
        app_rules: list[dict[str, Any]],
        *,
        parent_process_name: str | None = None,
        pe_identity: PEAppIdentity | None = None,
        group_used_seconds: dict[str, float] | None = None,
        group_budgets: dict[str, int] | None = None,
    ) -> AppDecision:
        norm_name = (process_name or "").strip().lower()
        if not norm_name or norm_name in SYSTEM_PROTECTED_PROCESSES:
            return AppDecision(allowed=True, process_name=norm_name, sha256=None)

        file_hash = self._sha256_fn(exe_path)
        norm_parent = (parent_process_name or "").strip().lower() or None

        if not app_rules:
            return AppDecision(allowed=True, process_name=norm_name, sha256=file_hash)

        if pe_identity is not None:
            pe_info = pe_identity
        elif exe_path is not None and any(_rule_needs_pe_inspection(r) for r in app_rules):
            pe_info = self._pe_inspector(exe_path)
        else:
            pe_info = PEAppIdentity()

        # Trong mỗi tầng ưu tiên, kiểm tra allow trước, sau đó đến budget và block
        action_order = {"allow": 0, "budget": 1, "block": 2}
        ordered_rules = sorted(
            app_rules,
            key=lambda r: action_order.get(str(r.get("action", "")).lower(), 3),
        )

        # Ưu tiên 1: Verified Authenticode publisher + original_filename / product_name
        for rule in ordered_rules:
            if _match_priority_1_publisher_identity(rule, pe_info):
                decision = self._build_decision_for_rule(
                    rule=rule,
                    norm_name=norm_name,
                    file_hash=file_hash,
                    matched_by="publisher_identity",
                    pe_info=pe_info,
                    group_used_seconds=group_used_seconds,
                    group_budgets=group_budgets,
                )
                if decision is not None:
                    return decision

        # Ưu tiên 2: sha256 hoặc sha256_list (bắt ứng dụng không ký số bị đổi tên)
        for rule in ordered_rules:
            if _match_priority_2_hash(rule, file_hash):
                decision = self._build_decision_for_rule(
                    rule=rule,
                    norm_name=norm_name,
                    file_hash=file_hash,
                    matched_by="sha256",
                    pe_info=pe_info,
                    group_used_seconds=group_used_seconds,
                    group_budgets=group_budgets,
                )
                if decision is not None:
                    return decision

        # Ưu tiên 3: process_name (tôn trọng parent_process_names nếu luật có chỉ định)
        for rule in ordered_rules:
            matched, match_kind = _match_priority_3_name_and_parent(rule, norm_name, norm_parent)
            if matched:
                decision = self._build_decision_for_rule(
                    rule=rule,
                    norm_name=norm_name,
                    file_hash=file_hash,
                    matched_by=match_kind,
                    pe_info=pe_info,
                    group_used_seconds=group_used_seconds,
                    group_budgets=group_budgets,
                )
                if decision is not None:
                    return decision

        return AppDecision(allowed=True, process_name=norm_name, sha256=file_hash)

    def scan_and_enforce(
        self,
        policy: dict[str, Any],
        *,
        on_blocked: Callable[[AppDecision], None] | None = None,
        dry_run: bool = False,
        group_used_seconds: dict[str, float] | None = None,
    ) -> list[AppDecision]:
        """Quét toàn bộ tiến trình đang chạy; thông báo giải thích (NT4) trước khi dừng tiến trình."""
        app_rules = list(policy.get("app_rules") or [])
        if not app_rules:
            return []

        self_pids = {os.getpid(), os.getppid()}
        procs_snapshot: list[tuple[psutil.Process, dict[str, Any]]] = []
        pid_to_name: dict[int, str] = {}
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe"]):
            try:
                info = proc.info
                pid = info.get("pid")
                pname = str(info.get("name") or "")
                if pid is not None and pname:
                    pid_to_name[int(pid)] = pname.strip().lower()
                procs_snapshot.append((proc, info))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        blocked_list: list[AppDecision] = []
        for proc, info in procs_snapshot:
            try:
                if info.get("pid") in self_pids:
                    continue
                pname = str(info.get("name") or "")
                pexe = info.get("exe")
                ppid = info.get("ppid")
                parent_name = pid_to_name.get(int(ppid)) if ppid is not None else None
                decision = self.evaluate_process(
                    pname,
                    pexe,
                    app_rules,
                    parent_process_name=parent_name,
                    group_used_seconds=group_used_seconds,
                    group_budgets=policy.get("group_budgets"),
                )
                if not decision.allowed:
                    blocked_list.append(decision)
                    if on_blocked is not None:
                        on_blocked(decision)
                    if not dry_run:
                        proc.terminate()
                        try:
                            proc.wait(timeout=2)
                        except psutil.TimeoutExpired:
                            proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        return blocked_list
