#!/usr/bin/env python3
"""dgpu_detective —— 识别到底是谁在占用独立显卡。

数据来源：Windows WDDM 图形内核的性能计数器（任务管理器「性能→GPU」同款数据），
经 pdh.dll 的 PDH API 读取；显卡身份经 dxgi.dll 的 DXGI 枚举确认。
对 D3D / Vulkan / OpenGL / CUDA 全部生效——它们都过 WDDM 这一层。

计数器实例名自带 pid + luid，天然构成「哪个进程在哪块显卡上」的映射：
    pid_1234_luid_0x00000000_0x0000C837_phys_0
    pid_1234_luid_0x00000000_0x0000C837_phys_0_eng_0_engtype_3D

注意：进程只要在显卡上创建了 GPU 上下文，引擎计数器实例就会出现，
即使利用率 0%、显存 0——这正是抓「导致独显关不掉的隐藏持有者」的依据。

仅 Python 标准库，无需管理员权限。
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import winreg
from collections import defaultdict
from dataclasses import dataclass, field
from ctypes import wintypes

if sys.stdout and sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# ---------------------------------------------------------------------------
# DXGI：枚举显卡适配器（精简自 gputaskman/dxgi.py）
# ---------------------------------------------------------------------------

VENDOR_NVIDIA = 0x10DE
VENDOR_AMD = 0x1002
VENDOR_INTEL = 0x8086
VENDORS = {0x10DE: "NVIDIA", 0x1002: "AMD", 0x8086: "Intel", 0x1414: "Microsoft", 0x5143: "Qualcomm"}

# 核显的 DedicatedVideoMemory 一般是 0 或很小的 carve-out，达到该值视为独显
DISCRETE_VRAM_THRESHOLD = 512 * 1024 * 1024


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _DESC1(ctypes.Structure):
    _fields_ = [
        ("Description", ctypes.c_wchar * 128),
        ("VendorId", wintypes.UINT),
        ("DeviceId", wintypes.UINT),
        ("SubSysId", wintypes.UINT),
        ("Revision", wintypes.UINT),
        ("DedicatedVideoMemory", ctypes.c_size_t),
        ("DedicatedSystemMemory", ctypes.c_size_t),
        ("SharedSystemMemory", ctypes.c_size_t),
        ("AdapterLuid", _LUID),
        ("Flags", wintypes.UINT),
    ]


class _GUID(ctypes.Structure):
    _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD),
                ("d4", ctypes.c_ubyte * 8)]


_IID_IDXGIFactory1 = _GUID(
    0x770AAE78, 0xF26F, 0x4DBA,
    (ctypes.c_ubyte * 8)(0xA8, 0x29, 0x25, 0x3C, 0x83, 0xD1, 0xB3, 0x87),
)


@dataclass
class Adapter:
    luid: int
    name: str
    vendor_id: int
    device_id: int = 0   # PCI DeviceId（代际判定用，如 50 系 0x28xx）
    dedicated_vram: int = 0
    shared_system: int = 0
    software: bool = False

    @property
    def vendor(self) -> str:
        return VENDORS.get(self.vendor_id, hex(self.vendor_id))

    @property
    def discrete(self) -> bool:
        """判定独显：软件适配器不算；NVIDIA 直接是独显；其余按独立显存规模判。"""
        if self.software:
            return False
        if self.vendor_id == VENDOR_NVIDIA:
            return True
        return self.dedicated_vram >= DISCRETE_VRAM_THRESHOLD


def _vcall(obj: ctypes.c_void_p, index: int, restype, *argtypes):
    vtbl = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
    return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(vtbl[index])


def enumerate_adapters() -> list[Adapter]:
    dxgi = ctypes.WinDLL("dxgi")
    factory = ctypes.c_void_p()
    if dxgi.CreateDXGIFactory1(ctypes.byref(_IID_IDXGIFactory1), ctypes.byref(factory)) != 0:
        raise OSError("DXGI adapter discovery failed")
    out: list[Adapter] = []
    try:
        enum_adapters1 = _vcall(factory, 12, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p))
        i = 0
        while True:
            adapter = ctypes.c_void_p()
            if enum_adapters1(factory, i, ctypes.byref(adapter)) != 0:
                break  # DXGI_ERROR_NOT_FOUND：枚举结束
            try:
                desc = _DESC1()
                if _vcall(adapter, 10, ctypes.c_long, ctypes.POINTER(_DESC1))(adapter, ctypes.byref(desc)) == 0:
                    luid = ((desc.AdapterLuid.HighPart & 0xFFFFFFFF) << 32) | desc.AdapterLuid.LowPart
                    out.append(Adapter(
                        luid=luid,
                        name=desc.Description,
                        vendor_id=desc.VendorId,
                        device_id=desc.DeviceId,
                        dedicated_vram=desc.DedicatedVideoMemory,
                        shared_system=desc.SharedSystemMemory,
                        software=bool(desc.Flags & 2),
                    ))
            finally:
                _vcall(adapter, 2, wintypes.ULONG)(adapter)  # Release
            i += 1
    finally:
        _vcall(factory, 2, wintypes.ULONG)(factory)  # Release
    return out


# ---------------------------------------------------------------------------
# PDH：Windows GPU 性能计数器（精简自 gputaskman/pdh.py）
# ---------------------------------------------------------------------------

PDH_FMT_DOUBLE = 0x00000200
PDH_FMT_NOCAP100 = 0x00008000
PDH_MORE_DATA = 0x800007D2


class _Value(ctypes.Union):
    _fields_ = [
        ("longValue", ctypes.c_long),
        ("doubleValue", ctypes.c_double),
        ("largeValue", ctypes.c_longlong),
        ("str", ctypes.c_wchar_p),
    ]


class _FmtValue(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("u", _Value)]


class _Item(ctypes.Structure):
    _fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", _FmtValue)]


_pdh = None


def _load_pdh():
    """pdh.dll 首次使用时加载，模块在非 Windows 上也能被 import 检查。"""
    global _pdh
    if _pdh is None:
        lib = ctypes.WinDLL("pdh")
        lib.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(wintypes.HANDLE)]
        lib.PdhAddEnglishCounterW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(wintypes.HANDLE)]
        lib.PdhCollectQueryData.argtypes = [wintypes.HANDLE]
        lib.PdhGetFormattedCounterArrayW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ]
        lib.PdhCloseQuery.argtypes = [wintypes.HANDLE]
        for _fn in ("PdhOpenQueryW", "PdhAddEnglishCounterW", "PdhCollectQueryData",
                    "PdhGetFormattedCounterArrayW", "PdhCloseQuery"):
            getattr(lib, _fn).restype = wintypes.DWORD
        _pdh = lib
    return _pdh


_LUID_RE = r"luid_0x([0-9a-fA-F]+)_0x([0-9a-fA-F]+)"
_PROC_RE = re.compile(rf"pid_(\d+)_{_LUID_RE}_phys_(\d+)")
_ENGINE_RE = re.compile(rf"pid_(\d+)_{_LUID_RE}_phys_(\d+)_eng_(\d+)_engtype_(.*)$")
_ADAPTER_RE = re.compile(rf"^{_LUID_RE}_phys_(\d+)$")


def luid_key(hi: str, lo: str) -> int:
    return (int(hi, 16) << 32) | int(lo, 16)


def norm_engine(t: str) -> str:
    t = t.lower()
    if t.startswith("3d"):
        return "3D"
    if t.startswith("compute") or t.startswith("cuda"):
        return "Compute"  # CUDA 在部分驱动上跑在 3D 引擎，类型归 Compute
    if t.startswith("copy"):
        return "Copy"
    if t.startswith("videodecode"):
        return "Decode"
    if t.startswith("videoencode"):
        return "Encode"
    return t or "other"


@dataclass
class ProcGpu:
    dedicated: float = 0.0   # 驻留 VRAM 字节（Local Usage，记在进程账上的，无共享面重复计数）
    shared: float = 0.0      # 溅到系统 RAM 的字节（Non Local Usage）
    committed: float = 0.0   # 提交的 GPU 内存总量（Total Committed）
    engines: dict[str, float] = field(default_factory=lambda: defaultdict(float))  # engtype -> util%


class GpuCounters:
    """一次性查询句柄；引擎利用率是 rate 计数器，需要两次采样间隔。"""

    _COUNTERS = {
        "dedicated": (r"\GPU Process Memory(*)\Local Usage", r"\GPU Process Memory(*)\Dedicated Usage"),
        "shared": (r"\GPU Process Memory(*)\Non Local Usage", r"\GPU Process Memory(*)\Shared Usage"),
        "committed": (r"\GPU Process Memory(*)\Total Committed",),
        "engine": (r"\GPU Engine(*)\Utilization Percentage",),
        "a_dedicated": (r"\GPU Adapter Memory(*)\Dedicated Usage",),
        "a_shared": (r"\GPU Adapter Memory(*)\Shared Usage",),
    }

    def __init__(self) -> None:
        _load_pdh()
        self._query = wintypes.HANDLE()
        status = _pdh.PdhOpenQueryW(None, 0, ctypes.byref(self._query))
        if status != 0:
            raise OSError(f"PdhOpenQuery failed: 0x{status:08X}")
        self._handles: dict[str, wintypes.HANDLE] = {}
        for key, paths in self._COUNTERS.items():
            for path in paths:
                h = wintypes.HANDLE()
                # AddEnglishCounter：中文系统上计数器路径本地化，英文名不受影响
                if _pdh.PdhAddEnglishCounterW(self._query, path, 0, ctypes.byref(h)) == 0:
                    self._handles[key] = h
                    break
        _pdh.PdhCollectQueryData(self._query)  # rate 计数器打底采样

    def _read(self, key: str) -> list[tuple[str, float]]:
        h = self._handles.get(key)
        if h is None:
            return []
        size, count = wintypes.DWORD(0), wintypes.DWORD(0)
        fmt = PDH_FMT_DOUBLE | PDH_FMT_NOCAP100
        status = _pdh.PdhGetFormattedCounterArrayW(h, fmt, ctypes.byref(size), ctypes.byref(count), None)
        if status != PDH_MORE_DATA:
            return []
        buf = ctypes.create_string_buffer(size.value)
        status = _pdh.PdhGetFormattedCounterArrayW(h, fmt, ctypes.byref(size), ctypes.byref(count), buf)
        if status != 0:
            return []
        items = ctypes.cast(buf, ctypes.POINTER(_Item))
        out = []
        for i in range(count.value):
            it = items[i]
            if it.FmtValue.CStatus in (0, 1):  # VALID_DATA / NEW_DATA
                out.append((it.szName, it.FmtValue.u.doubleValue))
        return out

    def sample(self) -> tuple[dict[int, dict[int, ProcGpu]], dict[int, dict[str, float]]]:
        """返回 ({luid: {pid: ProcGpu}}, {luid: {dedicated/shared: 字节}})。"""
        if _pdh.PdhCollectQueryData(self._query) != 0:
            return {}, {}
        procs: dict[int, dict[int, ProcGpu]] = defaultdict(dict)

        def proc(luid: int, pid: int) -> ProcGpu:
            p = procs[luid].get(pid)
            if p is None:
                p = procs[luid][pid] = ProcGpu()
            return p

        for attr in ("dedicated", "shared", "committed"):
            for name, val in self._read(attr):
                m = _PROC_RE.match(name)
                if m:
                    p = proc(luid_key(m[2], m[3]), int(m[1]))
                    setattr(p, attr, getattr(p, attr) + val)
        for name, val in self._read("engine"):
            m = _ENGINE_RE.match(name)
            if m:
                proc(luid_key(m[2], m[3]), int(m[1])).engines[norm_engine(m[6])] += val

        adapters: dict[int, dict[str, float]] = defaultdict(lambda: {"dedicated": 0.0, "shared": 0.0})
        for attr, key in (("dedicated", "a_dedicated"), ("shared", "a_shared")):
            for name, val in self._read(key):
                m = _ADAPTER_RE.match(name)
                if m:
                    adapters[luid_key(m[1], m[2])][attr] += val
        return procs, adapters

    def close(self) -> None:
        if self._query:
            _pdh.PdhCloseQuery(self._query)
            self._query = wintypes.HANDLE()


# ---------------------------------------------------------------------------
# 进程身份
# ---------------------------------------------------------------------------

_kernel32 = None


def _load_kernel32():
    global _kernel32
    if _kernel32 is None:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.OpenProcess.restype = wintypes.HANDLE
        k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                 wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        k.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        for _fn in ("Module32FirstW", "Module32NextW"):
            _f = getattr(k, _fn)
            _f.restype = wintypes.BOOL
            _f.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        _kernel32 = k
    return _kernel32


def process_image(pid: int) -> str:
    """进程可执行文件完整路径；受保护进程返回 <拒绝访问 pid>。"""
    if pid == 4:
        return "System"  # 内核 System 进程固定 pid 4，OpenProcess 必然拒绝
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    k = _load_kernel32()
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return f"<拒绝访问 pid={pid}>"
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return f"<查询失败 pid={pid}>"
    finally:
        k.CloseHandle(h)


# ---------------------------------------------------------------------------
# 报告
# ---------------------------------------------------------------------------

def fmt_mb(bytes_val: float) -> str:
    return f"{bytes_val / (1024 * 1024):.2f}"


def sample_once(counters: GpuCounters, adapters_meta: list[Adapter],
                include_all: bool) -> list[dict]:
    procs, adapter_totals = counters.sample()
    out = []
    for a in adapters_meta:
        if not (include_all or a.discrete):
            continue
        rows = []
        for pid, g in procs.get(a.luid, {}).items():
            rows.append({
                "pid": pid,
                "image": process_image(pid),
                "local_mb": g.dedicated / (1024 * 1024),
                "nonlocal_mb": g.shared / (1024 * 1024),
                "committed_mb": g.committed / (1024 * 1024),
                "engines": dict(sorted(g.engines.items(), key=lambda kv: -kv[1])),
            })
        rows.sort(key=lambda r: (-r["local_mb"], -max(r["engines"].values(), default=0.0), r["pid"]))
        totals = adapter_totals.get(a.luid, {})
        out.append({
            "luid": f"0x{a.luid:016X}",
            "name": a.name,
            "vendor": a.vendor,
            "discrete": a.discrete,
            "adapter_dedicated_mb": totals.get("dedicated", 0.0) / (1024 * 1024),
            "adapter_shared_mb": totals.get("shared", 0.0) / (1024 * 1024),
            "card_vram_mb": a.dedicated_vram / (1024 * 1024),
            "processes": rows,
        })
    return out


def print_report(gpus: list[dict]) -> None:
    if not gpus:
        print("未发现符合条件的显卡适配器。")
        return
    for gpu in gpus:
        tag = "独显" if gpu["discrete"] else "非独显"
        print(f"\n=== {gpu['name']}（{gpu['vendor']}，{tag}，LUID {gpu['luid']}）===")
        used = gpu["adapter_dedicated_mb"]
        card = gpu["card_vram_mb"]
        print(f"适配器显存占用: {used:.2f} MB / {card:.2f} MB"
              f"（共享内存 {gpu['adapter_shared_mb']:.2f} MB）")
        rows = gpu["processes"]
        if not rows:
            print("  无任何进程持有此显卡的 GPU 上下文。")
            if gpu["discrete"]:
                print("  提示：独显无进程持有却仍不歇机时，查非进程因素——"
                      "显示器是否直连独显、驱动面板的电源设置等。")
            continue
        name_w = max([len(r["image"].rsplit("\\", 1)[-1]) for r in rows] + [8])
        print(f"  {'PID':>7}  {'进程名':<{name_w}}  {'VRAM(MB)':>10}  {'NonLocal':>10}  "
              f"{'Committed':>10}  引擎活动")
        for r in rows:
            name = r["image"].rsplit("\\", 1)[-1]
            active = {k: v for k, v in r["engines"].items() if v > 0.05}
            engines = "  ".join(f"{k} {v:.1f}%" for k, v in active.items()) or "仅上下文(0%)"
            print(f"  {r['pid']:>7}  {name:<{name_w}}  {r['local_mb']:>10.2f}  "
                  f"{r['nonlocal_mb']:>10.2f}  {r['committed_mb']:>10.2f}  {engines}")
        total_local = sum(r["local_mb"] for r in rows)
        print(f"  共 {len(rows)} 个进程持有上下文，进程显存合计 {total_local:.2f} MB")


def print_list_gpus(adapters: list[Adapter]) -> None:
    if not adapters:
        print("未枚举到 DXGI 适配器。")
        return
    print(f"{'LUID':>18}  {'厂商':<8} {'独显':<4} {'独立显存(MB)':>12}  名称")
    for a in adapters:
        print(f"{a.luid:>18X}  {a.vendor:<8} {'是' if a.discrete else '否':<4} "
              f"{a.dedicated_vram // (1024 * 1024):>12}  {a.name}"
              + ("（软件适配器）" if a.software else ""))


def watch(counters: GpuCounters, adapters_meta: list[Adapter], interval: float) -> None:
    """持续盯独显：新持有进程冒头/退出即时报告，每轮打印简报。"""
    print(f"开始监视（每 {interval:g}s 一轮，Ctrl+C 退出）…", flush=True)
    name_by_luid = {a.luid: a.name for a in adapters_meta}
    seen: dict[tuple[int, int], float] = {}  # (luid, pid) -> 上次 local_mb
    try:
        while True:
            time.sleep(interval)
            procs, _ = counters.sample()
            now: dict[tuple[int, int], float] = {}
            stamp = time.strftime("%H:%M:%S")
            for a in adapters_meta:
                if not a.discrete:
                    continue
                for pid, g in procs.get(a.luid, {}).items():
                    now[(a.luid, pid)] = g.dedicated
            for key, v in now.items():
                if key not in seen:
                    luid, pid = key
                    gname = name_by_luid.get(luid, "?")
                    img = process_image(pid).rsplit("\\", 1)[-1]
                    print(f"[{stamp}] 新持有: {img} (pid {pid}) → {gname}，VRAM {fmt_mb(v)} MB", flush=True)
            for key in seen:
                if key not in now:
                    luid, pid = key
                    gname = name_by_luid.get(luid, "?")
                    print(f"[{stamp}] 退出: pid {pid} 已不再持有 {gname}", flush=True)
            seen = now
            dgpu = [(a, procs.get(a.luid, {})) for a in adapters_meta if a.discrete]
            brief = "; ".join(
                f"{a.name}: {len(ps)} 进程" + (f"，进程显存 {fmt_mb(sum(g.dedicated for g in ps.values()))} MB" if ps else "，无持有")
                for a, ps in dgpu)
            print(f"[{stamp}] {brief}", flush=True)
    except KeyboardInterrupt:
        print("\n监视结束。")


# ---------------------------------------------------------------------------
# 显示模式状态检测（四态判据）：内屏路由 + PnP problem code + DXGI + GCU 意图回报
# ---------------------------------------------------------------------------
# 2026-11-11 实测定案：官方「核显省电」成功 = EC 级断开（problem=45，设备从 PCI 层
# 消失、DXGI 枚举不到）；而 gpu_switch 的 PnP 软禁用 = problem=22，设备仍焊在总线上，
# 是假切换。
# 通用化改造（2026-11-17，docs/通用化改造方案.md §2.6）新增凭证 A「内屏路由探测」：
# 直连态的本机权威判据——内屏 target 挂的适配器是独显（VEN_10DE）即直连；
# 凭证 B「GCU 意图回报」与之不一致 → direct_pending（发令后、重启前的待重启态）。

# GCU MySetting 注册表三根（L-Mechrevo MechrevoDeviceCapabilities.cs 实录，
# 首见值优先依次尝试：GCU 新根 → 旧控制台根 → ControlCenter 根）
MYSETTING_PATHS = (
    r"SOFTWARE\OEM\GamingCenter2\MySetting",
    r"SOFTWARE\OEM\GamingCenter\MySetting",
    r"SOFTWARE\OEM\ControlCenter\MySetting",
)

# Display 设备类 GUID；本机注册表 serial 键下只有 ClassGUID 没有 Class 值
DISPLAY_CLASS_GUID = "{4d36e968-e325-11ce-bfc1-08002be10318}"

# devnode 状态（CM_Locate 双姿势判据，2026-11-11 实测：
# 幻影设备的 DEVPKEY/CM_Get_DevNode_Status 全部不可读，只有定位成败可判）
STATE_LABELS = {
    "online": "在线（problem=0）",
    "disabled": "软禁用（problem=22，PnP；设备仍在总线上——假切换残留）",
    "disconnected": "已断开（幻影设备，不在总线上——EC 级下线）",
    "absent": "实例定位不到（连注册表幻影都不在）",
}

MODE_LABELS = {
    "igpu_only": "核显省电（EC 级断开，官方真切换）",
    "pnp_disabled": "PnP 软禁用（设备仍在总线上——假切换残留）",
    "hybrid": "混合模式（独显在线）",
    "dgpu_direct": "独显直连（内屏由独显驱动）",
    "direct_pending": "直连切换待重启（GCU 已收到指令，重启后生效）",
    "unknown": "无法判定",
}

# --- 内屏路由探测：QueryDisplayConfig（user32）+ GET_ADAPTER_NAME ---
# L-Mechrevo GpuRouteProbe.cs / DisplayNative.cs 移植，纯标准库 ctypes 复刻。
_QDC_ALL_PATHS = 0x1
_DEVINFO_GET_ADAPTER_NAME = 0x4
# 内接输出形态（GpuRouteInference.IsInternalOutput 实录）
_INTERNAL_OUTPUT_TECH = frozenset({
    0x80000000,  # DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL
    0x6,         # LVDS
    0xB,         # DISPLAYPORT_EMBEDDED
    0xD,         # UDI_EMBEDDED
})


class _DC_LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _DC_RATIONAL(ctypes.Structure):
    _fields_ = [("Numerator", wintypes.UINT), ("Denominator", wintypes.UINT)]


class _DC_PATH_SOURCE_INFO(ctypes.Structure):
    _fields_ = [("adapterId", _DC_LUID), ("id", wintypes.UINT),
                ("modeInfoIdx", wintypes.UINT), ("statusFlags", wintypes.UINT)]


class _DC_PATH_TARGET_INFO(ctypes.Structure):
    _fields_ = [("adapterId", _DC_LUID), ("id", wintypes.UINT),
                ("modeInfoIdx", wintypes.UINT), ("outputTechnology", wintypes.UINT),
                ("rotation", wintypes.UINT), ("scaling", wintypes.UINT),
                ("refreshRate", _DC_RATIONAL), ("scanLineOrdering", wintypes.UINT),
                ("targetAvailable", wintypes.BOOL), ("statusFlags", wintypes.UINT)]


class _DC_PATH_INFO(ctypes.Structure):
    _fields_ = [("sourceInfo", _DC_PATH_SOURCE_INFO),
                ("targetInfo", _DC_PATH_TARGET_INFO), ("flags", wintypes.UINT)]


class _DC_MODE_INFO(ctypes.Structure):
    # modeInfo union 只当 QueryDisplayConfig 的输出缓冲占位，内容不读
    # （union 实际大小 = DISPLAYCONFIG_TARGET_MODE 的 48 字节）
    _fields_ = [("infoType", wintypes.UINT), ("id", wintypes.UINT),
                ("adapterId", _DC_LUID), ("_modeInfo", ctypes.c_byte * 48)]


class _DC_DEVICE_INFO_HEADER(ctypes.Structure):
    _fields_ = [("type", wintypes.UINT), ("size", wintypes.UINT),
                ("adapterId", _DC_LUID), ("id", wintypes.UINT)]


class _DC_ADAPTER_NAME(ctypes.Structure):
    _fields_ = [("header", _DC_DEVICE_INFO_HEADER),
                ("adapterDevicePath", ctypes.c_wchar * 128)]


_user32 = None


def _load_user32():
    """user32 惰性单例（同 _load_pdh/_load_cfgmgr32 的模式）。"""
    global _user32
    if _user32 is None:
        u = ctypes.WinDLL("user32")
        u.GetDisplayConfigBufferSizes.argtypes = [
            wintypes.UINT, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT)]
        u.GetDisplayConfigBufferSizes.restype = wintypes.LONG
        u.QueryDisplayConfig.argtypes = [
            wintypes.UINT, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(_DC_PATH_INFO),
            ctypes.POINTER(wintypes.UINT), ctypes.POINTER(_DC_MODE_INFO), ctypes.c_void_p]
        u.QueryDisplayConfig.restype = wintypes.LONG
        u.DisplayConfigGetDeviceInfo.argtypes = [ctypes.POINTER(_DC_ADAPTER_NAME)]
        u.DisplayConfigGetDeviceInfo.restype = wintypes.LONG
        _user32 = u
    return _user32


def _classify_adapter_path(device_path: str) -> str:
    """适配器设备路径 → discrete/integrated/unknown（GpuRouteInference 同款）。"""
    p = device_path.upper()
    if "VEN_10DE" in p:
        return "discrete"
    if "VEN_8086" in p or "VEN_1002" in p:
        return "integrated"
    return "unknown"


def internal_panel_route() -> tuple[str, list[str]]:
    """内屏挂在哪块 GPU（凭证 A，直连态的本机权威判据）。

    QueryDisplayConfig(QDC_ALL_PATHS) 枚举显示路径 → 过滤 targetAvailable 且
    内接形态的 target → GET_ADAPTER_NAME 拿适配器设备路径 → 按 VEN 判独显/核显。
    返回 (discrete/integrated/unknown, 内屏适配器设备路径列表)。
    多内屏挂不同卡 → unknown（GpuRouteProbe 同款：矛盾即不可判定）。
    """
    paths_out: list[str] = []
    u = _load_user32()
    try:
        for _attempt in range(3):  # ERROR_INSUFFICIENT_BUFFER(122) 重试，L-Mechrevo 同款
            n_path, n_mode = wintypes.UINT(0), wintypes.UINT(0)
            if u.GetDisplayConfigBufferSizes(_QDC_ALL_PATHS, ctypes.byref(n_path),
                                             ctypes.byref(n_mode)) != 0:
                return "unknown", paths_out
            paths = (_DC_PATH_INFO * n_path.value)()
            modes = (_DC_MODE_INFO * n_mode.value)()
            rc = u.QueryDisplayConfig(_QDC_ALL_PATHS, ctypes.byref(n_path), paths,
                                      ctypes.byref(n_mode), modes, None)
            if rc == 122:
                continue  # 显示路径在枚举间隙变了，重取大小再来
            if rc != 0:
                return "unknown", paths_out
            result = "unknown"
            seen: set[tuple[int, int, int]] = set()
            for i in range(n_path.value):
                t = paths[i].targetInfo
                if not t.targetAvailable or t.outputTechnology not in _INTERNAL_OUTPUT_TECH:
                    continue
                key = (t.adapterId.LowPart, t.adapterId.HighPart, t.id)
                if key in seen:
                    continue
                seen.add(key)
                an = _DC_ADAPTER_NAME()
                an.header.type = _DEVINFO_GET_ADAPTER_NAME
                an.header.size = ctypes.sizeof(_DC_ADAPTER_NAME)
                an.header.adapterId = t.adapterId
                an.header.id = 0
                if u.DisplayConfigGetDeviceInfo(ctypes.byref(an)) != 0:
                    continue
                paths_out.append(an.adapterDevicePath)
                kind = _classify_adapter_path(an.adapterDevicePath)
                if kind == "unknown":
                    continue
                if result == "unknown":
                    result = kind
                elif result != kind:
                    return "unknown", paths_out
            return result, paths_out
    except Exception:
        return "unknown", paths_out
    return "unknown", paths_out


_cfgmgr32 = None


def _load_cfgmgr32():
    """cfgmgr32 惰性单例——GUI 每秒读显示模式都要判 devnode，别每次重建 DLL 对象。"""
    global _cfgmgr32
    if _cfgmgr32 is None:
        cfg = ctypes.WinDLL("cfgmgr32")
        cfg.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(wintypes.DWORD),
                                           wintypes.LPCWSTR, wintypes.UINT]
        cfg.CM_Get_DevNode_Status.argtypes = [ctypes.POINTER(wintypes.DWORD),
                                              ctypes.POINTER(wintypes.DWORD),
                                              wintypes.DWORD, wintypes.UINT]
        _cfgmgr32 = cfg
    return _cfgmgr32


def _devnode_state(instance_id: str) -> str:
    """cfgmgr32 判定 devnode 状态。

    NORMAL 定位成功 = 设备在场 → CM_Get_DevNode_Status 读 problem
    （0=online / 22=disabled / 其他原样报）；NORMAL 失败而 PHANTOM 定位成功 =
    幻影设备（不在总线上）= EC 级下线；两者都失败 = absent。
    """
    cfg = _load_cfgmgr32()
    CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM = 0, 1
    devinst = wintypes.DWORD(0)
    if cfg.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id,
                              CM_LOCATE_DEVNODE_NORMAL) == 0:
        status = wintypes.DWORD(0)
        problem = wintypes.DWORD(0)
        if cfg.CM_Get_DevNode_Status(ctypes.byref(status), ctypes.byref(problem),
                                     devinst, 0) != 0:
            return "absent"  # 在场但状态不可读，如实按不可用处理
        if problem.value == 0:
            return "online"
        if problem.value == 22:
            return "disabled"
        return f"problem-{problem.value}"
    if cfg.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id,
                              CM_LOCATE_DEVNODE_PHANTOM) == 0:
        return "disconnected"
    return "absent"


def nvidia_pnp_states() -> list[tuple[str, str]]:
    """枚举 NVIDIA 显示设备（Class=Display，滤掉 HDAudio 等）的 devnode 状态。

    实例从 Enum/PCI 注册表定位（断开的设备不在设备管理器默认视图里，但注册表仍在）。
    """
    out: list[tuple[str, str]] = []
    try:
        base = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                              r"SYSTEM\CurrentControlSet\Enum\PCI", 0, winreg.KEY_READ)
    except OSError:
        return out
    with base:
        i = 0
        while True:
            try:
                dev = winreg.EnumKey(base, i)
            except OSError:
                break
            i += 1
            if not dev.upper().startswith("VEN_10DE"):
                continue
            try:
                dk = winreg.OpenKey(base, dev)
            except OSError:
                continue
            with dk:
                j = 0
                while True:
                    try:
                        serial = winreg.EnumKey(dk, j)
                    except OSError:
                        break
                    j += 1
                    try:
                        sk = winreg.OpenKey(dk, serial)
                    except OSError:
                        continue
                    with sk:
                        try:
                            cls, _ = winreg.QueryValueEx(sk, "ClassGUID")
                        except OSError:
                            cls = ""
                        if str(cls).lower() != DISPLAY_CLASS_GUID:
                            continue
                    out.append((f"PCI\\{dev}\\{serial}",
                                _devnode_state(f"PCI\\{dev}\\{serial}")))
    return out


def _read_igpuonly() -> int | None:
    """GCU 亲手写的模式意图位（切换成功时 GCU 会更新它）。

    三根回退（方案 §2.2）：GamingCenter2 → GamingCenter → ControlCenter，
    每根 Registry64/Registry32 双视图，首见值优先。
    """
    for root in MYSETTING_PATHS:
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root, 0,
                                    winreg.KEY_READ | view) as k:
                    v, _ = winreg.QueryValueEx(k, "IGPUonly")
                    return int(v)
            except OSError:
                continue
    return None


# --- 持久显示设置（UEFI 变量，重启后按它套用）---
# 同方模具把显示模式存在 UEFI 变量 OemMagicVariable 的第 98 字节（OemDisplayMode）。
# 偏移 98 三处印证：控制中心程序里的结构体定义、BIOS 里套用模式的那段代码读的
# 也是第 98 字节、本机混合模式实测值 0x04。与「此刻内屏由谁驱动」是两回事：
# 那是运行时实况（凭证 A），这是固件认的设置，下次开机按它走。
NVRAM_OEM_GUID = "{9F33F85C-13CA-4FD1-9C4A-96217722C593}"
NVRAM_OEM_VARIABLE = "OemMagicVariable"
NVRAM_DISPLAY_MODE_OFFSET = 98

# 取值按 CPU 平台分（同一个 1：Intel 是仅核显，AMD 是独显直连）。
# verified：Intel 的 4/2 经 BIOS 代码与本机实测印证；其余取值来自第三方控制
# 中心项目的常量表，未经真机比对——展示时如实标注，不当定论。
_INTEL_NVRAM_MODES = {4: ("hybrid", True), 2: ("dgpu_direct", True),
                      1: ("igpu_only", False)}
_AMD_NVRAM_MODES = {0: ("hybrid", False), 1: ("dgpu_direct", False),
                    2: ("igpu_only", False)}


@dataclass
class NvramDisplayMode:
    raw: int | None = None        # 第 98 字节原始值；None = 读不到
    mode: str = ""                # hybrid / dgpu_direct / igpu_only / unknown；空 = 读不到
    verified: bool = False        # 该取值是否经真机印证
    vendor: str = "unknown"       # intel / amd / unknown
    note: str = ""                # 读不到的原因


def decode_nvram_display_mode(raw: int | None, vendor: str) -> tuple[str, bool]:
    """第 98 字节 → (模式, 是否经真机印证)；读不到给 ("", False)。

    平台认不出时不拿任何一家的表猜（同一个取值 Intel 是仅核显、AMD 是直连）。
    """
    if raw is None:
        return "", False
    table = {"intel": _INTEL_NVRAM_MODES, "amd": _AMD_NVRAM_MODES}.get(vendor)
    if table is None:
        return "unknown", False
    return table.get(raw, ("unknown", False))


def cpu_vendor() -> str:
    """CPU 厂商（注册表 VendorIdentifier，不依赖 WMI）：intel / amd / unknown。"""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
            v, _t = winreg.QueryValueEx(k, "VendorIdentifier")
    except OSError:
        return "unknown"
    u = str(v).upper()
    if "INTEL" in u:
        return "intel"
    if "AMD" in u:
        return "amd"
    return "unknown"


_advapi32 = None


def _load_advapi32():
    """advapi32 惰性单例（同 _load_kernel32 的模式），令牌特权用。"""
    global _advapi32
    if _advapi32 is None:
        lib = ctypes.WinDLL("advapi32", use_last_error=True)
        lib.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.HANDLE)]
        lib.OpenProcessToken.restype = wintypes.BOOL
        lib.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
        lib.LookupPrivilegeValueW.restype = wintypes.BOOL
        lib.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p,
                                              wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
        lib.AdjustTokenPrivileges.restype = wintypes.BOOL
        _advapi32 = lib
    return _advapi32


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.ULONG), ("Luid", _LUID),
                ("Attributes", wintypes.ULONG)]


def _read_firmware_variable(name: str, guid: str) -> bytes | None:
    """读一条 UEFI 变量（GetFirmwareEnvironmentVariableW）；不存在返回 None。

    读 UEFI 变量要 SeSystemEnvironmentPrivilege，只有管理员令牌里有——
    非管理员抛 OSError，调用方照常展示其余凭证。只读，不写固件。
    """
    k = _load_kernel32()
    adv = _load_advapi32()
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.GetFirmwareEnvironmentVariableW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR,
                                                  ctypes.c_void_p, wintypes.DWORD]
    k.GetFirmwareEnvironmentVariableW.restype = wintypes.DWORD
    token = wintypes.HANDLE()
    if not adv.OpenProcessToken(k.GetCurrentProcess(), 0x0008 | 0x0020, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken 失败")
    try:
        luid = _LUID()
        if not adv.LookupPrivilegeValueW(None, "SeSystemEnvironmentPrivilege", ctypes.byref(luid)):
            raise OSError(ctypes.get_last_error(), "LookupPrivilegeValue 失败")
        tp = _TOKEN_PRIVILEGES(1, luid, 0x00000002)  # SE_PRIVILEGE_ENABLED
        ctypes.set_last_error(0)
        adv.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        if ctypes.get_last_error() == 1300:  # ERROR_NOT_ALL_ASSIGNED：令牌里没有该特权
            raise OSError(1300, "读 UEFI 变量需要管理员权限")
        buf = ctypes.create_string_buffer(4096)
        n = k.GetFirmwareEnvironmentVariableW(name, guid, buf, 4096)
        if n == 0:
            err = ctypes.get_last_error()
            if err == 203:  # ERROR_ENVVAR_NOT_FOUND
                return None
            raise OSError(err, f"读 UEFI 变量 {name} 失败")
        return buf.raw[:n]
    finally:
        k.CloseHandle(token)


def read_nvram_display_mode() -> NvramDisplayMode:
    """读 OemMagicVariable 第 98 字节并解码。读不到时 raw=None、note 写明原因。"""
    res = NvramDisplayMode(vendor=cpu_vendor())
    try:
        raw = _read_firmware_variable(NVRAM_OEM_VARIABLE, NVRAM_OEM_GUID)
    except OSError as e:
        res.note = e.strerror or str(e)   # 只取消息本身，不带 [Errno 1300] 前缀
        return res
    if raw is None or len(raw) <= NVRAM_DISPLAY_MODE_OFFSET:
        res.note = (f"变量 {NVRAM_OEM_VARIABLE} 不存在或长度不足"
                    f"（{0 if raw is None else len(raw)} 字节）——非同方模具？")
        return res
    res.raw = raw[NVRAM_DISPLAY_MODE_OFFSET]
    res.mode, res.verified = decode_nvram_display_mode(res.raw, res.vendor)
    return res


# GCU 意图回报的状态字段别名族（MechrevoHw.cs FirstField 实录）
DIRECT_STATUS_KEYS = ("DiscreteGpuDirectConnectionSwitch_Status",
                      "DGpuDirectConnectionSwitch_Status", "DGPU_DIRECT_STATUS")
IGPU_STATUS_KEYS = ("IGpuOnlyConnectionSwitch_Status",
                    "IGPUOnlyConnectionSwitch_Status", "IGPU_ONLY_STATUS")


def resolve_direct_status(direct_status: str) -> int | None:
    """直连状态字符串 → GpuMode（ResolveGpuModeStatus 移植）：2=直连 0=核显 1=混合。"""
    s = (direct_status or "").upper()
    if not s:
        return None
    if "DIRECT_CONNECT_TOGGLE_ON" in s or "DIRECT_CONNECT_ON" in s or "DIRECT_CONNECTION_ON" in s:
        return 2
    if "DIRECT_CONNECT_TOGGLE_IGPU" in s or "DIRECT_CONNECT_IGPU" in s:
        return 0
    if "DIRECT_CONNECT_TOGGLE_OFF" in s or "DIRECT_CONNECT_OFF" in s or "DIRECT_CONNECTION_OFF" in s:
        return 1
    return None


def resolve_igpu_status(igpu_status: str) -> int | None:
    """核显省电状态字符串 → 模式（ResolveIgpuOnlySaveMode 移植）：0=省电 3=自动 1=混合。"""
    s = (igpu_status or "").upper()
    if not s:
        return None
    if "IGPU_ONLY_CONNECT_RB_ON" in s or "IGPU_ONLY_ON" in s:
        return 0
    if "IGPU_ONLY_CONNECT_RB_AUTO" in s or "IGPU_ONLY_AUTO" in s:
        return 3
    if "IGPU_ONLY_CONNECT_RB_OFF" in s or "IGPU_ONLY_OFF" in s:
        return 1
    return None


@dataclass
class DisplayModeState:
    problems: list[tuple[str, str]]
    dxgi_names: list[str]
    dxgi_error: str = ""
    igpu_only: int | None = None
    panel: str = "unknown"                 # 凭证 A：内屏路由 discrete/integrated/unknown
    panel_paths: list[str] = field(default_factory=list)
    gcu_direct_status: str = ""            # 凭证 B：GCU 意图回报原文（enrich 填充）
    gcu_igpu_status: str = ""
    # 持久设置（UEFI 变量第 98 字节，见 read_nvram_display_mode）：与实况是两回事
    persistent: str = ""                   # hybrid / dgpu_direct / igpu_only / unknown；空 = 读不到
    persistent_raw: int | None = None
    persistent_verified: bool = False
    persistent_vendor: str = "unknown"
    persistent_note: str = ""
    # NVIDIA 容器服务状态码（sc query：4 运行 / 1 停止 / 空串 没装）；None = 这次没查。
    # 查一次要起几个 sc 子进程，只在 --status 与界面探测里查，不进每秒采样
    nv_services: dict[str, str] | None = None

    @property
    def gcu_intent(self) -> int | None:
        """GCU 意图回报解析出的 GpuMode（2=直连 0=核显 1=混合）；无回报 None。"""
        intent = resolve_direct_status(self.gcu_direct_status)
        if intent is None:
            intent = resolve_igpu_status(self.gcu_igpu_status)
        return intent

    @property
    def base_mode(self) -> str:
        """凭证 A 口径的实况模式（不含 GCU 意图比对）。"""
        ps = [p for _, p in self.problems]
        if self.panel == "discrete":
            return "dgpu_direct"  # 内屏挂独显即直连（此时 NV PnP 必然在场）
        if self.panel == "integrated":
            if ps and all(p == "online" for p in ps):
                return "hybrid"
            if ps and all(p == "disabled" for p in ps):
                return "pnp_disabled"
            if ps and all(p in ("disconnected", "absent") for p in ps):
                return "igpu_only"
            return "unknown"
        # 内屏路由不可判定（外接屏多路挂不同卡等）：回落纯 PnP 老三态，不猜直连
        if ps and all(p == "disconnected" for p in ps):
            return "igpu_only"
        if ps and all(p == "disabled" for p in ps):
            return "pnp_disabled"
        if ps and all(p == "online" for p in ps):
            return "hybrid"
        return "unknown"

    @property
    def mode(self) -> str:
        base = self.base_mode
        intent = self.gcu_intent
        if intent is not None:
            # 凭证 B 比对：仅直连方向记 pending——意图直连而实况未直连、
            # 或实况直连而意图已退出直连（发令后、重启前只有 GCU 知道 pending）
            if intent == 2 and base != "dgpu_direct":
                return "direct_pending"
            if intent in (0, 1) and base == "dgpu_direct":
                return "direct_pending"
        return base

    @property
    def persistent_hint(self) -> str:
        """持久设置与实况矛盾时的提醒（重启后会回到哪）；不矛盾或读不到给空串。

        省电态下持久设置为混合是正常现象（省电是运行时开关，不写 UEFI），不提醒。
        """
        base = self.base_mode
        if base == "hybrid" and self.persistent == "dgpu_direct":
            return "持久设置是独显直连：重启后会回到独显直连"
        if base == "dgpu_direct" and self.persistent in ("hybrid", "igpu_only"):
            return ("持久设置是" + MODE_LABELS[self.persistent].split("（")[0]
                    + "：重启后会退出独显直连")
        return ""

    @property
    def persistent_text(self) -> str:
        """持久设置一行的展示文本（--status 与固件通道 Probe 共用）。"""
        name = {"hybrid": "混合模式", "dgpu_direct": "独显直连", "igpu_only": "仅核显",
                "unknown": "未知取值"}.get(self.persistent, self.persistent)
        if not self.persistent:
            return f"读不到 —— {self.persistent_note or '未读取'}"
        raw = "?" if self.persistent_raw is None else f"0x{self.persistent_raw:02X}"
        trust = "" if self.persistent_verified else "；该取值未经真机验证"
        return (f"{NVRAM_OEM_VARIABLE}[{NVRAM_DISPLAY_MODE_OFFSET}] = {raw} → {name}"
                f"（{self.persistent_vendor} 平台，重启后按它走{trust}）")


def read_display_mode_state() -> DisplayModeState:
    dxgi_names: list[str] = []
    dxgi_error = ""
    try:
        dxgi_names = [a.name for a in enumerate_adapters()
                      if a.vendor_id == VENDOR_NVIDIA and not a.software]
    except OSError as e:
        dxgi_error = str(e)
    panel, panel_paths = internal_panel_route()
    return DisplayModeState(problems=nvidia_pnp_states(),
                            dxgi_names=dxgi_names, dxgi_error=dxgi_error,
                            igpu_only=_read_igpuonly(),
                            panel=panel, panel_paths=panel_paths)


def print_mode_state(st: DisplayModeState) -> None:
    print(f"当前显示模式: {MODE_LABELS.get(st.mode, st.mode)}")
    panel_label = {"discrete": "独显（VEN_10DE）", "integrated": "核显（Intel/AMD）"}.get(
        st.panel, "不可判定（外接屏多路挂不同卡等）")
    print(f"  内屏路由: {panel_label}")
    for inst, p in st.problems:
        print(f"  PnP  {inst}  →  {STATE_LABELS.get(p, p)}")
    if st.dxgi_error:
        print(f"  DXGI 枚举失败: {st.dxgi_error}")
    elif st.dxgi_names:
        print(f"  DXGI 可见独显: {'; '.join(st.dxgi_names)}")
    else:
        print("  DXGI 枚举不到独显（适配器已从图形栈消失）")
    online = [inst for inst, p in st.problems if p == "online"]
    if online:
        power = device_power_state(online[0])
        if power:
            print(f"  独显电源状态: {power}（只读查询，不唤醒；D3 = 空闲断电，用到时回 D0）")
    if st.igpu_only is not None:
        intent = "核显省电意图" if st.igpu_only else "混合模式意图"
        print(f"  GCU 注册表 IGPUonly = {st.igpu_only}（{intent}）")
    if st.gcu_direct_status or st.gcu_igpu_status:
        print(f"  GCU 意图回报: 直连={st.gcu_direct_status or '—'}"
              f"  核显省电={st.gcu_igpu_status or '—'}")
    print(f"  持久设置: {st.persistent_text}")
    if st.persistent_hint:
        print(f"  注意：{st.persistent_hint}")
    if st.nv_services is not None:
        print(f"  NVIDIA 服务: {nv_services_text(st.nv_services)}")
    broken = hybrid_intact_reason(st)
    if broken:
        print(f"  ! 混合模式不完整：{broken}")
        print("    独显在线、账本或容器服务却停在省电那半边，英伟达控制面板 / 托盘 / 覆盖层可能用不了；"
              "用 --hybrid（界面上点「混合模式」）退回完整的混合模式")


# === GCU 控制通道段（MQTT，与官方控制中心同路线）===
# 控制中心架构：UI（CCUWinUI）→ GCUBridge（127.0.0.1:13688，MQTT 3.1.1 broker）
#   → GCUService 执行（判据检查 / NV 服务联动 / EC 写入 / 超时回滚全套官方逻辑）。
# 本段向 Setting/Control 发布与控制中心点击完全相同的命令 = 同路线程序化触发。
# 凭据与 clientId 白名单来自 L-Mechrevo 反编译源码 + 2026-11-11 实测
# （UWPClient_3 曾被 broker 拒绝、UWPClient_4 可用；同 id 互踢，占用窗口仅数秒）。
# 通用化改造（方案 §2.1）：clientId 槽位回退链 _4 → _3 → _2，CONNACK 被拒换下一槽，
# 三槽全被拒才报「通道不可用」（one-shot 短连接无需 L-Mechrevo 的「恢复首选」逻辑）。
GCU_MQTT_HOST, GCU_MQTT_PORT = "127.0.0.1", 13688
_GCU_PWD_SALT = "888881772688"  # 密码常量，三代一致（E1：40 系 GCUBridge ClientManager 实录）


def gcu_credential_prefix() -> tuple[str, str]:
    """凭据前缀分线（E2，40 系 GCUBridge MQTTServer.InitialzeClient 实录）。

    读 HKLM\\SOFTWARE\\OEM\\{GamingCenter2,GamingCenter,ControlCenter} 的
    BridgeType / CustomizeTarget（双视图，首见值优先）。BridgeType==1 时按
    CustomizeTarget 分线：16/25→UWPIntelClient、29→UWPADATAClient、其他→
    UWPSTDClient；否则 UWPClient。返回 (前缀, 判定依据描述)；读不到或值
    不可解析一律 ("UWPClient", "默认（注册表无线索）")。
    """
    roots = (r"SOFTWARE\OEM\GamingCenter2", r"SOFTWARE\OEM\GamingCenter",
             r"SOFTWARE\OEM\ControlCenter")
    values: dict[str, str] = {}
    for root in roots:
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root, 0,
                                    winreg.KEY_READ | view) as k:
                    for name in ("BridgeType", "CustomizeTarget"):
                        if name in values:
                            continue  # 首见值优先（与 read_gcu_registry_caps 的 TryAdd 同口径）
                        try:
                            v, _t = winreg.QueryValueEx(k, name)
                        except OSError:
                            continue
                        values[name] = str(v)
            except OSError:
                continue
    try:
        bridge = int(values.get("BridgeType", "").strip())
    except ValueError:
        return "UWPClient", "默认（注册表无线索）"
    if bridge != 1:
        return "UWPClient", f"默认族（BridgeType={bridge}≠1）"
    try:
        target = int(values.get("CustomizeTarget", "").strip())
    except ValueError:
        return "UWPClient", "默认（BridgeType=1 但 CustomizeTarget 缺失/不可解析）"
    if target in (16, 25):
        return "UWPIntelClient", f"BridgeType=1，CustomizeTarget={target}（Intel 线）"
    if target == 29:
        return "UWPADATAClient", "BridgeType=1，CustomizeTarget=29（ADATA 线）"
    return "UWPSTDClient", f"BridgeType=1，CustomizeTarget={target}（STD 线）"


def gcu_mqtt_slots() -> tuple[tuple[str, str, str], ...]:
    """按前缀生成槽位三元组（E1 公式），槽位顺序 _4 → _3 → _2 不变。"""
    prefix, _src = gcu_credential_prefix()
    return tuple(
        (f"{prefix}_{n}", f"{prefix}_User_{n}", f"{prefix}_Pwd{_GCU_PWD_SALT}_{n}")
        for n in (4, 3, 2))


GCU_MQTT_SLOTS = gcu_mqtt_slots()  # 兼容旧名（模块加载时求值）；连接时现算，注册表运行中可见
GCU_ECO_ON_CMD = '{"Action": "IGPU_ONLY_CONNECT_RB_ON", "SetToWMIEC": "OK"}'
GCU_ECO_OFF_CMD = '{"Action": "IGPU_ONLY_CONNECT_RB_OFF", "SetToWMIEC": "OK"}'
# 直连命令（方案 §2.4 V1 定案）：纯 Action 报文，不带 SetToWMIEC
GCU_DIRECT_ON_CMD = '{"Action": "DGPU_DIRECT_CONNECT_TOGGLE_ON"}'
GCU_DIRECT_OFF_CMD = '{"Action": "DGPU_DIRECT_CONNECT_TOGGLE_OFF"}'
# 直连态切核显省电的主命令（MechrevoService.CreateGpuSwitchPayload 实录）：
# 三模档 mode 0 不走 IGPU_ONLY 族（那是混合态省电开关专用），MUX 直达核显独占
GCU_DIRECT_IGPU_CMD = '{"Action": "DGPU_DIRECT_CONNECT_TOGGLE_IGPU"}'
GCU_DIRECT_RESTART_CMD = '{"Action": "DGPU_DIRECT_CONNECT_RESTART"}'
GCU_GETSTATUS_CMD = '{"Action": "GETSTATUS"}'
# 30/40 常规机型官方省电（lite）：纯 Action、toggle 语义（E4：MechrevoService.
# SwitchGpuPowerSaving 实录，发送后仅记日志不等确认；服务端按 currentSaveingMode 翻转）
GCU_ECO_LITE_CMD = '{"Action": "GPU_POWERSAVEINGMODE"}'


def _mqtt_enc_len(n: int) -> bytes:
    """MQTT Remaining Length 变长编码。"""
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            return bytes(out)


def _mqtt_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def _mqtt_packet(body: bytes, ptype: int, flags: int = 0) -> bytes:
    return bytes([(ptype << 4) | flags]) + _mqtt_enc_len(len(body)) + body


def _mqtt_read_packet(sock) -> tuple[int, int, bytes] | None:
    """读一个完整 MQTT 包 → (type, flags, body)；连接关闭返回 None。"""
    head = sock.recv(1)
    if not head:
        return None
    ptype, flags = head[0] >> 4, head[0] & 0xF
    mult, length = 1, 0
    while True:
        b = sock.recv(1)
        if not b:
            raise ConnectionError("broker 在长度字段中断开")
        length += (b[0] & 0x7F) * mult
        mult *= 128
        if not b[0] & 0x80:
            break
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            raise ConnectionError("broker 在包体中断开")
        body += chunk
    return ptype, flags, body


def _mqtt_parse_publish(flags: int, body: bytes) -> tuple[str, str]:
    """解析 QoS0 PUBLISH → (topic, payload)。"""
    tlen = struct.unpack(">H", body[:2])[0]
    topic = body[2:2 + tlen].decode("utf-8", "replace")
    pos = 2 + tlen
    if flags & 0x6:  # QoS1/2 有包标识
        pos += 2
    return topic, body[pos:].decode("utf-8", "replace")


def _mqtt_connect_slot() -> tuple[socket.socket | None, str]:
    """槽位回退链连接（方案 §2.1）：_4 → _3 → _2，CONNACK 被拒换下一槽。

    返回 (sock, 错误描述)；sock 非 None 即连上（槽位记在 GCU_LAST_CLIENT_ID）。
    MQTT 规范：CONNACK 拒绝后服务端已关连接——换槽必须重建 socket。
    """
    global GCU_LAST_CLIENT_ID
    rejected: list[str] = []
    for client_id, user, pwd in gcu_mqtt_slots():
        try:
            sock = socket.create_connection((GCU_MQTT_HOST, GCU_MQTT_PORT), timeout=5)
        except OSError as e:
            return None, (f"无法连接 {GCU_MQTT_HOST}:{GCU_MQTT_PORT}（{e}）——"
                          "GCUBridge 未运行？")
        try:
            sock.settimeout(1.0)
            sock.sendall(_mqtt_packet(
                _mqtt_str("MQTT") + bytes([4, 0xC2]) + struct.pack(">H", 30) +
                _mqtt_str(client_id) + _mqtt_str(user) +
                _mqtt_str(pwd), 1))
            rc = -1
            while True:
                p = _mqtt_read_packet(sock)
                if p is None:
                    break  # broker 断开：本槽失败，换下一槽
                ptype, _, body = p
                if ptype == 2:  # CONNACK
                    rc = body[1] if len(body) > 1 else -1
                    break
            if rc == 0:
                GCU_LAST_CLIENT_ID = client_id
                return sock, ""
            rejected.append(f"{client_id}(rc={rc})")
        except OSError:
            rejected.append(f"{client_id}(连接中断)")
        try:
            sock.close()
        except OSError:
            pass
    return None, ("broker 拒绝连接：三槽均被拒 [" + "、".join(rejected) +
                  "]——官方控制中心/L-Mechrevo 可能占用全部槽位")


GCU_LAST_CLIENT_ID = ""  # 最近一次成功连接的槽位（诊断展示用；one-shot 场景无并发）


def gcu_mqtt_command(payload: str, listen_secs: float = 8.0,
                     stop_keys: tuple[str, ...] = ()
                     ) -> tuple[str, list[tuple[str, str]]]:
    """连 GCU 控制通道：订阅状态回报 → 发布命令到 Setting/Control → 收 listen_secs 秒。

    返回 (状态, [(topic, payload), ...])。状态 "ok" 或错误描述。
    连接走槽位回退链（_mqtt_connect_slot，方案 §2.1）；失败形态分级：
    连接失败 / 三槽全被拒在此返回，发送成功零回报由调用方判断 events 为空。
    stop_keys：任一回报 payload 含这些子串时立即结束收听——判据码已到手，等满
    listen_secs 是白等（2026-11-13 实测每次浪费 ~7s）。
    仅依赖标准库 socket/struct 手写 MQTT 3.1.1 最小客户端。
    """
    events: list[tuple[str, str]] = []
    sock, err = _mqtt_connect_slot()
    if sock is None:
        return err, events
    try:
        for i, t in enumerate(("Setting/Status", "GPUDevice/Status"), start=1):
            sock.sendall(_mqtt_packet(
                struct.pack(">H", i) + _mqtt_str(t) + bytes([0]), 8, flags=2))
        sock.sendall(_mqtt_packet(
            _mqtt_str("Setting/Control") + payload.encode("utf-8"), 3))
        deadline = time.monotonic() + listen_secs
        while time.monotonic() < deadline:
            try:
                p = _mqtt_read_packet(sock)
            except socket.timeout:
                continue
            if p is None:
                break
            ptype, flags, body = p
            if ptype == 3:  # PUBLISH
                item = _mqtt_parse_publish(flags, body)
                events.append(item)
                if any(k in item[1] for k in stop_keys):
                    break
        return "ok", events
    finally:
        if sock is not None:
            sock.close()


def merge_gcu_events(events: list[tuple[str, str]]) -> dict:
    """把回报事件里的 JSON 字段合并成一个 dict（先到先留，与 L-Mechrevo 累积口径一致）。"""
    raw: dict = {}
    for _topic, payload in events:
        try:
            data = json.loads(payload)
        except ValueError:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                raw.setdefault(k, v)
    return raw


def first_field(data: dict, *names: str):
    """别名族取第一个存在的字段值（键名忽略大小写，FirstField 移植）。"""
    lowered = {k.lower(): v for k, v in data.items()} if data else {}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


_FLEX_TRUE = {"OPEN", "TRUE", "YES", "Y", "ON", "ENABLE", "ENABLED",
              "SUPPORT", "AVAILABLE", "SUPPORTED", "SUPPORTS"}
_FLEX_FALSE = {"NONE", "OFF", "N", "NO", "CLOSED", "DISABLE", "UNSUPPORT",
               "DISABLED", "CLOSE", "FALSE", "NONSUPPORT"}


def parse_flexible_bool(v) -> bool | None:
    """能力位值解析（ParseFlexibleBool 移植）：bool 直用；int !=0；字符串清洗后
    匹配 true/yes/on/supported/enable/enabled 等词族；无法解析的字符串按 False。"""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip()
    if not s:
        return None
    try:
        return int(s) != 0
    except ValueError:
        pass
    cleaned = re.sub(r"[ \-._]", "", s).upper()
    if cleaned in _FLEX_TRUE:
        return True
    if cleaned in _FLEX_FALSE:
        return False
    return False


def first_optional_bool(data: dict, *names: str) -> bool | None:
    """别名族取第一个存在且可解析的 bool（FirstOptionalBool 移植）。"""
    v = first_field(data, *names)
    if v is None:
        return None
    return parse_flexible_bool(v)


def print_gcu_events(events: list[tuple[str, str]]) -> None:
    """打印 GCU 回报中与显示模式相关的关键字段。"""
    for topic, payload in events:
        try:
            data = json.loads(payload)
        except ValueError:
            continue
        for key, label in (
                ("CheckDGpuStatusforIGpuOnlyOnSuccess",
                 "GCU 判据码（1=判「显卡使用中」拒绝；2=判据通过）"),
                ("CheckDGpuStatusforIGpuOnlySwitch",
                 "GCU 判据码备用字段（85=通过；170=拒绝，新版 GCU 使用）"),
                ("DiscreteGpuDirectConnectionSwitch_Status", "GCU 直连状态"),
                ("IGpuOnlyConnectionSwitch_Status", "GCU 核显省电状态"),
                ("currentSaveingMode", "GCU currentSaveingMode（不可信，仅参考）")):
            if key in data:
                print(f"  GCU 回报 {topic}: {key} = {data[key]}（{label}）")


def gcu_switch_result(events: list[tuple[str, str]]) -> int | None:
    """判据码解析（GpuSwitchResult 移植，方案 §2.7 双字段）。

    返回 1=判「显卡使用中」拒绝、2=判据通过、0=未知编码、None=无判据回报。
    主字段 CheckDGpuStatusforIGpuOnlyOnSuccess 字符串 Contains（'1'→1、'2'→2）；
    备用字段 CheckDGpuStatusforIGpuOnlySwitch 整数（85→2、170→1，新版 GCU）。
    """
    for _topic, payload in events:
        try:
            data = json.loads(payload)
        except ValueError:
            continue
        v = first_field(data, "CheckDGpuStatusforIGpuOnlyOnSuccess")
        if v is not None and str(v).strip():
            s = str(v)
            if "1" in s:
                return 1
            if "2" in s:
                return 2
            return 0
        v2 = first_field(data, "CheckDGpuStatusforIGpuOnlySwitch")
        if v2 is not None:
            try:
                n = int(str(v2).strip())
            except ValueError:
                continue
            return 2 if n == 85 else (1 if n == 170 else 0)
    return None


def gcu_rejected(events: list[tuple[str, str]]) -> bool:
    """GCU 判据码是否为 1（判「显卡使用中」拒绝）。

    判据在驱动层，回落比进程退出/WDDM 计数器滞后——2026-11-11 实测：
    清场复查（+2s）已干净，命令仍被判据码 1 拒绝；隔 ~10s 重发即成功。
    """
    return gcu_switch_result(events) == 1


# ---------------------------------------------------------------------------
# GCU 探测层（方案 §三 A）：代际判定 + 词表 + 在线回报/注册表能力 + --gcu-info
# ---------------------------------------------------------------------------

# dGPU 代际词表（DisplayRouteMatrix.cs 实录的 ConsoleActions 证据矩阵，方案 §1.3）
# 运行时省电族（E11：30/40/50 三代 UI bytes 全有；30/40 常规机型的官方省电走这族，
# 与 IGPU_ONLY 族的三模硬件省电是两码事——不停 EC、只断输出+降刷新率+PnP 软禁用）
POWERSAVE_LITE_ACTIONS = frozenset({
    "GPU_POWERSAVEINGMODE",       # 省电总开关（toggle，E4）
    "GPU_DC_ONCE", "GPU_DC_HZ", "GPU_MODE_HZ",
    "GPU_DISCONNECTMONITOR", "GPU_HZSETTING",
})
GEN30_ACTIONS = frozenset({
    "DGPU_DIRECT_CONNECT_TOGGLE_ON", "DGPU_DIRECT_CONNECT_TOGGLE_OFF"}) | POWERSAVE_LITE_ACTIONS
# GEN40_DUAL / GEN40_TRI / GEN50 均继承 GEN30，自动带上 lite 族
GEN40_DUAL_ACTIONS = GEN30_ACTIONS | {
    "DGPU_DIRECT_CONNECT_TOGGLE_IGPU", "DGPU_DIRECT_CONNECT_RESTART"}
GEN40_TRI_ACTIONS = GEN40_DUAL_ACTIONS | {
    "IGPU_ONLY_CONNECT_RB_ON", "IGPU_ONLY_CONNECT_RB_OFF"}
GEN50_ACTIONS = GEN40_TRI_ACTIONS | {
    "IGPU_ONLY_CONNECT_RB_AUTO", "DGPU_DIRECT_CONNECT_RESTART",
    "GPU_HOTSWAP_ON", "GPU_HOTSWAP_OFF"}

GEN_LABELS = {
    "gen30": "30 系（Gen30：仅直连⇄混合两态，无重启命令）",
    "gen40": "40 系（Gen40：三模/双模档由能力位细分）",
    "gen50": "50 系（Gen50：词表全量，含热切换枚举）",
    "no_dgpu": "无 NVIDIA 独显",
    "unknown": "代际不可判定",
}

# 注册表能力位路径族（MechrevoDeviceCapabilities.cs 实录，方案 §2.2）：
# ItemSupport 三根 + MySetting\GpuConfig 三根，首见值优先，双视图都读
GCU_CAP_PATHS = (
    r"SOFTWARE\OEM\GamingCenter2\ItemSupport",
    r"SOFTWARE\OEM\GamingCenter\ItemSupport",
    r"SOFTWARE\OEM\ControlCenter\ItemSupport",
    r"SOFTWARE\OEM\GamingCenter2\MySetting\GpuConfig",
    r"SOFTWARE\OEM\GamingCenter\MySetting\GpuConfig",
    r"SOFTWARE\OEM\ControlCenter\MySetting\GpuConfig",
)

BIOS_IDENTITY_KEYS = ("SystemManufacturer", "SystemProductName", "SystemFamily",
                      "SystemSKU", "BaseBoardManufacturer", "BaseBoardProduct", "BIOSVersion")


def _gen_from_device_id(v: int) -> str | None:
    """PCI DeviceId 数值 → 代际（FromDeviceId 高字节规则）。"""
    hi = (v >> 8) & 0xFF
    if 0x20 <= hi <= 0x25:
        return "gen30"
    if 0x26 <= hi <= 0x28:
        return "gen40"
    if 0x2B <= hi <= 0x30:
        return "gen50"
    return None


def _generation_from_pnp_registry() -> tuple[str, str] | None:
    r"""注册表 PnP 实例名推代际（省电态通道）。

    省电态（EC 级断开）独显从 DXGI 图形栈消失，但注册表 Enum\PCI 的实例名
    （含幻影设备）仍留着 VEN_10DE&DEV_XXXX——FromDeviceId 本就解析这种字符串，
    从 DEV_ 推代际是同一规则，保证 eco off（省电→混合）不被误判 no_dgpu 挡住。
    """
    for inst, _state in nvidia_pnp_states():
        m = re.search(r"DEV_([0-9A-Fa-f]{4})", inst)
        if m:
            gen = _gen_from_device_id(int(m[1], 16))
            if gen:
                return gen, f"注册表 PnP 实例 {inst}"
    return None


def detect_dgpu_generation(adapters: list[Adapter] | None = None) -> tuple[str, str]:
    """dGPU 代际判定（DgpuGenerationProbe 移植，方案 §2.3）。

    第一优先：显卡名正则 \\bRTX\\s*(\\d{4})\\b 取前两位；第二优先：PCI DeviceId
    高字节（0x20–0x25→Gen30、0x26–0x28→Gen40、0x2B–0x30→Gen50）；
    DXGI 无 NVIDIA（省电态 EC 断开属预期）时第三优先：注册表 PnP 实例名推代际。
    返回 (gen30/gen40/gen50/no_dgpu/unknown, 判定依据描述)。
    """
    try:
        adapters = enumerate_adapters() if adapters is None else adapters
    except OSError:
        reg = _generation_from_pnp_registry()
        return (reg if reg else ("unknown", "DXGI 枚举不可用"))
    nv = [a for a in adapters if a.vendor_id == VENDOR_NVIDIA and not a.software]
    if not nv:
        reg = _generation_from_pnp_registry()
        if reg:
            return reg
        return "no_dgpu", "无 NVIDIA 适配器（DXGI 与注册表 PnP 均无）"
    for a in nv:
        m = re.search(r"\bRTX\s*(\d{4})\b", a.name, re.IGNORECASE)
        if m:
            gen = {"30": "gen30", "40": "gen40", "50": "gen50"}.get(m[1][:2])
            if gen:
                return gen, f"显卡名「{a.name}」"
    for a in nv:
        gen = _gen_from_device_id(a.device_id)
        if gen:
            return gen, f"PCI DeviceId 0x{a.device_id:04X}"
    return "unknown", f"NVIDIA 适配器「{nv[0].name}」名字与 DeviceId 均未命中代际规则"


def read_gcu_registry_caps() -> dict:
    """注册表能力位（ItemSupport + GpuConfig 六路径 × 双视图，首见值优先 TryAdd）。"""
    values: dict = {}
    for path in GCU_CAP_PATHS:
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                                    winreg.KEY_READ | view) as k:
                    i = 0
                    while True:
                        try:
                            name, v, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        values.setdefault(name.lower(), v)
            except OSError:
                continue
    return values


def read_machine_identity() -> dict:
    """机器身份（HARDWARE\\DESCRIPTION\\System\\BIOS，IsMechrevo 判定用）。"""
    out: dict = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\BIOS", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            for key in BIOS_IDENTITY_KEYS:
                try:
                    out[key], _ = winreg.QueryValueEx(k, key)
                except OSError:
                    pass
    except OSError:
        pass
    return out


def is_mechrevo_name(*names: str) -> bool:
    """IsMechrevoName 移植：名字含 MECHREVO 或 MECH REV（带空格形态，忽略大小写）。"""
    for n in names:
        u = (n or "").upper()
        if "MECHREVO" in u or "MECH REV" in u:
            return True
    return False


@dataclass
class GcuInfo:
    connected: bool                 # MQTT GETSTATUS 是否拿到回报
    connect_note: str               # 失败形态分级（连接失败/三槽全被拒/零回报）
    generation: str                 # gen30/gen40/gen50/no_dgpu/unknown
    gen_source: str                 # 代际判定依据
    vocab: set[str]                 # 本机代际词表（词表外命令不发）
    three_mode: bool | None         # Gen40 档位（True=三模/False=双模/None=未定或非 Gen40）
    igpu_only: bool | None          # 核显省电能力（None = 探测不可得）
    dgpu_direct: bool | None        # 独显直连能力
    igpu_source: str                # 能力位来源（在线回报/注册表/不可得）
    dgpu_source: str
    hot_swap_note: str              # Gen50 热切换词表在但 GCU no-op，如实标注
    is_mechrevo: bool | None        # 机器身份判定（None = 身份不可读）
    identity: dict                  # BIOS 身份字段
    direct_status: str              # GCU 意图回报原文
    igpu_status: str
    raw: dict                       # GETSTATUS 回报原始字段留档
    client_id: str = ""             # 实际连上的槽位（回退链观测，R4）
    credential_prefix: str = ""     # MQTT 凭据前缀（E2 分线；空=未探测）
    credential_source: str = ""     # 前缀判定依据描述（默认族/Intel 线/STD 线…）


def probe_gcu(listen_secs: float = 4.0) -> GcuInfo:
    """GCU 全量探测：代际 + 词表 + 能力（在线回报优先、注册表回落）+ 意图回报。

    SupportsDgpuDirect 三级回落（方案 §2.7）：在线回报 → 注册表 → 不可得
    （UEFI MUX 变量存在性一级不做，列为可选增强）。
    SupportsIgpuOnly 以在线回报优先——Gen40 注册表位不可靠（HasReliableIgpuOnlyCapability）。
    """
    identity = read_machine_identity()
    mech = (is_mechrevo_name(str(identity.get("SystemManufacturer", "")),
                             str(identity.get("BaseBoardManufacturer", "")))
            if identity else None)
    try:
        adapters = enumerate_adapters()
        gen, gen_source = detect_dgpu_generation(adapters)
    except OSError:
        gen, gen_source = "unknown", "DXGI 枚举不可用"

    status, events = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=listen_secs)
    connected = status == "ok"
    note = "在线" if connected else status
    raw = merge_gcu_events(events) if connected else {}

    direct_status = str(first_field(raw, *DIRECT_STATUS_KEYS) or "") if raw else ""
    igpu_status = str(first_field(raw, *IGPU_STATUS_KEYS) or "") if raw else ""

    # 能力位：在线回报优先（FirstOptionalBool 别名族）
    dgpu_direct = first_optional_bool(
        raw, "DiscreteGpuDirectConnectionSwitch_Support",
        "DGpuDirectConnectionSwitch_Support", "DGPU_DIRECT_SUPPORT") if raw else None
    igpu_only = first_optional_bool(
        raw, "IGpuOnlyConnectionSwitch_Support",
        "IGPUOnlyConnectionSwitch_Support", "IGPU_ONLY_SUPPORT") if raw else None
    # 状态字段实证 > Support 位（IsRecognized* 实录提级）：GCU 活跃回报某功能的
    # 状态字段 = 功能存在的直接证据，Support 位 False 不再否决——Gen40 能力位
    # 误报实录（E8 注册表位不可靠；2026-11-20 40 系三模真机反馈：在线
    # Support=0 而 IGPU 状态字段活跃回报，eco 按钮被误禁、点击零反应零日志）。
    # 双模机不受影响：无该功能的 GCU 不回报对应状态字段，Support=False 维持。
    dgpu_by_status = resolve_direct_status(direct_status) is not None
    igpu_by_status = resolve_igpu_status(igpu_status) is not None
    if dgpu_by_status:
        dgpu_direct = True
    if igpu_by_status:
        igpu_only = True
    dgpu_source = ("在线回报（状态字段实证）" if dgpu_by_status
                   else "在线回报" if dgpu_direct is not None else "")
    igpu_source = ("在线回报（状态字段实证）" if igpu_by_status
                   else "在线回报" if igpu_only is not None else "")

    # 回落：注册表能力位（三根双视图别名族）
    reg = read_gcu_registry_caps()
    if dgpu_direct is None:
        dgpu_direct = parse_flexible_bool(first_field(
            reg, "DGpuDirectConnectionSupport",
            "DiscreteGpuDirectConnectionSupport", "MuxSwitchSupport"))
        dgpu_source = "注册表" if dgpu_direct is not None else "不可得"
    if igpu_only is None:
        igpu_only = parse_flexible_bool(first_field(
            reg, "iGPUModeOnlySupport", "IGpuOnlyModeSupport",
            "IntegratedGpuOnlySupport", "IGpuOnlyConnectionSwitch_Support"))
        if gen == "gen40" and igpu_only is False:
            # E8：Gen40 注册表位不可靠（官方源码标注不可信），False 不作硬
            # 结论——降级不可得，按钮不禁用、CLI 不路由 lite，由判档词表+
            # 实测判据把关（与 three_mode 双空不硬判同口径）。堵 2026-11-20
            # 40 系三模真机路径：GUI 启动探测离线时被注册表回落 False 误禁。
            igpu_only = None
            igpu_source = "不可得（Gen40 注册表位不可信，读到 0 已忽略）"
        else:
            igpu_source = "注册表" if igpu_only is not None else "不可得"

    # Gen40 三模档判定：在线回报 iGPUModeOnlySupport 优先，回落注册表
    #（TierFromCapability 实录：mqtt 有值用 mqtt，否则 persisted 候选）。
    # 两源皆空 = 未定（None），不硬判双模——40 系 GCUService 无在线能力字段、
    # 注册表位在 Gen40 被上游标注不可靠（E8），硬判 False 会误拒三模真机
    three_mode = None
    if gen == "gen40":
        tri = first_optional_bool(raw, "iGPUModeOnlySupport") if raw else None
        if tri is None:
            tri = parse_flexible_bool(first_field(reg, "iGPUModeOnlySupport"))
        if tri is not None:
            three_mode = bool(tri)

    if gen == "gen50":
        vocab = set(GEN50_ACTIONS)
    elif gen == "gen40":
        # None=未定 → 给三模全集：宁可多给词表，由能力门禁与实测判据把关，不空手拒绝
        vocab = set(GEN40_TRI_ACTIONS if three_mode is not False else GEN40_DUAL_ACTIONS)
    elif gen == "gen30":
        vocab = set(GEN30_ACTIONS)
    else:
        vocab = set()  # 未知代际：词表为空 = 词表外命令一律不发（硬门禁）

    hot_swap_note = ""
    if "GPU_HOTSWAP_ON" in vocab:
        hot_swap_note = ("词表含 GPU_HOTSWAP_ON/OFF，但 GCU 处理器为 log-only no-op"
                         "（未证实可用）——不提供热切换路径，仅如实标注")

    prefix, cred_src = gcu_credential_prefix()
    return GcuInfo(connected=connected, connect_note=note, generation=gen,
                   gen_source=gen_source, vocab=vocab, three_mode=three_mode,
                   igpu_only=igpu_only, dgpu_direct=dgpu_direct,
                   igpu_source=igpu_source, dgpu_source=dgpu_source,
                   hot_swap_note=hot_swap_note, is_mechrevo=mech,
                   identity=identity, direct_status=direct_status,
                   igpu_status=igpu_status, raw=raw,
                   client_id=(GCU_LAST_CLIENT_ID if connected else ""),
                   credential_prefix=prefix, credential_source=cred_src)


# 控制中心后台的服务名。GCUService 是 GCUBridge 拉起的子进程，不是独立服务
#（2026-12-04 本机 sc query 实测：只有 GCUBridge 一条）
GCU_SERVICE = "GCUBridge"


def gcu_unavailable_reason(info: GcuInfo) -> str:
    """控制中心此刻用不了的原因；空串 = 可用。

    服务查不到 = 没装；服务在但 MQTT 没拿到回报 = 装了没在跑（或通道被占）。
    省电编排的改道判定与界面共用，口径只有这一处。
    """
    if not _service_state(GCU_SERVICE):
        return "没找到控制中心后台服务（GCUBridge），控制中心可能没装"
    if not info.connected:
        return f"控制中心后台没有应答（{info.connect_note}）"
    return ""


def eco_route(info: GcuInfo) -> tuple[str, str]:
    """混合态切核显省电走哪条路 → ("gcu" | "firmware", 原因)。

    勾了固件直调（settings.json 的 firmware_first）→ 固件；没勾但控制中心不可用
    → 也走固件；其余走控制中心。
    """
    if firmware_first_enabled():
        return "firmware", "设置里勾了固件直调（不经过控制中心）"
    why = gcu_unavailable_reason(info)
    if why:
        return "firmware", f"控制中心不可用：{why}"
    return "gcu", ""


def print_gcu_info(info: GcuInfo) -> None:
    """--gcu-info 诊断输出：探测结果全量打印（README 截图 / 真机反馈口径）。"""
    print("=== GCU 探测结果 ===")
    mech = {True: "是（机械革命 GCU 机型）", False: "否（不在通用化范围）",
            None: "身份不可读"}[info.is_mechrevo]
    print(f"机器身份: {mech}")
    for k in BIOS_IDENTITY_KEYS:
        if k in info.identity:
            print(f"  {k} = {info.identity[k]}")
    print(f"dGPU 代际: {GEN_LABELS.get(info.generation, info.generation)}（{info.gen_source}）")
    tier = ""
    if info.generation == "gen40":  # 档位行只对 Gen40 有意义；None=未定也如实报
        tier = {True: "三模档（iGPUModeOnlySupport=1）",
                False: "双模档（无 IGPU_ONLY_*）",
                None: "未定（在线无回报且注册表无线索，按三模词表尝试）"}.get(info.three_mode, "")
    if tier:
        print(f"  Gen40 档位: {tier}")
    print(f"本机词表（{len(info.vocab)} 条，词表外命令不发）:")
    for a in sorted(info.vocab):
        print(f"    {a}")
    print(f"核显省电能力: {_cap_str(info.igpu_only)}（来源: {info.igpu_source}）")
    print(f"独显直连能力: {_cap_str(info.dgpu_direct)}（来源: {info.dgpu_source}）")
    if info.hot_swap_note:
        print(f"热切换: {info.hot_swap_note}")
    slot = f"（槽位 {info.client_id}，前缀 {info.credential_prefix}" \
           f"：{info.credential_source}）" if info.client_id else ""
    print(f"GCU 通道: {info.connect_note}{slot}")
    down = gcu_unavailable_reason(info)
    print(f"控制中心后台: {'可用' if not down else down}"
          + ("；混合态切省电将改走固件直道" if down else ""))
    if info.connected:
        if info.direct_status or info.igpu_status:
            print(f"GCU 意图回报: 直连={info.direct_status or '—'}"
                  f"  核显省电={info.igpu_status or '—'}")
        if not info.raw:
            print("（命令送达但零回报：listen 窗口内 Setting/Status 未出现数据）")
        keys = [k for k in info.raw
                if any(t in k.lower() for t in ("gpu", "display", "mode", "mux", "switch"))]
        if keys:
            print("回报原始字段（显示相关，留档核对）:")
            for k in sorted(keys):
                print(f"    {k} = {info.raw[k]}")


def _cap_str(v: bool | None) -> str:
    return {True: "支持 ✓", False: "不支持 ✗", None: "探测不可得"}[v]


def enrich_with_gcu_status(st: DisplayModeState,
                           listen_secs: float = 4.0) -> str:
    """MQTT GETSTATUS 把 GCU 意图回报（凭证 B）填进 st；返回通道状态。

    --status 与切换编排收尾用；GUI 常规采样不查（每秒轮询会互踢常驻客户端）。
    """
    status, events = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=listen_secs)
    if status != "ok":
        return status
    raw = merge_gcu_events(events)
    st.gcu_direct_status = str(first_field(raw, *DIRECT_STATUS_KEYS) or "")
    st.gcu_igpu_status = str(first_field(raw, *IGPU_STATUS_KEYS) or "")
    return "ok"


def enrich_with_nvram(st: DisplayModeState) -> NvramDisplayMode:
    """把持久设置（UEFI 变量）填进 st。

    读 UEFI 变量要走一次固件、还要管理员，不进每秒采样：
    --status 与 GUI 启动/切换结束后各读一次。
    """
    nv = read_nvram_display_mode()
    st.persistent = nv.mode
    st.persistent_raw = nv.raw
    st.persistent_verified = nv.verified
    st.persistent_vendor = nv.vendor
    st.persistent_note = nv.note
    return nv


NV_SVC_STATE_LABELS = {"4": "运行中", "1": "已停止", "": "不存在"}


def nv_services_text(states: dict[str, str]) -> str:
    """NVIDIA 容器服务状态一行（--status 与固件通道状态页共用）。"""
    return "；".join(f"{s}={NV_SVC_STATE_LABELS.get(v, '状态码 ' + v)}"
                    for s, v in states.items())


def enrich_with_nv_services(st: DisplayModeState) -> dict[str, str]:
    """查 NVIDIA 容器服务状态码填进 st（每个服务一次 sc query 子进程）。"""
    st.nv_services = {s: _service_state(s) for s in FW_NV_SERVICES}
    return st.nv_services


def stopped_nv_services(states: dict[str, str] | None) -> list[str]:
    """装了却没在运行的 NVIDIA 容器服务（没装的、运行中的都不算）。"""
    return [s for s, v in (states or {}).items() if v not in ("", "4")]


def hybrid_defects(st: DisplayModeState) -> list[str]:
    """实况是混合模式时不完整的地方；完整、或不是混合实况，给空表。

    「省电只做了一半」的形态（2026-12-04 实录）：控制中心收到省电命令后先翻省电账本、
    停 NVIDIA 容器服务，再让 EC 断开独显；后半截没成，机器就停在独显在线、内屏走核显、
    账本记着省电开、容器服务停着。只看设备节点和内屏路由的话它就是混合模式，
    英伟达控制面板、托盘、覆盖层全用不了却处处显示正常。
    只读 st 上现成的凭证，不起子进程——调用方先把账本与服务状态 enrich 进来。
    """
    if st.base_mode != "hybrid":
        return []
    defects: list[str] = []
    if resolve_igpu_status(st.gcu_igpu_status) == 0:
        defects.append("省电账本记着开启")
    stopped = stopped_nv_services(st.nv_services)
    if stopped:
        defects.append("NVIDIA 容器服务停着（" + "、".join(stopped) + "）")
    return defects


def hybrid_intact_reason(st: DisplayModeState) -> str:
    """hybrid_defects 的单句文本；完整给空串。"""
    return "、".join(hybrid_defects(st))


def _read_igpu_ledger(listen_secs: float = 4.0) -> tuple[str, str]:
    """读一次省电账本 → (通道状态, 账本原文)；通道不通时账本原文为空。"""
    status, events = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=listen_secs,
                                      stop_keys=IGPU_STATUS_KEYS)
    if status != "ok":
        return status, ""
    return "ok", str(first_field(merge_gcu_events(events), *IGPU_STATUS_KEYS) or "")


def wait_for_mode(target: str, timeout_sec: float = 180.0,
                  interval: float = 2.0) -> DisplayModeState:
    """轮询直到达到目标模式；始终返回最后一次状态（调用方按需判定）。"""
    start = time.monotonic()
    deadline = start + timeout_sec
    st = read_display_mode_state()
    while st.mode != target and time.monotonic() < deadline:
        elapsed = int(time.monotonic() - start)
        ps = [p for _, p in st.problems]
        cur = STATE_LABELS.get(ps[0], ps[0]) if ps else "不可读"
        print(f"  … 等待切换生效（已等 {elapsed}s，当前 PnP: {cur}）")
        time.sleep(interval)
        st = read_display_mode_state()
    return st


# ---------------------------------------------------------------------------
# 核显省电切换编排（--eco）：检测独显持有 → 清场 → 弹窗引导官方切换 → 凭证验证
# ---------------------------------------------------------------------------

# 系统/服务组件：杀了会被系统拉回或影响桌面（输入/开始菜单/窗口管理），且 gpu_mode_switch
# 的 E7 实测「独显上下文进程不阻碍 PnP 禁用」——只列出说明，不自动关闭
PROTECTED_PROCESSES = {
    "system", "dwm.exe", "explorer.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "svchost.exe", "sihost.exe", "fontdrvhost.exe",
    "runtimebroker.exe", "textinputhost.exe", "shellexperiencehost.exe",
    "startmenuexperiencehost.exe", "searchhost.exe", "searchindexer.exe",
    "applicationframehost.exe", "systemsettings.exe", "widgetservice.exe",
    # NVIDIA 服务/容器：SCM 托管，杀了自动复活（禁用对应服务才是根治）
    "nvcontainer.exe", "nvdisplay.container.exe", "nvidia overlay.exe",
    "nvidia share.exe", "nvidia web helper.exe",
    # GCU 后台：MQTT 命令的接收与执行者（--eco 切换段依赖它），杀了断控制通道
    # （2026-11-11 实测被误列驱动层候选强杀，靠服务自愈才没断；NVAPI 模块口径对它必中）
    "gcuservice.exe", "gcubridge.exe", "ccuwinui.exe",
    # GCU UI 家族（Install-Gcu.ps1 VendorProcessNames 实录，方案 §2.8）：
    # 控制中心各代 UI 外壳与托盘组件，同属杀了自愈/断 UI 的通道组件
    "controlcenteru.exe", "gamingcentercu.exe", "gcuui.exe", "systraycomponent.exe",
}

# NVIDIA 自家组件（PROTECTED_PROCESSES 的 NV 子集）：GCU 接到切换指令后联动停止的
# 对象（2026-11-16 嗅探实测：指令后 1s 内开始退出，nvcontainer 服务正常停止
# exit code 0，非裸杀）。判据码 1 期间它们正在退场，退光后驱动层判据才回落——
# 所以重发前等它们退场，不赌固定秒数（官方 UI 就是定时重发赌回落，要连发 4 次）。
NV_COMPONENT_NAMES = {
    "nvcontainer.exe", "nvdisplay.container.exe", "nvidia overlay.exe",
    "nvidia share.exe", "nvidia web helper.exe",
}


def nv_components_alive() -> list[str]:
    """NV 自家组件存活名单（去重进程名，按名排序）。tasklist 查不动返回空。"""
    rc, out = _run_console(["tasklist", "/fo", "csv", "/nh"], timeout=8)
    if rc != 0:
        return []  # 查不动当退光——不 block 重发，后面还有循环兜底
    alive = set()
    for line in out.splitlines():
        name = line.split('","', 1)[0].strip('"').lower()
        if name in NV_COMPONENT_NAMES:
            alive.add(name)
    return sorted(alive)


def wait_nv_components_gone(timeout_sec: float = 40.0) -> bool:
    """等 NV 自家组件退场：全退返回 True，超时返回 False。

    每 2s 快照一次，每 5s 打一行进度（在场还剩几个）。
    """
    deadline = time.monotonic() + timeout_sec
    next_note = time.monotonic() + 5.0
    while True:
        left = nv_components_alive()
        if not left:
            return True
        now = time.monotonic()
        if now >= deadline:
            return False
        if now >= next_note:
            print(f"    … NV 组件仍在场 {len(left)} 个（{'、'.join(left)}）")
            next_note = now + 5.0
        time.sleep(2.0)


def classify_pid(pid: int) -> tuple[bool, bool]:
    """进程状态分类，返回 (存活, 受保护)。

    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) 被拒 err=5 是受保护进程（活着）；
    err=87 等 = pid 已不存在——PDH 计数器里残留的陈旧实例。
    """
    if pid == 4:
        return True, True  # System 内核进程
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    k = _load_kernel32()
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if h:
        k.CloseHandle(h)
        return True, False
    if ctypes.get_last_error() == 5:  # ERROR_ACCESS_DENIED：受保护进程
        return True, True
    return False, False  # pid 已不存在（陈旧实例）


# ---------------------------------------------------------------------------
# 驱动层持有者检测：NVAPI/NVML 模块加载者（GCU「显卡使用中」判据的观察口径）
# ---------------------------------------------------------------------------
# 2026-11-11 实测：HWiNFO 轮询 GPU 传感器不创建 WDDM 图形上下文，WDDM 计数器与
# nvidia-smi 都抓不到它，但它加载着 nvapi64.dll/nvml.dll 直连驱动，控制台判据
# 因此拒绝切换（关闭 HWiNFO 后同操作一次成功）。此口径补上这个盲区。
# 注意：需提权才能读到 SYSTEM/提权进程的模块；进程用完即卸载的临时加载抓不到。

NV_MODULE_MARKS = ("nvapi", "nvml", "nvspcaps")  # 模块名包含即算 NVIDIA 用户态接口


class _MEW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
        ("szModule", ctypes.c_wchar * 256),
        ("szExePath", ctypes.c_wchar * 260),
    ]


_psapi = None


def _load_psapi():
    """psapi 惰性单例（同 _load_pdh/_load_kernel32 的模式）。"""
    global _psapi
    if _psapi is None:
        psapi = ctypes.WinDLL("psapi")
        psapi.EnumProcesses.argtypes = [ctypes.POINTER(wintypes.DWORD),
                                        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        _psapi = psapi
    return _psapi


def _list_pids() -> list[int]:
    """psapi EnumProcesses 全量 pid。"""
    psapi = _load_psapi()
    arr = (wintypes.DWORD * 2048)()
    needed = wintypes.DWORD(0)
    if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
        return []
    return [arr[i] for i in range(needed.value // ctypes.sizeof(wintypes.DWORD))]


def nv_modules_of(pid: int) -> set[str]:
    """pid 加载的 NVIDIA 用户态接口模块（nvapi/nvml/nvspcaps）；快照打不开返回空集。"""
    k = _load_kernel32()
    INVALID = ctypes.c_void_p(-1).value
    msnap = k.CreateToolhelp32Snapshot(0x8 | 0x10, pid)  # MODULE | MODULE32
    if not msnap or msnap == INVALID:
        return set()
    try:
        me = _MEW()
        me.dwSize = ctypes.sizeof(_MEW)
        out: set[str] = set()
        ok = k.Module32FirstW(msnap, ctypes.byref(me))
        while ok:
            mod = me.szModule.lower()
            if any(m in mod for m in NV_MODULE_MARKS):
                out.add(me.szModule)
            ok = k.Module32NextW(msnap, ctypes.byref(me))
        return out
    finally:
        k.CloseHandle(msnap)


def nv_module_holders(exclude_names: set[str]) -> list[tuple[int, str, set[str]]]:
    """全系统扫描 NVAPI/NVML 模块持有者，返回 [(pid, 进程名, 模块集)]。

    exclude_names 按映像名小写排除（保护名单——系统/NVIDIA 自家组件杀了会被拉回）。
    """
    out: list[tuple[int, str, set[str]]] = []
    for pid in _list_pids():
        mods = nv_modules_of(pid)
        if not mods:
            continue
        image = process_image(pid)
        name = proc_name(image) if not image.startswith("<") else image
        if name.lower() in exclude_names:
            continue
        out.append((pid, name, mods))
    return out


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def ask(prompt: str, default: str = "") -> str:
    """CLI 问答；管道喂空（EOF）视同默认值（默认都是「不动作」，安全）。"""
    try:
        return input(f"{prompt}: ").strip()
    except EOFError:
        return default


def _process_name_alive(name: str) -> bool:
    """这个映像名的进程还有没有在跑的（tasklist 全表，按首列精确比对）。

    查不动按「不在」算：这里只用来给一次已经发出过的结束指令补判结果，
    调用方随后的复查段还会再清点一遍。
    """
    rc, out = _run_console(["tasklist", "/FO", "CSV", "/NH"], timeout=15)
    want = name.lower()
    return rc == 0 and any(line.split('","', 1)[0].strip('"').lower() == want
                           for line in out.splitlines())


def kill_by_name(name: str) -> tuple[bool, str]:
    """taskkill /F /T /IM：按映像名强杀全部同名进程及各自的进程树。

    必须提权调用——否则对以管理员运行的软件（HwMonitor/GamePP 等）直接拒绝访问。
    成败按结果判，不只看 taskkill 的回话：返回码 128 = 该名进程已不在，常见于父进程
    先被杀、子进程已随树退出（2026-11-13 实测 HwMonitor64 随 GamePP 树退出后按名再杀
    报此码）。2026-12-04 实弹还遇到子进程仍在退出途中的情形：枚举时看得见、终止时
    已经没了，taskkill 报「无法终止 PID…没有此任务的实例在运行」，人已经走了却被显示成
    失败。所以其它非 0 码不再直接当失败，最多再等 3 秒看这个名字的进程消不消失，
    还在才是真失败，原文照报。复查段另有一道兜底。
    """
    rc, msg = _run_console(["taskkill", "/F", "/T", "/IM", name], timeout=30)
    if rc in (0, 128):
        return True, ""
    deadline = time.monotonic() + 3.0
    while True:
        if not _process_name_alive(name):
            return True, ""
        if time.monotonic() >= deadline:
            return False, msg.replace("\n", " | ")
        time.sleep(0.3)


def relaunch_elevated_eco(extra_args: str = "") -> bool:
    """UAC 提权重启 --eco 自身；强杀以管理员运行的占用软件需要管理员。"""
    if getattr(sys, "frozen", False):
        params = "--eco" + extra_args  # PyInstaller exe：重启 exe 自身，不能传 .py 路径
    else:
        params = f'"{os.path.abspath(__file__)}" --eco{extra_args}'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return rc > 32


class _Tee:
    """stdout 双写：终端 + 日志文件（提权新窗口跑完即关，输出必须留档）。"""

    def __init__(self, path: str):
        # 行缓冲：进程被强杀/崩溃时已打印内容仍在盘上（2026-11-11 实测教训：
        # 块缓冲下被 taskkill，整轮失败诊断 0 字节丢失）
        self._f = open(path, "w", encoding="utf-8", errors="replace", buffering=1)
        self._out = sys.stdout  # windowed exe 下为 None：只写文件，不写终端

    def write(self, s):
        if self._out is not None:
            self._out.write(s)
        self._f.write(s)
        self._f.flush()
        return len(s)

    def flush(self):
        if self._out is not None:
            self._out.flush()
        self._f.flush()

    def close(self):
        self._f.close()


def app_base_dir() -> str:
    # onefile 冻结后 __file__ 指向临时解压目录（退出即焚），落盘文件
    #（logs/、settings.json）必须放在 exe 旁
    return os.path.dirname(sys.executable if getattr(sys, "frozen", False)
                           else os.path.abspath(__file__))


def settings_path() -> str:
    return os.path.join(app_base_dir(), "settings.json")


def load_settings() -> dict:
    """读 settings.json；缺失 / 损坏 / 顶层不是对象给空 dict（调用方按默认值走）。"""
    try:
        with open(settings_path(), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_setting(key: str, value) -> None:
    """改一个键、其余键原样保留（读-改-写；tmp + 替换防半截文件）。

    IO 异常原样抛给调用方如实展示。
    """
    data = load_settings()
    data[key] = value
    tmp = settings_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, settings_path())


# 「核显省电不经控制中心、直接调固件」开关在 settings.json 里的键（界面复选框写、
# 省电编排读；命令行与界面同一个文件）
SETTINGS_FIRMWARE_FIRST = "firmware_first"


def firmware_first_enabled() -> bool:
    return load_settings().get(SETTINGS_FIRMWARE_FIRST) is True


def eco_log_path(prefix: str = "eco") -> str:
    d = os.path.join(app_base_dir(), "logs")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, time.strftime(f"{prefix}_%Y%m%d_%H%M%S.txt"))


def cleanup_logs(retention_days: float) -> tuple[int, int]:
    """按保留天数清理 logs/ 下超龄的切换留档（*.txt，按 mtime 判龄）。

    返回 (删除数, 失败数)。单文件删除失败（被占用等 IO 边界）不中断，
    计入失败数交调用方如实展示；目录不存在视作无事可做。
    """
    d = os.path.join(app_base_dir(), "logs")
    deadline = time.time() - retention_days * 86400
    removed = failed = 0
    try:
        names = os.listdir(d)
    except OSError:
        return 0, 0
    for name in names:
        if not name.lower().endswith(".txt"):
            continue
        p = os.path.join(d, name)
        try:
            if os.path.getmtime(p) < deadline:
                os.remove(p)
                removed += 1
        except OSError:
            failed += 1
    return removed, failed


def proc_name(image: str) -> str:
    return image.rsplit("\\", 1)[-1]


def active_engines(row: dict) -> dict[str, float]:
    """有真实利用率的引擎（阈值与 print_report 一致）。"""
    return {k: v for k, v in row["engines"].items() if v > 0.05}


def print_eco_rows(rows: list[dict], title: str) -> None:
    print(f"\n--- {title} ---")
    if not rows:
        print("  （无）")
        return
    name_w = max(len(proc_name(r["image"])) for r in rows)
    for r in rows:
        active = active_engines(r)
        eng = " ".join(f"{k} {v:.0f}%" for k, v in active.items()) or "仅上下文"
        note = f"  ← {r['_note']}" if r.get("_note") else ""
        print(f"  pid {r['pid']:<7} {proc_name(r['image']):<{name_w}}"
              f"  VRAM {r['local_mb']:>8.2f} MB  {eng}{note}")


def _eco_on_from_direct(st: DisplayModeState) -> int:
    """直连态/直连待重启态 → 核显省电（官方 SwitchGpuMode(mode=0) 三模档实录）。

    核显省电的前提是内屏由核显驱动；直连态内屏挂在独显上，必须先过 MUX
    （重启生效）。官方主命令是 DGPU_DIRECT_CONNECT_TOGGLE_IGPU——MUX 直达
    核显独占，重启后即省电态，全程不发 IGPU_ONLY 族（那是混合态省电开关
    专用通道，直连态发它判据永不可能满足）。2026-11-20 修正：此前无此分支，
    直连态误走混合态清场+发令路径，切换必然失败。
    不清场（内屏在独显上，杀持有者无意义）、无需提权。
    """
    enrich_with_gcu_status(st)  # 待重启态分流需要意图（mode property 动态重判）
    if st.mode == "direct_pending":
        # 进得来此函数的实况必是直连，pending 只能是「退出直连」方向（意图核显/混合）
        if st.gcu_intent == 0:
            print("\n「直连 → 核显省电」指令已生效待重启：重启后即到核显省电态"
                  "（--status / GUI 徽章显示待重启态）。")
            return 0
        print("\n检测到「直连回混合」待重启指令：重启后落混合模式，"
              "再跑 --eco 完成省电（混合态切入省电 50 系实测无需重启，40 系待确认）。")
        return 0

    print("\n当前为独显直连态：核显省电须先退出直连（MUX 切换，重启生效）——"
          "与控制中心同款走 TOGGLE_IGPU，一次重启直达省电态。")
    info, rc = _direct_capability_gate("DGPU_DIRECT_CONNECT_TOGGLE_IGPU")
    if info is None:
        return rc

    print("\n--- 发送切换命令（GCU 控制通道，纯 Action 报文与控制中心同路线）---")
    status, events = gcu_mqtt_command(GCU_DIRECT_IGPU_CMD, listen_secs=2.0)
    if status != "ok":
        print(f"X GCU 控制通道不可用：{status}")
        print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
        return 1
    print("  ✓ 命令已送达（DGPU_DIRECT_CONNECT_TOGGLE_IGPU）")
    print_gcu_events(events)

    print("\n--- 等待 GCU 确认（GETSTATUS 复查直连状态翻转，7×1.8s）---")
    ok, cur = wait_direct_status("TOGGLE_IGPU")
    if not ok:
        print(f"\nX GCU 未确认指令（当前直连状态: {cur or '无回报'}）。")
        res = read_display_mode_state()
        enrich_with_gcu_status(res)
        print_mode_state(res)
        print("建议：重启是 MUX pending 卡住的实测恢复手段（L-Mechrevo 同款实录）。")
        return 1
    print(f"  ✓ GCU 已确认（直连状态 = {cur}）——处于待重启态，"
          "重启后内屏改由核显驱动、独显断电。")

    choice = direct_restart_choice()
    if choice == "1":
        if not restart_countdown("仍会切换为核显省电"):
            runonce_set_reconcile()  # 倒计时取消：待重启态保持，重启后仍自动补账
            return 0
        runonce_set_reconcile()  # RESTART 后 1-2s 即断电，先登记补账再发令
        print("\n--- 发送重启命令（GCU 收到后自行执行 shutdown /r /t 0）---")
        rst, _ev = gcu_mqtt_command(GCU_DIRECT_RESTART_CMD, listen_secs=2.0)
        if rst != "ok":
            print(f"X 重启命令发送失败：{rst}")
            print("  机器未重启；已处于待重启态，可稍后手动重启或重跑 --eco。")
            return 1
        print("  ✓ 重启命令已发出，机器即将重启。")
        print("  （已登记重启后自动补账：登录时静默执行一次，官方控制台恢复识别省电态）")
        return 0
    if choice == "2":
        runonce_set_reconcile()
        print("  保持待重启态：稍后自行重启即完成切换（--status 显示待重启态）。")
        print("  （已登记重启后自动补账：登录时静默执行一次，官方控制台恢复识别省电态）")
        return 0
    # 取消撤回：发 TOGGLE_ON 翻回直连意图（IGPU 意图从没发过，无需撤）
    rc = _direct_cancel_revert(
        GCU_DIRECT_ON_CMD, "DGPU_DIRECT_CONNECT_TOGGLE_ON", "TOGGLE_ON",
        "保持独显直连", "可重跑 --direct on 撤回（其待重启分支会重发直连命令）")
    if rc == 0:
        runonce_clear_reconcile()  # 撤回成功：重启不会落省电，补账登记一并取消
    return rc


def _eco_on_firmware(why: str, counters: GpuCounters, adapters_meta: list[Adapter],
                     auto_yes: bool, keep_names: set[str] | None) -> int:
    """混合态 → 核显省电，固件直道（直调固件让独显下线，不经过控制中心）。

    编排就是 --fw remove 那一套（清场 → 停 NVIDIA 服务 → 等空闲断电 → 固件下线
    → 验证），这里只负责说明为什么改道、要管理员。控制中心不记这个状态。
    --keep 是控制中心路线清场的豁免名单，固件直道的清场不认豁免：带着它不改道，
    否则名单里的软件会被照杀。
    """
    print(f"\n{why}")
    print("改走固件直道：直接调固件让独显下线，不经过控制中心。")
    print("  控制中心不记这个状态，切换后它仍显示混合模式；重启后回到混合模式。")
    if keep_names:
        print("\nX --keep 豁免名单只对控制中心路线的清场有效，固件直道的清场不认豁免。")
        print("  去掉 --keep 重试，或先恢复控制中心后台。未做任何改动。")
        return 1
    if not is_admin():
        print("\n固件命令与设备操作需要管理员，提权继续…")
        if relaunch_elevated_eco(" --yes" if auto_yes else ""):
            print("已在提权的新窗口继续，本窗口退出。")
            print(f"完整输出与日志见项目 logs/ 目录（{os.path.dirname(eco_log_path())}）")
            return 0
        print("提权被取消，退出。")
        return 1
    print("（已提权运行）")
    return cmd_fw_remove(auto_yes=auto_yes, counters=counters, adapters_meta=adapters_meta)


def cmd_eco_on(counters: GpuCounters, adapters_meta: list[Adapter],
               auto_yes: bool = False, keep_names: set[str] | None = None) -> int:
    """切核显省电（真切换）：检测独显持有 → 清场 → 发 GCU 同款 MQTT 命令 → 凭证验证。

    混合态下先定走哪条路（eco_route）：默认控制中心；控制中心不可用、或设置里勾了
    固件直调 → 改走 _eco_on_firmware（--fw remove 那套编排，不经控制中心）。
    直连/直连待重启态走 _eco_on_from_direct（MUX 重启直达，官方三模档实录）——
    这条只能经控制中心，固件通道在直连态会黑屏。
    auto_yes：清场确认自动应答 1（无人值守跑法；GUI 不传，走问答框）。
    keep_names：清场豁免名单（小写进程名）；其余候选照杀、豁免者保留在场——
    受控实验用（如只留 steam.exe/Everything.exe，实测它们是否挡 GCU 判据）。
    """
    st = read_display_mode_state()
    print("=== 核显省电切换编排（检测 → 清场 → 发送官方同款命令 → 凭证验证）===")
    print_mode_state(st)
    if st.mode == "igpu_only":
        print("\n已在核显省电态（PnP 已断开 + DXGI 不可见），无需切换。")
        return 0
    if st.mode == "pnp_disabled":
        # lite 机型（词表含 GPU_POWERSAVEINGMODE 且无 MUX 省电能力）上这是官方
        # 运行时省电的正常落位（E7：PnP 禁卡是 lite 的副作用），不是假切换残留
        probe = probe_gcu()
        # lite 判据纯词表化：IGPU_ONLY_CONNECT_RB_ON 不在词表（30 系/40 双模
        # 档）才判 lite 正常落位——Gen40 注册表回落降级 igpu_only=None 后，
        # 不能再拿「is not True」误判三模机的软禁用残留为 lite 态
        if "GPU_POWERSAVEINGMODE" in probe.vocab \
                and "IGPU_ONLY_CONNECT_RB_ON" not in probe.vocab:
            print("\n已在 lite 省电态（PnP 软禁用，官方运行时省电）。恢复用 --eco lite off。")
            return 0
        print("\n检测到 PnP 软禁用残留（假切换形态）：设备仍焊在总线上。")
        print("请先在设备管理器启用 NVIDIA 设备（或 gpu_mode_switch 项目 gpu_switch.py off）")
        print("恢复混合模式后，再用本命令走官方真切换。")
        return 1
    if st.mode == "unknown":
        print("\n无法判定当前显示模式（PnP/DXGI 凭证异常，如上），不继续。")
        return 1
    # 直连/直连待重启态走 MUX 重启直达编排（官方 SwitchGpuMode(mode=0) 实录），
    # 不走下面的清场+IGPU 命令——那是混合态专用路径
    if st.mode in ("dgpu_direct", "direct_pending"):
        return _eco_on_from_direct(st)
    if st.mode == "hybrid":
        # 混合实况下可能挂着「进入直连」待重启指令——此刻切省电重启后会落直连白切
        enrich_with_gcu_status(st)
        if st.mode == "direct_pending":
            print("\n检测到「进入直连」待重启指令（与目标相反）：先重启落直连后重跑 --eco，")
            print("  或 --direct on 撤回回混合后再切省电。")
            return 1

    # 能力前置（通用化改造方案 §三 E「与 eco 的关系」）+ lite 路由（3040 方案 §三）：
    # 无 MUX 省电档（能力位/词表）但词表含官方运行时省电族 → 改走 lite，
    # 30 系 / 40 双模档在此自动进 lite；40 未定与 50 系走原路径
    info = probe_gcu()
    # 改道在能力前置之前：固件直道不看控制中心的能力位与词表
    route, why = eco_route(info)
    if route == "firmware":
        return _eco_on_firmware(why, counters, adapters_meta, auto_yes, keep_names)
    lite_ok = "GPU_POWERSAVEINGMODE" in info.vocab
    if info.igpu_only is False or "IGPU_ONLY_CONNECT_RB_ON" not in info.vocab:
        if lite_ok:
            print("\n本机无 MUX 核显省电档（能力位/词表），改走官方运行时省电（lite）…")
            return cmd_eco_lite(on=True)
        if info.igpu_only is False:
            print(f"\nX 本机不支持核显省电（能力位来源: {info.igpu_source}）。")
            return 1
        print(f"\nX rejected: action not in dGPU generation {info.generation} vocabulary")
        print(f"  本机词表不含 IGPU_ONLY_CONNECT_RB_ON"
              f"（{GEN_LABELS.get(info.generation, info.generation)}）。")
        return 1
    if info.igpu_only is None:
        print("\n! 核显省电能力探测不可得（GCU 离线且注册表无能力位），继续执行。")

    if not is_admin():
        print("\n关闭提权软件（HwMonitor/GamePP 等）需要管理员，提权继续…")
        extra = ((" --keep " + ",".join(sorted(keep_names))) if keep_names else "") + \
                (" --yes" if auto_yes else "")
        if relaunch_elevated_eco(extra):
            print("已在提权的新窗口继续，本窗口退出。")
            print(f"完整输出与日志见项目 logs/ 目录（{os.path.dirname(eco_log_path())}）")
            return 0
        print("提权被取消，退出。")
        return 1
    print("（已提权运行）")

    # ① 抓独显持有清单（collect_gpu_holders 两口径，清场与 reconcile 错位纠正共用）
    candidates, skipped, drv_holders, stale = collect_gpu_holders(counters, adapters_meta)
    if stale:
        print(f"（已过滤陈旧计数器实例 {stale} 个：进程已退出）")

    # ② 分类提示 + 选择；关闭 = 按进程名强杀全部同名实例（含子进程树）
    keep = {n.lower() for n in keep_names} if keep_names else set()
    candidates.sort(key=lambda r: (-r["local_mb"], -max(r["engines"].values(), default=0.0)))
    handled_pids: set[int] = set()
    handled_names: set[str] = set()
    if candidates or drv_holders:
        if candidates:
            print_eco_rows(candidates, f"图形上下文持有（{len(candidates)} 个，按显存排序）")
        if drv_holders:
            print(f"\n--- 驱动层持有（{len(drv_holders)} 个，NVAPI/NVML 模块加载者："
                  "不占图形上下文；轮询类实测挡判据，纯加载类实测不挡）---")
            name_w = max(len(n) for _, n, _ in drv_holders)
            for pid, name, mods in drv_holders:
                keep_mark = "（--keep 保留）" if name.lower() in keep else ""
                print(f"  pid {pid:<7} {name:<{name_w}}  [{', '.join(sorted(mods))}]{keep_mark}")
        print_eco_rows(skipped, f"系统/服务组件（{len(skipped)} 个，跳过不动：杀了被拉回或系统组件）")
        choice = ("1（--yes 自动应答）" if (auto_yes or keep) else
                  ask("\n[1] 结束以上候选（含全部同名实例与子进程）并继续"
                      "  [2] 不关闭直接继续  [回车/其他] 取消"))
        choice = "1" if (auto_yes or keep) else choice
        if choice == "1":
            names = sorted(n for n in ({proc_name(r["image"]) for r in candidates} |
                                       {name for _, name, _ in drv_holders})
                           if n.lower() not in keep)
            print(f"\n--- 强制结束（taskkill /F /T /IM，共 {len(names)} 个进程名）---")
            if keep:
                print(f"（--keep 豁免未杀: {', '.join(sorted(keep))}）")
            handled_pids = ({r["pid"] for r in candidates} | {p for p, _, _ in drv_holders}) - \
                {r["pid"] for r in candidates if proc_name(r["image"]).lower() in keep} - \
                {p for p, n, _ in drv_holders if n.lower() in keep}
            handled_names = ({proc_name(r["image"]).lower() for r in candidates} |
                             {name.lower() for _, name, _ in drv_holders}) - keep
            for name in names:
                ok, msg = kill_by_name(name)
                tail = "" if ok else f" —— {msg[:120]}"
                print(f"  {'✓' if ok else '✗'} {name}{tail}")
        elif choice != "2":
            print("已取消，未做任何改动。")
            return 1
    else:
        print("独显当前无用户软件持有 GPU 上下文或 NVAPI 句柄，无需关闭。")
        print_eco_rows(skipped, f"系统/服务组件（{len(skipped)} 个，不阻碍切换）")

    # ③ 复查：重新采样 + 模块重扫；同名新 pid / 重新加载 = 被守护/自启拉回
    print("\n--- 复查（重新采样）---")
    time.sleep(2.0)  # 给 WDDM 上下文销毁、计数器实例消失留时间
    remaining = []
    for gpu in sample_once(counters, adapters_meta, include_all=False):
        for r in gpu["processes"]:
            alive, _ = classify_pid(r["pid"])
            if not alive:
                continue
            if r["pid"] in handled_pids:
                r["_note"] = "杀失败残留"
            elif proc_name(r["image"]).lower() in keep:
                r["_note"] = "--keep 实验保留对象"
            elif proc_name(r["image"]).lower() in handled_names:
                r["_note"] = "被守护/自启拉回（新 pid），建议软件内退出或禁自启"
            remaining.append(r)
    drv_left = nv_module_holders(PROTECTED_PROCESSES)
    drv_notes = []
    for pid, name, mods in drv_left:
        if name.lower() in keep:
            note = "（--keep 实验保留对象）"
        elif name.lower() in handled_names:
            note = "（被守护/自启拉回），建议软件内退出或禁自启"
        else:
            note = ""
        drv_notes.append(f"  pid {pid:<7} {name}  [{', '.join(sorted(mods))}]{note}")
    if remaining or drv_notes:
        print_eco_rows(remaining, f"图形上下文剩余 {len(remaining)} 个（系统组件不阻碍切换）")
        if drv_notes:
            print(f"驱动层剩余 {len(drv_notes)} 个（轮询类挡判据建议处理；纯加载类实测不挡）：")
            for line in drv_notes:
                print(line)
        print("（若下面切换失败，优先怀疑又有软件扑上来挡判据）")
    else:
        print("  ✓ 独显已无任何存活持有（图形上下文 + 驱动层双口径）")

    # ④ 发送官方同款切换命令（控制中心 UI 的同一条 MQTT 通道，GCUService 执行）。
    #    判据码 1 不是拒绝而是中间态（2026-11-16 嗅探实测）：GCU 接指令后 1s 内联动
    #    停止 NV 自家组件，退场期间驱动层判据仍见其持有；等 NV 组件退光 + 5s 回落
    #    余量再重发，基本必中（官方 UI 是定时盲重发，连发 4 次耗 25s）。保留 3 次
    #    循环兜底；stop_keys 让判据码一到就返回，不傻等 listen 满 8s。
    print("\n--- 发送切换命令（GCU 控制通道，与控制中心点击同路线）---")
    # 发令前记下在跑的容器服务：控制中心收到命令会先停掉它们，切换没成时只拉回这份名单
    nv_running = [s for s in FW_NV_SERVICES if _service_state(s) == "4"]
    events: list[tuple[str, str]] = []
    sent_any = False
    for attempt in range(1, 4):
        status, events = gcu_mqtt_command(GCU_ECO_ON_CMD, listen_secs=8.0,
                                          stop_keys=("CheckDGpuStatusforIGpuOnlyOnSuccess",))
        if status != "ok":
            print(f"X GCU 控制通道不可用：{status}")
            if not sent_any:
                # 一条都没发出去：控制中心没收到命令，机器没被改动
                print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
                return 1
            print("  前面的命令已经送达，控制中心可能已经动了手：接着验证，没成就撤回做掉的部分。")
            break
        sent_any = True
        print(f"  ✓ 命令已送达（IGPU_ONLY_CONNECT_RB_ON，第 {attempt} 次）")
        print_gcu_events(events)
        if not gcu_rejected(events):
            break
        if attempt < 3:
            print("  ! 判据码 1：GCU 正联动停止 NV 自家组件（预期中间态），"
                  "等它们退场后再重发…")
            if wait_nv_components_gone():
                print("    NV 组件已退光，再留 15s 判据回落余量")
                # 2026-11-16 两次实测：NV 退光后驱动层判据回落还需 10-15s+；
                # 5s 余量实测第 2 发仍被拒（退光后 ~6s 发），15s 才稳落回落完成窗
                time.sleep(15.0)
            else:
                print("    40s 内 NV 组件未退光，照常重发兜底")
    rejected = gcu_rejected(events)

    if rejected:
        print("\nX 三次命令均被判据码 1（判「显卡使用中」），不再空等。")
    else:
        print("\n--- 验证切换（轮询 PnP problem code / DXGI / IGPUonly，上限 100 秒）---")
        res = wait_for_mode("igpu_only", timeout_sec=100.0)
        if res.mode == "igpu_only":
            print("\n✓ 核显省电切换成功（官方路径，EC 级断开）：")
            print_mode_state(res)
            return 0
        print("\nX 100 秒内未检测到 EC 级断开，切换未完成。")
    # 失败汇合处。控制中心收到命令后先翻账本、停容器服务，再让 EC 断开独显：走到这里说明
    # 后半截没成，前半截可能已经落了，撤回（2026-12-04 实录：账本翻了、两个容器服务停着、
    # 独显在线，英伟达的软件全用不了，而工具处处显示混合模式）。验证刚结束才生效的
    # 极窄竞态在这里兜住：独显已经离场就不撤回，按成功算
    res = read_display_mode_state()
    if res.mode == "igpu_only":
        print("\n✓ 切换在验证结束后才生效：独显已离场。")
        print_mode_state(res)
        return 0
    print("当前状态：")
    print_mode_state(res)
    _revert_partial_eco_on(nv_running)

    st2, ev2 = gcu_mqtt_command('{"Action": "GETSTATUS"}', listen_secs=4.0)
    if st2 == "ok":
        print_gcu_events(ev2)
    print("\n常见原因：清场后有软件重新拉起独显（图形上下文或 NVAPI 轮询），"
          "GCU 判据仍判「显卡使用中」。复查当前独显持有（双口径）：")
    time.sleep(0.5)
    print_eco_rows([r for gpu in sample_once(counters, adapters_meta, include_all=False)
                    for r in gpu["processes"] if classify_pid(r["pid"])[0]],
                   "图形上下文持有（全部）")
    drv = nv_module_holders(PROTECTED_PROCESSES)
    print(f"--- 驱动层持有（{len(drv)} 个）---")
    for pid, name, mods in drv:
        print(f"  pid {pid:<7} {name}  [{', '.join(sorted(mods))}]")
    print("可处理后重跑 --eco 再试；或用 --status 随时查看当前模式。")
    return 1


def _revert_partial_eco_on(nv_running: list[str] | None = None) -> bool:
    """把「省电只做了一半」的机器退回完整的混合模式。返回是否确认完整。

    控制中心收到省电命令（IGPU_ONLY_CONNECT_RB_ON）不是一个整体：先翻省电账本、停
    NVIDIA 容器服务，再让 EC 断开独显。后半截没成时前半截已经落了，机器停在半截：
    独显在线、内屏走核显、账本记着省电开、容器服务停着（2026-12-04 实录：英伟达控制
    面板、托盘、覆盖层全用不了，而工具处处显示混合模式，--eco off / --hybrid 都报
    「无需切换」）。调用方保证独显此刻在线。

    顺序照当天的手工复原，先服务后账本。独显在线时发 RB_OFF 只翻账本，这只在容器服务
    运行着的条件下实测过（12:40:38）；服务没拉回来就不发它，停在半路如实说。
    nv_running 是发令前在跑的容器服务名单，只拉回这份名单里停着的；没有名单时
    谁停着启谁（与 --rescue 同口径）。前半截根本没落的（账本没翻、服务都在）不动。
    """
    print("\n--- 退回混合模式：撤掉控制中心已经做掉的部分 ---")
    touched = False
    names = list(FW_NV_SERVICES) if nv_running is None else list(nv_running)
    pending = [s for s in names if _service_state(s) not in ("", "4")]
    if not pending:
        print("  容器服务：没有需要拉回的")
    elif not is_admin():
        print(f"  X 容器服务停着（{'、'.join(pending)}），拉回它们需要管理员。")
        print("    以管理员身份重跑 --hybrid（或界面上点「混合模式」）。")
        return False
    else:
        print(f"  容器服务：拉回 {'、'.join(pending)}")
        _fw_restore_services(pending)
        touched = True
    # 该拉的都拉回来了才算数。名单之外停着的（发令前就不在跑的）是本来就没在跑：不挡
    # 账本归位，如实点名
    now = {s: _service_state(s) for s in FW_NV_SERVICES}
    still_stopped = [s for s in pending if now[s] not in ("", "4")]
    untouched = [s for s in stopped_nv_services(now) if s not in pending]
    if untouched:
        print(f"  另有容器服务本来就不在运行（{'、'.join(untouched)}），这次没动它们。")

    ledger: int | None = None
    chan, cur = "", ""
    try:
        chan, cur = _read_igpu_ledger()
        if chan == "ok":
            ledger = resolve_igpu_status(cur)
    except OSError as e:
        chan = f"通道异常 {e}"
    if ledger is None:
        why = (cur or "控制中心没有回报这个字段") if chan == "ok" else chan
        print(f"  X 省电账本读不到（{why}）：它可能已经翻过，没法确认也没法归位。")
    elif ledger == 0:
        if still_stopped:
            print("  X 省电账本记着开启，但这次被停的容器服务还没拉回来："
                  "这个形态下发归位命令没有实测过，不发。")
        else:
            print("  省电账本记着开启（独显却在线）：发 IGPU_ONLY_CONNECT_RB_OFF 归位…")
            status, after, ok = "", "", False
            try:
                status, _ev = gcu_mqtt_command(GCU_ECO_OFF_CMD, listen_secs=4.0,
                                               stop_keys=IGPU_STATUS_KEYS)
                if status == "ok":
                    ok, after = wait_igpu_status("IGPU_ONLY_CONNECT_RB_OFF")
            except OSError as e:
                status = f"通道异常 {e}"
            touched = True
            if ok:
                print(f"  ✓ 省电账本已归位（{after}）。")
                ledger = 1
            elif status != "ok":
                print(f"  X 归位命令发不出去（{status}）。")
            else:
                print(f"  X 账本没有翻回（当前: {after or '无回报'}）。")
    else:
        print("  省电账本没记着开启，不用动。")

    if ledger is not None and ledger != 0 and not still_stopped:
        if touched:
            print("\n✓ 控制中心留下的改动已撤回：独显在线、账本没记省电、这次被停的容器服务都在运行。")
        else:
            print("\n✓ 控制中心没留下改动，不需要撤回。")
        return True
    print("\nX 没能完全退回混合模式，见上。")
    if still_stopped or ledger == 0:
        print("  手工复原（需要管理员）：先启动停着的 NVIDIA 容器服务，"
              "再让控制中心把省电账本归位（IGPU_ONLY_CONNECT_RB_OFF）。")
    return False


def collect_gpu_holders(counters: GpuCounters, adapters_meta: list[Adapter]) \
        -> tuple[list[dict], list[dict], list[tuple[int, str, set[str]]], int]:
    """抓独显持有清单（WDDM 图形上下文 + NVAPI/NVML 驱动层两口径）。

    返回 (candidates, skipped, drv_holders, stale)：可关闭候选（用户软件）、
    系统/服务/受保护组件、驱动层模块持有者、已退出的陈旧实例数。
    eco on 清场与 reconcile 错位纠正共用同一口径。
    驱动层口径备注：传感器轮询类软件（HWiNFO 等）不创建 WDDM 图形上下文，
    上下文口径抓不到，但 GCU 判据看得到（2026-11-11 实测教训）；持续轮询类
    实测挡判据，仅加载 nvapi64 不轮询类（Steam/Everything）实测不挡。
    """
    time.sleep(0.5)  # 引擎利用率是 rate 计数器，需要真实间隔才有读数
    candidates: list[dict] = []  # 用户软件，可关闭候选
    skipped: list[dict] = []     # 系统/服务/受保护组件
    stale = 0
    for gpu in sample_once(counters, adapters_meta, include_all=False):
        for r in gpu["processes"]:
            alive, protected = classify_pid(r["pid"])
            if not alive:
                stale += 1
                continue
            if protected or proc_name(r["image"]).lower() in PROTECTED_PROCESSES \
                    or r["image"].startswith("<"):
                skipped.append(r)
            else:
                candidates.append(r)
    wddm_pids = {r["pid"] for r in candidates} | {r["pid"] for r in skipped}
    drv_holders = [(pid, name, mods) for pid, name, mods in
                   nv_module_holders(PROTECTED_PROCESSES)
                   if pid not in wddm_pids]
    return candidates, skipped, drv_holders, stale


def _gcu_wait_ready(max_secs: float = 180.0, poll_secs: float = 2.0) -> bool:
    """等 GCU 控制通道就绪（GETSTATUS 有应答）——对 GCU 启动速度零假设。

    RunOnce 在登录时跑，GCUService（系统服务）可能尚未起来：轮询到它应答
    为止；180s 上限只是防御性封顶，正常服务几秒内就绪。就绪判定要求 events
    非空——MQTT 通了但 GCU 没应答视为未就绪（broker 常驻而 GCU 后起）。
    """
    deadline = time.time() + max_secs
    rnd = 0
    while time.time() < deadline:
        status, events = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=poll_secs)
        if status == "ok" and events:
            return True
        rnd += 1
        if rnd % 5 == 1:
            print(f"  … 等待 GCU 控制通道就绪（已等 {rnd * poll_secs:.0f}s，"
                  "服务可能仍在启动）")
    return False


def _send_eco_on_command(context: str) -> bool:
    """发 IGPU_RB_ON（省电开关同款命令）并打回报。返回命令是否送达。

    判据被拒（码 1）不算送达失败——调用方后续 wait_for_mode 给最终判定。
    """
    for attempt in range(1, 3):
        status, events = gcu_mqtt_command(GCU_ECO_ON_CMD, listen_secs=8.0,
                                          stop_keys=("IGpuOnlyConnectionSwitch_Status",
                                                     "CheckDGpuStatusforIGpuOnlyOnSuccess"))
        if status != "ok":
            print(f"X GCU 控制通道不可用：{status}（{context}）")
            return False
        print(f"  ✓ 命令已送达（IGPU_ONLY_CONNECT_RB_ON，第 {attempt} 次）")
        print_gcu_events(events)
        if not gcu_rejected(events):
            break
    return True


def _is_toggle_igpu_ledger(st: DisplayModeState) -> bool:
    """账外省电态判定：直连账本挂着 TOGGLE_IGPU（直连直达落下的态）。

    该态物理上是标准省电（PnP 断开 + DXGI 消失），但两本账与官方 UI 的
    三态判定全对不上——控制台三态全灰（2026-11-20 真机实录）。
    """
    return "DGPU_DIRECT_CONNECT_TOGGLE_IGPU" in (st.gcu_direct_status or "").upper()


def _reconcile_misalign_recover() -> int:
    """错位纠正：账面省电 ON、物理独显在线（重启过渡期对齐被占用软件挡住）。

    看证据不看时间：无人持有 → GCU 对齐应能自愈，等它；有持有 → 判据必被
    挡，清场（无人值守 auto 语义：杀可关闭候选与驱动层持有者，跳过系统组件）
    后补发省电命令并验证断电。杀不净如实记录，不弹窗打扰登录。
    """
    try:
        counters = GpuCounters()
    except OSError as e:
        print(f"X 计数器打开失败，无法清场纠正：{e}")
        return 1
    try:
        try:
            adapters = enumerate_adapters()
        except OSError:
            adapters = []
        candidates, _skipped, drv_holders, stale = collect_gpu_holders(counters, adapters)
        if stale:
            print(f"（已过滤陈旧计数器实例 {stale} 个）")

        if not candidates and not drv_holders:
            print("\n独显在线但无用户软件持有——GCU 对齐应能自愈，等它完成（上限 30s）…")
            res = wait_for_mode("igpu_only", timeout_sec=30.0)
            if res.mode == "igpu_only":
                print("  ✓ GCU 已自行完成省电对齐。")
                return 0
            print("  30s 后独显仍在线，复查持有、按被挡处理…")
            candidates, _skipped, drv_holders, _stale = collect_gpu_holders(counters, adapters)

        if candidates or drv_holders:
            print(f"\n--- 清场（无人值守：图形上下文 {len(candidates)} 个 + 驱动层 {len(drv_holders)} 个）---")
            if candidates:
                print_eco_rows(candidates, f"图形上下文持有（{len(candidates)} 个）")
            for pid, name, mods in drv_holders:
                print(f"  pid {pid:<7} {name}  [{', '.join(sorted(mods))}]")
            names = sorted({proc_name(r["image"]) for r in candidates} |
                           {name for _, name, _ in drv_holders})
            for name in names:
                ok, msg = kill_by_name(name)
                tail = "" if ok else f" —— {msg[:120]}"
                print(f"  {'✓' if ok else '✗'} {name}{tail}")
            time.sleep(2.0)  # 给 WDDM 上下文销毁留时间
            # 复查拉回（守护/自启）：如实记录不重杀
            c2, _s2, drv2, _st2 = collect_gpu_holders(counters, adapters)
            if c2 or drv2:
                print("  ! 有持有者被拉回（守护/自启），如下——切换可能仍被挡：")
                for r in c2:
                    print(f"    pid {r['pid']:<7} {proc_name(r['image'])}")
                for pid, name, mods in drv2:
                    print(f"    pid {pid:<7} {name}  [{', '.join(sorted(mods))}]")

        if not _send_eco_on_command("错位纠正"):
            return 1
        print("\n--- 验证省电落位（轮询 PnP/DXGI，上限 60 秒）---")
        res = wait_for_mode("igpu_only", timeout_sec=60.0)
        if res.mode == "igpu_only":
            print("\n✓ 错位已纠正：独显断电，回到核显省电态。")
            return 0
        print("\nX 60 秒内独显未断电，错位纠正未完成（占用者可能杀不掉）。当前状态：")
        print_mode_state(res)
        print("可稍后手动跑 --eco on（交互清场）或 --status 查看当前持有。")
        return 1
    finally:
        counters.close()


def cmd_eco_reconcile() -> int:
    """省电对账与错位纠正（直连直达省电后的 RunOnce 配套，无人值守幂等）。

    官方控制台是二态选择器（独显直连/混合模式）+ 混合下的省电子开关
    （咩咩 2026-11-20 纠正的心智模型）。标准省电组合 = 直连账本 OFF +
    省电账本 RB_ON。三分流：
    ① 已在省电态：两本账各自独立补齐（RB_ON / TOGGLE_OFF 归位 IGPU 位）；
    ② 账面 ON 而独显在线（重启过渡期对齐被自启软件抢占挡住）：错位纠正
       ——等 GCU 就绪后看持有证据决定等自愈还是清场补发；
    ③ 其他状态：已切走，退出。
    对 GCU 启动速度零假设：先轮询 GETSTATUS 到应答（上限 180s）再动手。
    """
    print("=== 省电对账与错位纠正（直连直达省电后的官方控制台识别补齐）===")
    if not _gcu_wait_ready():
        print("X GCU 控制通道 180s 内未就绪（GCUService 可能被禁或异常）。")
        print("  省电开关由 GCU 执行，它不在就无人断电——请检查控制中心后台后手动 --eco on。")
        return 1
    st = read_display_mode_state()
    enrich_with_gcu_status(st)
    print_mode_state(st)

    if st.base_mode == "igpu_only":
        ledger_ok = resolve_igpu_status(st.gcu_igpu_status) == 0
        direct_off_needed = _is_toggle_igpu_ledger(st)
        if ledger_ok and not direct_off_needed:
            print("\n✓ 已在省电态且两本账对齐（省电 ON + 直连 OFF），无事可做。")
            return 0
        info = probe_gcu()

        # ① 省电账本 → ON（混合大类下的省电子开关勾上；独显已下线判据必过）
        if not ledger_ok:
            if info.igpu_only is False or "IGPU_ONLY_CONNECT_RB_ON" not in info.vocab:
                print("\nX 本机不支持省电账本命令，无法补账（能力位/词表如上）。")
                return 1
            print("\n--- 补账 ① 省电账本翻 ON（独显已下线，判据必过）---")
            if not _send_eco_on_command("账本补齐"):
                return 1
            print("\n--- 等待省电账本翻 ON（GETSTATUS 复查，5×1.8s）---")
            ok, cur = wait_igpu_status("IGPU_ONLY_CONNECT_RB_ON")
            if not ok:
                print(f"X 省电账本未翻转（当前: {cur or '无回报'}）——可重跑 --eco reconcile。")
                return 1
            print(f"  ✓ 省电账本已翻 ON（{cur}）。")

        # ② 直连账本 IGPU 位 → OFF 位（UI 的「混合模式」选中判定认的就是它）
        if direct_off_needed:
            if info.dgpu_direct is False or "DGPU_DIRECT_CONNECT_TOGGLE_OFF" not in info.vocab:
                print("\nX 本机词表不含 TOGGLE_OFF，直连账本无法归位（省电开关账已对齐）。")
                return 1
            print("\n--- 补账 ② 直连账本 IGPU 位归位 OFF（控制台混合模式恢复选中）---")
            status, events = gcu_mqtt_command(GCU_DIRECT_OFF_CMD, listen_secs=2.0)
            if status != "ok":
                print(f"X GCU 控制通道不可用：{status}——省电账已对齐，可重跑 --eco reconcile 补。")
                return 1
            print("  ✓ 命令已送达（DGPU_DIRECT_CONNECT_TOGGLE_OFF）")
            print_gcu_events(events)
            ok, cur = wait_direct_status("TOGGLE_OFF")
            if not ok:
                print(f"X 直连账本未翻转（当前: {cur or '无回报'}）——可重跑 --eco reconcile 补。")
                return 1
            print(f"  ✓ 直连账本已归位 OFF（{cur}）——两本账对齐，官方控制台恢复显示")
            print("    （混合选中 + 省电勾上；重启后过渡几十秒独显在线，GCU 起来会拉回省电，")
            print("     被自启软件抢占则由本命令的错位纠正段兜底）")
        return 0

    if st.base_mode == "hybrid" and resolve_igpu_status(st.gcu_igpu_status) == 0:
        print("\n检测到错位：省电开关记 ON 但独显在线（重启过渡期对齐被挡？）——纠正。")
        return _reconcile_misalign_recover()

    print("\n当前不在省电相关状态（可能已切换走），无账可补，退出。")
    return 0


def _eco_off_from_toggle_igpu(st: DisplayModeState) -> int:
    """账外省电态 → 混合（官方同款回程 TOGGLE_OFF）。

    官方 UI 在账外态点「混合模式」发的就是 TOGGLE_OFF（MechrevoService.
    CreateGpuSwitchPayload(1) 实录）——直连账本从 IGPU 位翻回 OFF 位；
    省电开关通道（IGPU_RB_OFF）对这本没参与的账不保证有效。若此前补过账
    （省电账本 RB_ON），翻回后补发 IGPU_RB_OFF 把它归位，UI 三态全正常。
    TOGGLE 族属 MUX 命令，独显重新上线可能重启才兑现——如实验证、不猜。
    """
    info, rc = _direct_capability_gate("DGPU_DIRECT_CONNECT_TOGGLE_OFF")
    if info is None:
        return rc

    print("\n--- 发送切换命令（TOGGLE_OFF，与控制中心点混合模式同路线）---")
    status, events = gcu_mqtt_command(GCU_DIRECT_OFF_CMD, listen_secs=2.0)
    if status != "ok":
        print(f"X GCU 控制通道不可用：{status}")
        print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
        return 1
    print("  ✓ 命令已送达（DGPU_DIRECT_CONNECT_TOGGLE_OFF）")
    print_gcu_events(events)

    print("\n--- 等待 GCU 确认（GETSTATUS 复查直连账本翻转，7×1.8s）---")
    ok, cur = wait_direct_status("TOGGLE_OFF")
    if not ok:
        print(f"\nX GCU 未确认指令（当前直连账本: {cur or '无回报'}）。")
        print("  仍在账外省电态；可重试 --hybrid，或 --status 查看当前账本。")
        return 1
    print(f"  ✓ GCU 已确认（直连账本 = {cur}）。")

    # 补过账的（省电账本 RB_ON）：顺手归位，官方 UI 三态全清
    if resolve_igpu_status(st.gcu_igpu_status) == 0:
        print("\n--- 省电账本归位（此前补过账，补发 IGPU_RB_OFF）---")
        status2, ev2 = gcu_mqtt_command(GCU_ECO_OFF_CMD, listen_secs=4.0,
                                        stop_keys=IGPU_STATUS_KEYS)
        if status2 == "ok":
            print("  ✓ 归位命令已送达（IGPU_ONLY_CONNECT_RB_OFF）")
        else:
            print(f"  ! 归位命令发送失败（{status2}）——不影响回混合，账本可稍后对齐。")

    print("\n--- 验证独显重新上线（PnP/DXGI，上限 60 秒；MUX 族命令可能重启才兑现）---")
    res = wait_for_mode("hybrid", timeout_sec=60.0)
    if res.mode == "hybrid":
        print("\n✓ 已切回混合模式（独显在线，两本账归位）：")
        print_mode_state(res)
        return 0
    print("\n! 60 秒内独显未重新上线——TOGGLE_OFF 已获 GCU 确认，独显上线需重启兑现"
          "（40 系机型常态，非失败）。当前状态：")
    print_mode_state(res)
    return eco_restore_restart_choice()


def cmd_eco_off(adapters_meta: list[Adapter]) -> int:
    """切回混合模式：确认省电态 → 发送 GCU 同款 MQTT 命令 → 凭证验证。

    不杀进程、不动 PnP，无需提权。
    """
    st = read_display_mode_state()
    enrich_with_gcu_status(st)  # 账外态判定需要直连账本（GCU 意图回报）
    print("=== 显示模式切换：核显省电 → 混合模式 ===")
    print_mode_state(st)
    if st.mode == "hybrid":
        print("\n已在混合模式（独显在线），无需切换。")
        return 0
    if st.mode != "igpu_only":
        print(f"\n当前模式不是核显省电态（{MODE_LABELS.get(st.mode, st.mode)}），"
              "本命令只负责省电态 → 混合。")
        return 1
    # 账外省电态（直连直达落下的）：官方同款 TOGGLE_OFF 回程，不走省电开关通道
    if _is_toggle_igpu_ledger(st):
        print("\n检测到账外省电态（直连直达落下，官方控制台三态不识别的态）。")
        return _eco_off_from_toggle_igpu(st)

    # 能力前置（通用化改造方案 §三 E「与 eco 的关系」）：行为不变，仅头部插入
    info = probe_gcu()
    if info.igpu_only is False:
        print(f"\nX 本机不支持核显省电（能力位来源: {info.igpu_source}）。")
        return 1
    if "IGPU_ONLY_CONNECT_RB_OFF" not in info.vocab:
        print(f"\nX rejected: action not in dGPU generation {info.generation} vocabulary")
        print(f"  本机词表不含 IGPU_ONLY_CONNECT_RB_OFF"
              f"（{GEN_LABELS.get(info.generation, info.generation)}）。")
        return 1

    print("\n--- 发送切换命令（GCU 控制通道，与控制中心点击同路线）---")
    status, events = gcu_mqtt_command(
        GCU_ECO_OFF_CMD, listen_secs=8.0,
        stop_keys=("IGpuOnlyConnectionSwitch_Status", "CheckDGpuStatusforIGpuOnlyOnSuccess"))
    if status != "ok":
        print(f"X GCU 控制通道不可用：{status}")
        print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
        return 1
    print("  ✓ 命令已送达（IGPU_ONLY_CONNECT_RB_OFF）")
    print_gcu_events(events)
    print("\n--- 验证切换（轮询 PnP problem code / DXGI / IGPUonly，上限 100 秒）---")
    res = wait_for_mode("hybrid", timeout_sec=100.0)
    if res.mode == "hybrid":
        print("\n✓ 已切回混合模式（独显重新在线）：")
        print_mode_state(res)
        return 0
    print("\n! 100 秒内独显未重新上线。当前状态：")
    print_mode_state(res)
    # 分流凭据：省电账本已翻 OFF = 命令已交接、独显上线重启兑现（Gen40 无热切换
    # 词汇机型常态）→ 待重启二选；账本仍 ON = GCU 没接账，才是真失败
    st2, ev2 = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=4.0)
    ledger: int | None = None
    if st2 == "ok":
        print_gcu_events(ev2)
        ledger = resolve_igpu_status(
            str(first_field(merge_gcu_events(ev2), *IGPU_STATUS_KEYS) or ""))
    if ledger == 1:
        return eco_restore_restart_choice()
    if ledger == 0:
        print("X 省电账本仍为 ON——GCU 未接受切换指令，这是真失败非待重启。")
        print("  可稍后重试，或用 --status 随时查看当前模式。")
        return 1
    print("X 省电账本无回报，无法判定指令是否被接受（如实按失败处理）。")
    print("  可稍后重试，或用 --status 随时查看当前模式。")
    return 1


# currentSaveingMode 枚举（E6：40 系 GCService5/GPUPORWERSAVING.cs）：
# 0=ENABLE / 1=DISABLE / 2=AUTO；回报在 GPUDevice/Status topic（E9 已订阅）
_LITE_MODE_LABELS = {0: "0=ENABLE（省电开）", 1: "1=DISABLE（省电关）", 2: "2=AUTO（自动）"}


def cmd_eco_lite(on: bool) -> int:
    """官方运行时省电（lite）：GPU_POWERSAVEINGMODE toggle（E4）。

    发令无值字段（toggle 语义，服务端按 currentSaveingMode 翻转）。
    确认三凭证：GPUDevice/Status 回报 currentSaveingMode 翻转（E6：0=ENABLE
    1=DISABLE）＋ 本地 nvidia_pnp_states 出现 disabled（E10，PnP 禁卡副作用）
    ＋ currentHZ 回报变化（240⇄60 联动）。回报事件由 gcu_mqtt_command 现有
    订阅收（E9，订阅列表已含 GPUDevice/Status）。
    on=False 即再发一次 toggle（对称恢复，E7 官方成对语义）。
    """
    target = 0 if on else 1
    print(f"=== 官方运行时省电（lite）：GPU_POWERSAVEINGMODE toggle → {'开省电' if on else '关省电'} ===")
    print("运行时省电 = 断显示输出 + 降刷新率 + 设备软禁用，非整卡断电"
          "（与三模机型的 EC 级断电不是一个体验）。")
    print("占用进程不影响 PnP 软禁用，无需清场；被禁前仍占用的软件会在启用后恢复占用。")

    # 发令 → 等 currentSaveingMode 翻转；超时 3 轮重发（对齐官方 UI 盲重发习惯）
    cur: int | None = None
    for attempt in range(1, 4):
        status, events = gcu_mqtt_command(GCU_ECO_LITE_CMD, listen_secs=8.0,
                                          stop_keys=("currentSaveingMode",))
        if status != "ok":
            print(f"X GCU 控制通道不可用：{status}")
            print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
            return 1
        print(f"  ✓ 命令已送达（GPU_POWERSAVEINGMODE，第 {attempt} 次）")
        print_gcu_events(events)
        v = first_field(merge_gcu_events(events), "currentSaveingMode")
        if v is not None:
            try:
                cur = int(str(v).strip())
            except ValueError:
                cur = None
        if cur == target:
            break
        if attempt < 3:
            print(f"  ! currentSaveingMode 未翻到目标值"
                  f"（当前: {_LITE_MODE_LABELS.get(cur, cur) if cur is not None else '无回报'}），重发一次…")
            time.sleep(2.0)

    if cur == target:
        print(f"\n  ✓ GCU 账本确认：currentSaveingMode = {_LITE_MODE_LABELS[target]}")
    elif cur is not None:
        print(f"\nX 三次命令后 currentSaveingMode = {_LITE_MODE_LABELS.get(cur, cur)}"
            f"（目标 {_LITE_MODE_LABELS[target]}），账本未达预期。")
        print("  toggle 语义按当前值翻转；若当前值在意料外，先到控制中心 UI 核对省电模式设置。")
        return 1
    else:
        print("\nX 未收到 currentSaveingMode 回报（GPUDevice/Status 在收听窗口内无数据）。")
        print("  命令已送达但状态不可证；用控制中心 UI 或 --status 人工核对。")
        return 1

    # 本地凭证轮询：on 后 PnP 软禁用（mode=pnp_disabled）、off 后回在线（hybrid）。
    # 与回报双确认；只报事实不夸大——PnP 禁用 ≠ EC 断电。
    target_mode = "pnp_disabled" if on else "hybrid"
    print(f"\n--- 验证切换（轮询 PnP / DXGI 本地凭证，上限 60 秒）---")
    res = wait_for_mode(target_mode, timeout_sec=60.0)
    if res.mode == target_mode:
        print(f"\n✓ 运行时省电（lite）已{'开启' if on else '关闭、恢复混合'}："
              "GCU 账本回报 + 本地 PnP 双凭证确认。")
        print_mode_state(res)
        return 0
    print(f"\nX 60 秒内本地凭证未达预期（账本回报 currentSaveingMode = "
          f"{_LITE_MODE_LABELS[target]}）。当前状态：")
    print_mode_state(res)
    if on:
        print("PnP 软禁用可能滞后于账本回报（或该机型 lite 不做设备禁用，仅断输出）；")
        print("以控制中心 UI 显示与 --status 实况为准。")
    else:
        print("设备重新上线可能滞后；稍后用 --status 复查。")
    return 1


# ---------------------------------------------------------------------------
# 独显直连切换编排（--direct，方案 §三 E）：MUX 切换重启生效 + 待重启态
# ---------------------------------------------------------------------------

def wait_direct_status(token: str, rounds: int = 7,
                       round_secs: float = 1.8) -> tuple[bool, str]:
    """GETSTATUS 复查直连状态字段翻转（7×1.8s 超时上限与 L-Mechrevo 同款）。

    token 为期望出现的状态子串（TOGGLE_ON / TOGGLE_OFF）；
    stop_keys 节流与 eco 同款——状态字段一到就返回，不等满 listen 窗口。
    """
    cur = ""
    for i in range(rounds):
        status, events = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=round_secs,
                                          stop_keys=DIRECT_STATUS_KEYS)
        if status != "ok":
            return False, f"GCU 控制通道不可用：{status}"
        cur = str(first_field(merge_gcu_events(events), *DIRECT_STATUS_KEYS) or "")
        if token in cur.upper():
            return True, cur
        print(f"  … 等待 GCU 确认（第 {i + 1}/{rounds} 轮，当前直连状态: {cur or '无回报'}）")
    return False, cur


def wait_igpu_status(token: str, rounds: int = 5,
                     round_secs: float = 1.8) -> tuple[bool, str]:
    """GETSTATUS 复查省电账本字段翻转（与 wait_direct_status 同构，轮数减配）。"""
    cur = ""
    for i in range(rounds):
        status, events = gcu_mqtt_command(GCU_GETSTATUS_CMD, listen_secs=round_secs,
                                          stop_keys=IGPU_STATUS_KEYS)
        if status != "ok":
            return False, f"GCU 控制通道不可用：{status}"
        cur = str(first_field(merge_gcu_events(events), *IGPU_STATUS_KEYS) or "")
        if token in cur.upper():
            return True, cur
        print(f"  … 等待账本翻转（第 {i + 1}/{rounds} 轮，当前省电账本: {cur or '无回报'}）")
    return False, cur


# --- RunOnce 补账登记（账外省电态对账，见 cmd_eco_reconcile） ---
RUNONCE_KEY = (r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
RECONCILE_RUNONCE_NAME = "GpuModeSwitcherEcoReconcile"


def _reconcile_command_line() -> str:
    """RunOnce 里要执行的一条命令（exe 用自身；源码用 pythonw 静默跑脚本）。"""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --eco reconcile'
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    runner = pyw if os.path.exists(pyw) else sys.executable
    return f'"{runner}" "{os.path.abspath(__file__)}" --eco reconcile'


def runonce_set_reconcile() -> bool:
    """登记 RunOnce：重启登录后自动跑一次补账（Windows 执行后自删条目）。"""
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0,
                                winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, RECONCILE_RUNONCE_NAME, 0, winreg.REG_SZ,
                              _reconcile_command_line())
        return True
    except OSError as e:
        print(f"! RunOnce 登记失败（{e}）：重启后请手动跑 --eco reconcile 对账。")
        return False


def runonce_clear_reconcile() -> None:
    """取消切换时清掉补账登记（重启后不再自动对账）。"""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, RECONCILE_RUNONCE_NAME)
    except FileNotFoundError:
        pass
    except OSError as e:
        print(f"! RunOnce 清理失败（{e}）——重启后补账仍会自动跑一次，无妨（幂等）。")


def restart_countdown(effect: str, seconds: int = 5) -> bool:
    """RESTART 发送前的 5 秒可取消倒计时二次确认（CLI Ctrl+C 可中断）。

    effect 描述重启后的切换效果（「仍会切换为独显直连」/「仍会回到混合模式」）。
    """
    print(f"  {seconds} 秒后发送重启命令（Ctrl+C 取消）…")
    try:
        for i in range(seconds, 0, -1):
            print(f"  {i} …", flush=True)
            time.sleep(1.0)
        return True
    except KeyboardInterrupt:
        print(f"  已取消发送重启命令（保持待重启态，重启后{effect}）。")
        return False


def direct_restart_choice() -> str:
    """重启三选（方案 §三 E 步骤 5）：

    [1] 立即重启 = 发 DGPU_DIRECT_CONNECT_RESTART，GCU 自己执行 shutdown /r /t 0
        （发之前 5 秒可取消倒计时二次确认）
    [2] 稍后自行重启 = 保持待重启态，--status 显示 direct_pending
    [回车] 取消切换 = 发反向 TOGGLE 撤回意图（控制中心「再点一下开关」同款），
        GCU 确认翻回后恢复原模式，无需重启——取消必须真能取消动作
    """
    return ask("[1] 立即重启（5 秒可取消倒计时后由 GCU 执行重启）"
               "  [2] 稍后自行重启（保持待重启态）"
               "  [回车/其他] 取消切换（撤回指令恢复原模式，无需重启）")


def _direct_cancel_revert(revert_cmd: str, action_name: str, token: str,
                          back_desc: str, retry_hint: str) -> int:
    """三选「取消切换」= 撤回指令：发反向 TOGGLE 并等 GCU 确认翻回。

    与控制中心「再点一下开关」同款；撤回后意图与运行态一致，无需重启。
    撤回失败如实报错并停在待重启态（可按 retry_hint 重试撤回）。
    """
    print("\n--- 取消切换（发送撤回指令，与控制中心再点一下开关同款）---")
    status, events = gcu_mqtt_command(revert_cmd, listen_secs=2.0)
    if status != "ok":
        print(f"X 撤回指令发送失败：{status}——切换意图仍在，重启后仍会生效。")
        print(f"  {retry_hint}，或 --status 查看当前意图。")
        return 1
    print(f"  ✓ 撤回指令已送达（{action_name}）")
    print_gcu_events(events)

    print("\n--- 等待 GCU 确认撤回（GETSTATUS 复查状态翻回，7×1.8s）---")
    ok, cur = wait_direct_status(token)
    if not ok:
        print(f"X GCU 未确认撤回（当前直连状态: {cur or '无回报'}）——切换意图仍在，"
              "重启后仍会生效。")
        print(f"  {retry_hint}。")
        return 1
    print(f"  ✓ 切换已撤回（直连状态 = {cur}）——{back_desc}，无需重启。")
    return 0


def eco_restore_restart_choice() -> int:
    """省电→混合落入待重启态的重启二选（归位令已获 GCU 确认、独显上线待重启兑现）。

    2026-11-20 40 系三模真机 log 定案：Gen40 无热切换词汇，独显上线重启才兑现
    ——这不是失败，是已交接的待重启态（官方 SwitchGpuMode 同款口径）。
    不设「取消」：不重启即留在省电现状，本身就是安全侧；把账本翻回 RB_ON
    与「留在现状」等价，不做不动状态的语言艺术取消。
    """
    print("处于待重启态：重启后落混合模式（--status 显示待重启态）。")
    choice = ask("[1] 立即重启（5 秒可取消倒计时后由 GCU 执行重启）"
                 "  [2] 稍后自行重启（保持待重启态）"
                 "  [回车/其他] 同 [2]")
    if choice == "1":
        if not restart_countdown("重启后落混合模式"):
            return 0
        print("\n--- 发送重启命令（GCU 收到后自行执行 shutdown /r /t 0）---")
        rst, _ev = gcu_mqtt_command(GCU_DIRECT_RESTART_CMD, listen_secs=2.0)
        if rst != "ok":
            print(f"X 重启命令发送失败：{rst}")
            print("  机器未重启；已处于待重启态，可稍后手动重启或重跑 --hybrid。")
            return 1
        print("  ✓ 重启命令已发出，机器即将重启。")
        return 0
    print("  保持待重启态：稍后自行重启即落混合模式（--status 显示待重启态）。")
    return 0


def _direct_eco_ledger_preflight(st: DisplayModeState) -> int:
    """省电态 → 直连的账本归位前置（对齐官方 SwitchGpuMode(0→2) 思路）。

    官方省电→直连主命令直接 TOGGLE_ON、确认预算不足 1 秒、直奔重启——没有
    「先回混合」中间站。旧编排死等独显重新上线（30/50 系秒级完成；40 系
    无热切换词汇、上线要等重启），死等只会把重启三选卡死在半路
    （2026-11-20 真机 log 定案）。

    账外省电态（直连账本挂 TOGGLE_IGPU）：先 TOGGLE_OFF 翻回混合位（硬门槛，
    GCU 接受该翻转有真机实录；翻不动就不该继续）。随后一律补发 RB_OFF 归位
    省电账本（软门槛：GCU 不回报该字段的机型仅告警——直连主令的账本确认
    才是关键凭证）。归位后回 cmd_direct_on 发 TOGGLE_ON → 重启三选，
    一次重启直达直连。
    """
    if _is_toggle_igpu_ledger(st):
        print("\n当前为账外省电态（直连账本挂 TOGGLE_IGPU）——"
              "先归位直连账本，再发直连主令（一次重启直达直连）。")
        print("\n--- 归位直连账本（TOGGLE_OFF，与控制中心点混合模式同路线）---")
        status, events = gcu_mqtt_command(GCU_DIRECT_OFF_CMD, listen_secs=2.0)
        if status != "ok":
            print(f"X GCU 控制通道不可用：{status}")
            print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
            return 1
        print("  ✓ 命令已送达（DGPU_DIRECT_CONNECT_TOGGLE_OFF）")
        print_gcu_events(events)
        print("\n--- 等待 GCU 确认（GETSTATUS 复查直连账本翻转，7×1.8s）---")
        ok, cur = wait_direct_status("TOGGLE_OFF")
        if not ok:
            print(f"\nX GCU 未确认归位（当前直连账本: {cur or '无回报'}）。")
            print("  仍在账外省电态；可稍后重试，或 --status 查看当前账本。")
            return 1
        print(f"  ✓ GCU 已确认（直连账本 = {cur}）。")
    else:
        print("\n当前为核显省电态——归位省电账本后直接发直连主令"
              "（一次重启直达直连，不再等省电退出后的独显重新上线：40 系机型"
              "独显上线本就重启才兑现，官方 0→2 亦无「先回混合」中间站）。")
    print("\n--- 归位省电账本（IGPU_RB_OFF，重启后官方三态识别干净）---")
    status, ev = gcu_mqtt_command(GCU_ECO_OFF_CMD, listen_secs=8.0,
                                  stop_keys=IGPU_STATUS_KEYS)
    if status != "ok":
        print(f"X GCU 控制通道不可用：{status}")
        print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
        return 1
    print("  ✓ 命令已送达（IGPU_ONLY_CONNECT_RB_OFF）")
    ok, cur = wait_igpu_status("RB_OFF")
    if ok:
        print(f"  ✓ 省电账本已归位（{cur}）。")
    else:
        print(f"  ! 省电账本未见翻转（{cur or '无回报'}）——GCU 不回报该字段的"
              "机型无妨，直连主令的账本确认才是关键凭证。")
    return 0


def _direct_cancel_restore_eco(st: DisplayModeState) -> int:
    """省电态发起的直连被取消：撤回 TOGGLE_ON 后把省电原状补齐。

    取消必须真能取消：普通省电态补发 RB_ON 重开省电账本（MUX 本就在 OFF 位，
    账本归位即回原状）；账外省电态补发 TOGGLE_IGPU 把直连账本翻回 IGPU 位。
    补发失败如实报错——物理仍在省电态未重启，账本偏差用 --status 可查。
    """
    if _is_toggle_igpu_ledger(st):
        print("\n--- 补发账外省电原状（TOGGLE_IGPU 翻回直连账本 IGPU 位）---")
        status, _ev = gcu_mqtt_command(GCU_DIRECT_IGPU_CMD, listen_secs=2.0)
        if status != "ok":
            print(f"X 补发失败：{status}——直连账本停在 OFF 位（重启落混合），"
                  "物理仍省电未动。")
            print("  可稍后重跑 --eco 或 --status 查看账本。")
            return 1
        ok, cur = wait_direct_status("TOGGLE_IGPU")
        if not ok:
            print(f"X 直连账本未翻回 IGPU 位（当前: {cur or '无回报'}）——"
                  "重启会落混合，物理仍省电。")
            return 1
        print("  ✓ 已回到账外省电原状（直连账本 = TOGGLE_IGPU），无需重启。")
        return 0
    print("\n--- 补发省电原状（重开省电账本 RB_ON）---")
    status, _ev = gcu_mqtt_command(GCU_ECO_ON_CMD, listen_secs=2.0)
    if status != "ok":
        print(f"X 补发失败：{status}——省电账本停在 OFF（重启落混合），物理仍省电未动。")
        return 1
    ok, cur = wait_igpu_status("RB_ON")
    if not ok:
        print(f"X 省电账本未见翻回（当前: {cur or '无回报'}）——重启会落混合，"
              "物理仍省电。")
        return 1
    print("  ✓ 已回到省电原状（省电账本 = RB_ON），无需重启。")
    return 0


def _direct_capability_gate(required_action: str) -> tuple[GcuInfo | None, int]:
    """直连编排的能力/词表前置（cmd_direct_on/off 共用）。

    返回 (GcuInfo, 0) 可继续；(None, 退出码) 已打印原因应退出。
    """
    info = probe_gcu()
    if info.dgpu_direct is False:
        print(f"\nX 本机不支持独显直连（能力位来源: {info.dgpu_source}）。")
        print("  宝龙达 Uniwill 模具（蛟龙 30 系部分/WUJIE14XA/星耀/UMI）不在支持范围。")
        return None, 1
    if required_action not in info.vocab or \
            "DGPU_DIRECT_CONNECT_RESTART" not in info.vocab:
        missing = required_action if required_action not in info.vocab \
            else "DGPU_DIRECT_CONNECT_RESTART"
        print(f"\nX rejected: action not in dGPU generation {info.generation} vocabulary")
        print(f"  本机词表不含 {missing}"
              f"（{GEN_LABELS.get(info.generation, info.generation)}）——"
              "30 系等无机种不发空命令。")
        return None, 1
    if info.dgpu_direct is None:
        print("\n! 独显直连能力探测不可得（GCU 离线且注册表无能力位），继续执行但不保证 GCU 接受。")
    return info, 0


def cmd_direct_on() -> int:
    """混合/省电 → 独显直连（MUX 切换，重启生效；方案 §三 E cmd_direct_on）。

    省电态走 _direct_eco_ledger_preflight 归位账本（账外态 TOGGLE_OFF 翻回 +
    RB_OFF），随后直连主令 TOGGLE_ON → 重启三选，一次重启直达直连——对齐
    官方 SwitchGpuMode(0→2)，不再死等独显重新上线（2026-11-20 40 系真机定案：
    Gen40 无热切换词汇，独显上线重启才兑现，死等只会把三选卡死在半路）。
    """
    print("=== 独显直连切换编排（探测 → 发令 → GCU 确认 → 重启三选）===")
    info, rc = _direct_capability_gate("DGPU_DIRECT_CONNECT_TOGGLE_ON")
    if info is None:
        return rc

    st = read_display_mode_state()
    enrich_with_gcu_status(st)  # 凭证 B：直连待重启态判定需要 GCU 意图
    print_mode_state(st)
    if st.mode == "dgpu_direct":
        print("\n已在独显直连态（内屏由独显驱动），无需切换。")
        return 0
    if st.mode == "direct_pending" and st.gcu_intent == 2:
        print("\n直连指令已生效待重启：重启后即切换为独显直连"
              "（--status / GUI 徽章显示待重启态）。")
        return 0
    if st.mode in ("pnp_disabled", "unknown"):
        print(f"\n当前显示模式不干净（{MODE_LABELS.get(st.mode, st.mode)}）。")
        print("  请先恢复到干净的混合模式（--eco off，或设备管理器启用 NVIDIA 设备）再直连。")
        return 1
    if st.mode == "direct_pending":
        print("\n检测到「退出直连」的待重启指令——重发直连命令，回到直连目标。")
    if st.mode == "igpu_only":
        if _direct_eco_ledger_preflight(st) != 0:
            return 1

    print("\n--- 发送直连命令（GCU 控制通道，纯 Action 报文与控制中心同路线）---")
    status, events = gcu_mqtt_command(GCU_DIRECT_ON_CMD, listen_secs=2.0)
    if status != "ok":
        print(f"X GCU 控制通道不可用：{status}")
        print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
        return 1
    print("  ✓ 命令已送达（DGPU_DIRECT_CONNECT_TOGGLE_ON）")
    print_gcu_events(events)

    print("\n--- 等待 GCU 确认（GETSTATUS 复查直连状态翻转，7×1.8s）---")
    ok, cur = wait_direct_status("TOGGLE_ON")
    if not ok:
        print(f"\nX GCU 未确认直连指令（当前直连状态: {cur or '无回报'}）。")
        print_gcu_events(events)
        res = read_display_mode_state()
        enrich_with_gcu_status(res)
        print_mode_state(res)
        print("建议：重启是 MUX pending 卡住的实测恢复手段"
              "（L-Mechrevo 同款实录）；「GPU output route unknown」场景同理。")
        return 1
    # 免三选：确认翻转后意图与运行态已一致（如重发直连撤掉「退出直连」待重启
    # 指令后实况本就是直连），重启无增益，直接收尾。意图直接复用刚确认的 cur
    res = read_display_mode_state()
    res.gcu_direct_status = cur
    if res.mode == "dgpu_direct":
        print(f"\n✓ GCU 已确认（直连状态 = {cur}）——意图与运行态已一致"
              "（内屏已由独显驱动），无需重启。")
        return 0
    print(f"  ✓ GCU 已确认（直连状态 = {cur}）——处于待重启态，重启后内屏改由独显驱动。")

    choice = direct_restart_choice()
    if choice == "1":
        if not restart_countdown("仍会切换为独显直连"):
            return 0  # 倒计时取消：命令已发，如实停在待重启态
        print("\n--- 发送重启命令（GCU 收到后自行执行 shutdown /r /t 0）---")
        rst, _ev = gcu_mqtt_command(GCU_DIRECT_RESTART_CMD, listen_secs=2.0)
        if rst != "ok":
            print(f"X 重启命令发送失败：{rst}")
            print("  机器未重启；已处于待重启态，可稍后手动重启或重跑 --direct on。")
            return 1
        print("  ✓ 重启命令已发出，机器即将重启。")
        return 0
    if choice == "2":
        print("  保持待重启态：稍后自行重启即完成直连（--status 显示待重启态）。")
        return 0
    rc = _direct_cancel_revert(
        GCU_DIRECT_OFF_CMD, "DGPU_DIRECT_CONNECT_TOGGLE_OFF", "TOGGLE_OFF",
        "已退出直连指令，保持混合模式" if st.mode != "igpu_only" else "已退出直连指令",
        "可重跑 --direct off 撤回")
    if rc == 0 and st.mode == "igpu_only":
        # 省电态发起的直连被取消：撤回 TOGGLE_ON 只回到混合账本，还要把
        # 省电原状补齐（RB_ON / TOGGLE_IGPU），世界才和点按钮前一模一样
        rc = _direct_cancel_restore_eco(st)
    return rc


def cmd_direct_off() -> int:
    """直连 → 混合（MUX 切换，重启生效；方案 §三 E cmd_direct_off）。

    同构：TOGGLE_OFF → 确认翻转 → 重启三选。
    省去 300ms 补发序列（那是 GCU 侧收到的主状态机行为，客户端单命令即可；
    若真机嗅探发现需要补发再对齐——方案 §四 验证项 R2）。
    """
    print("=== 直连回混合切换编排（探测 → 发令 → GCU 确认 → 重启三选）===")
    info, rc = _direct_capability_gate("DGPU_DIRECT_CONNECT_TOGGLE_OFF")
    if info is None:
        return rc

    st = read_display_mode_state()
    enrich_with_gcu_status(st)
    print_mode_state(st)
    if st.mode == "hybrid":
        print("\n已在混合模式（独显在线、内屏由核显驱动），无需切换。")
        return 0
    if st.mode == "direct_pending" and st.gcu_intent == 1:
        print("\n「直连回混合」指令已生效待重启：重启后即回到混合模式。")
        return 0
    if st.mode not in ("dgpu_direct", "direct_pending"):
        print(f"\n当前不在直连态或直连待重启态（{MODE_LABELS.get(st.mode, st.mode)}），"
              "本命令只负责直连 → 混合。")
        return 1

    print("\n--- 发送切换命令（GCU 控制通道，纯 Action 报文与控制中心同路线）---")
    status, events = gcu_mqtt_command(GCU_DIRECT_OFF_CMD, listen_secs=2.0)
    if status != "ok":
        print(f"X GCU 控制通道不可用：{status}")
        print("  请确认机械革命控制中心后台（GCUBridge / GCUService）在运行后重试。")
        return 1
    print("  ✓ 命令已送达（DGPU_DIRECT_CONNECT_TOGGLE_OFF）")
    print_gcu_events(events)

    print("\n--- 等待 GCU 确认（GETSTATUS 复查直连状态翻转，7×1.8s）---")
    ok, cur = wait_direct_status("TOGGLE_OFF")
    if not ok:
        print(f"\nX GCU 未确认切换指令（当前直连状态: {cur or '无回报'}）。")
        res = read_display_mode_state()
        enrich_with_gcu_status(res)
        print_mode_state(res)
        print("建议：重启是 MUX pending 卡住的实测恢复手段（L-Mechrevo 同款实录）。")
        return 1
    # 免三选：确认翻转后意图与运行态已一致（如待重启态撤回直连指令后实况
    # 本就是混合），重启无增益，直接收尾。意图直接复用刚确认的 cur
    res = read_display_mode_state()
    res.gcu_direct_status = cur
    if res.mode == "hybrid":
        print(f"\n✓ GCU 已确认（直连状态 = {cur}）——意图与运行态已一致"
              "（混合模式，独显在线），无需重启。")
        return 0
    print(f"  ✓ GCU 已确认（直连状态 = {cur}）——处于待重启态，重启后回到混合模式。")

    choice = direct_restart_choice()
    if choice == "1":
        if not restart_countdown("仍会回到混合模式"):
            return 0
        print("\n--- 发送重启命令（GCU 收到后自行执行 shutdown /r /t 0）---")
        rst, _ev = gcu_mqtt_command(GCU_DIRECT_RESTART_CMD, listen_secs=2.0)
        if rst != "ok":
            print(f"X 重启命令发送失败：{rst}")
            print("  机器未重启；已处于待重启态，可稍后手动重启或重跑 --direct off。")
            return 1
        print("  ✓ 重启命令已发出，机器即将重启。")
        return 0
    if choice == "2":
        print("  保持待重启态：稍后自行重启即回到混合模式（--status 显示待重启态）。")
        return 0
    return _direct_cancel_revert(
        GCU_DIRECT_ON_CMD, "DGPU_DIRECT_CONNECT_TOGGLE_ON", "TOGGLE_ON",
        "保持独显直连", "可重跑 --direct on 撤回")


def cmd_hybrid() -> int:
    """统一「回混合」入口（--hybrid / GUI「混合模式」按钮）：按当前态自动路由。

    目标态式入口，与控制中心「选目标、路径自挑」同思路——两条回混合的路
    协议不同（省电态走 MQTT 让独显重新上线：30/50 系无需重启；40 系无热切换
    词汇、重启才兑现，落入待重启时给重启二选；直连态走 MUX 切换、重启生效），
    但用户只关心目的地：
    hybrid → 完整则无事可做；igpu_only → 复用 cmd_eco_off；
    dgpu_direct / direct_pending → 复用 cmd_direct_off；
    pnp_disabled / unknown → 拒绝（先恢复干净混合态再操作）。
    独显由固件通道下线时（事务标记阶段 removed）→ 复用 cmd_fw_restore：独显已被固件
    弹出，控制中心不记这个状态（账目仍是混合），那条路靠不住。
    混合模式不完整时（省电只做了一半：省电账本记着开启、或有 NVIDIA 容器服务停着，
    见 hybrid_defects）不报无事可做——撤掉那半截才叫回到混合（_revert_partial_eco_on）。
    """
    marker = fw_marker_read()
    if marker and marker.get("stage") == "removed":
        # 独显是固件通道弹出的：控制中心不记这个状态，账目仍是混合——
        # 按事务标记还原（按钮即执行，不再确认；与下面 igpu_only → cmd_eco_off 同口径）
        print("=== 回混合模式：独显由固件通道下线 → 按事务标记还原 ===")
        return cmd_fw_restore(auto_yes=True)
    st = read_display_mode_state()
    enrich_with_gcu_status(st)
    if st.mode == "igpu_only":
        print("=== 回混合模式：核显省电 → 混合（MQTT 让独显重新上线）===")
        try:
            adapters = enumerate_adapters()
        except OSError:
            adapters = []
        return cmd_eco_off(adapters)
    if st.mode in ("dgpu_direct", "direct_pending"):
        print("=== 回混合模式：直连/待重启 → 混合（MUX 切换，重启生效）===")
        return cmd_direct_off()
    print("=== 回混合模式 ===")
    if st.mode == "hybrid":
        enrich_with_nv_services(st)
        broken = hybrid_intact_reason(st)
        if not broken:
            print_mode_state(st)
            print("\n已在混合模式（独显在线、内屏由核显驱动），无需切换。")
            return 0
        print(f"独显在线、内屏由核显驱动，但混合模式不完整：{broken}。")
        print("撤掉上次切省电留下的部分。")
        ok = _revert_partial_eco_on()
        if ok:
            print_mode_state(read_display_mode_state())
        return 0 if ok else 1
    print_mode_state(st)
    print(f"\n当前显示模式不干净（{MODE_LABELS.get(st.mode, st.mode)}），无法自动路由。")
    print("  请先恢复到干净的混合模式（设备管理器启用 NVIDIA 设备）后重试。")
    return 1


# ---------------------------------------------------------------------------
# 控制台命令 / 设备节点 / 服务：救回独显与固件通道共用
# ---------------------------------------------------------------------------

def _run_console(cmd: list[str], timeout: float = 60.0) -> tuple[int, str]:
    """跑一条控制台命令，返回 (退出码, 输出文本)。

    不弹窗：GUI exe / pythonw 没有控制台可继承，裸起控制台程序会闪黑框。
    输出按系统代码页解码；超时与找不到命令都如实返回，不抛。
    """
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return -1, "命令超时"
    except OSError as e:
        return -1, str(e)
    return r.returncode, (r.stdout + r.stderr).decode("gbk", "replace").strip()


def _pnputil(*args: str) -> tuple[bool, str]:
    """pnputil 调用，返回 (退出码为 0?, 输出文本)。实例 ID 含 &，走列表参数不经 shell。"""
    rc, text = _run_console(["pnputil", *args], timeout=90)
    return rc == 0, text


def _locate_devinst(instance_id: str, phantom: bool = False) -> int | None:
    """设备节点句柄（devinst）；节点不在场时 phantom=True 仍能定位到幻影节点。"""
    cfg = _load_cfgmgr32()
    devinst = wintypes.DWORD(0)
    if cfg.CM_Locate_DevNodeW(ctypes.byref(devinst), instance_id, 1 if phantom else 0) == 0:
        return devinst.value
    return None


def parent_instance_id(instance_id: str) -> str | None:
    """父节点的实例 ID：独显 → 它所在的根端口（桥）。取不到返回 None。"""
    cfg = _load_cfgmgr32()
    cfg.CM_Get_Parent.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.ULONG]
    cfg.CM_Get_Parent.restype = wintypes.DWORD
    cfg.CM_Get_Device_IDW.argtypes = [wintypes.DWORD, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG]
    cfg.CM_Get_Device_IDW.restype = wintypes.DWORD
    devinst = _locate_devinst(instance_id)
    if devinst is None:
        devinst = _locate_devinst(instance_id, phantom=True)
    if devinst is None:
        return None
    parent = wintypes.DWORD(0)
    if cfg.CM_Get_Parent(ctypes.byref(parent), devinst, 0) != 0:
        return None
    buf = ctypes.create_unicode_buffer(512)
    if cfg.CM_Get_Device_IDW(parent.value, buf, 512, 0) != 0:
        return None
    return buf.value


def _online_dgpu() -> tuple[str, str] | None:
    """第一个在场且状态正常的 NVIDIA 显示设备 (实例 ID, 状态)；没有返回 None。"""
    for inst, state in nvidia_pnp_states():
        if state == "online":
            return inst, state
    return None


_CM_POWER_NAMES = {1: "D0", 2: "D1", 3: "D2", 4: "D3"}


def device_power_state(instance_id: str) -> str:
    """设备最近的电源状态（CM_POWER_DATA，只读、不唤醒设备）：D0 / D1 / D2 / D3。

    独显空闲时回 D3、被用到时回 D0；分不清 D3hot 与 D3cold（要看桥的电源资源）。
    读不到给空串。
    """
    cfg = _load_cfgmgr32()
    cfg.CM_Get_DevNode_Registry_PropertyW.argtypes = [
        wintypes.DWORD, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG), wintypes.ULONG]
    cfg.CM_Get_DevNode_Registry_PropertyW.restype = wintypes.DWORD
    devinst = _locate_devinst(instance_id)
    if devinst is None:
        return ""
    dtype, size = wintypes.ULONG(0), wintypes.ULONG(0)
    rc = cfg.CM_Get_DevNode_Registry_PropertyW(devinst, 31, ctypes.byref(dtype), None,
                                               ctypes.byref(size), 0)  # 31 = 电源数据
    if rc not in (0, 0x1A) or size.value < 8:
        return ""
    buf = ctypes.create_string_buffer(size.value)
    rc = cfg.CM_Get_DevNode_Registry_PropertyW(devinst, 31, ctypes.byref(dtype), buf,
                                               ctypes.byref(size), 0)
    if rc != 0:
        return ""
    return _CM_POWER_NAMES.get(struct.unpack_from("<I", buf.raw, 4)[0], "")


_SC_STATE_RE = re.compile(r"STATE\s*:\s*(\d)")


def _service_state(name: str) -> str:
    """服务状态码（sc query 的 STATE：1 停止 / 4 运行）；服务不存在给空串。"""
    _rc, text = _run_console(["sc", "query", name], timeout=15)
    m = _SC_STATE_RE.search(text)
    return m[1] if m else ""


def _set_service(name: str, running: bool) -> bool:
    """启停服务并等到目标状态（≤20s）。本来就在目标状态算成功。"""
    want = "4" if running else "1"
    if _service_state(name) == want:
        return True
    _run_console(["sc", "start" if running else "stop", name], timeout=30)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if _service_state(name) == want:
            return True
        time.sleep(1.0)
    return _service_state(name) == want


def _nvidia_smi_path() -> str:
    for p in (os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "nvidia-smi.exe"),
              r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe"):
        if os.path.isfile(p):
            return p
    return shutil.which("nvidia-smi") or ""


def smi_alive() -> bool:
    """nvidia-smi -L 退出码为 0 = 驱动在线。

    独显还在线时每次查询都会把它叫醒，所以只在设备已从总线消失后才拿它当判据。
    """
    smi = _nvidia_smi_path()
    if not smi:
        return False
    rc, _text = _run_console([smi, "-L"], timeout=20)
    return rc == 0


def _fw_running_services(snapshot: dict) -> list[str]:
    """快照里运行中的服务名单 = 这次会被停掉的那几个。还原时只恢复这份名单：
    本来就没在跑的服务（没装、或用户自己停的）不碰。"""
    return [s for s, v in snapshot.items() if v == "4"]


def _fw_restore_services(names) -> bool:
    """把停掉的服务拉回来；全部回到运行中才算成功（失败的那个如实点名）。"""
    ok = True
    for svc in names or ():
        if _set_service(svc, True):
            print(f"  ✓ 已重新启动 {svc}")
        else:
            print(f"  ✗ 启动不了 {svc}")
            ok = False
    return ok


def _sleep_with_progress(seconds: float, what: str) -> None:
    """分段睡，每 ≤10s 报一次剩余：日志里留新鲜数字，不出现长时间空白。"""
    end = time.monotonic() + seconds
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return
        print(f"  … {what}（还剩 {left:.0f}s）", flush=True)
        time.sleep(min(10.0, left))


# ---------------------------------------------------------------------------
# 固件事务标记：先写标记再做动作，中途崩溃下次按标记逐项还原
# ---------------------------------------------------------------------------
# 下线命令发出后独显就离场了，NVIDIA 容器服务还停着。发令之后进程被杀 / 蓝屏 / 断电，
# 下次得知道这是一次没做完的事务、哪些服务是这次停掉的。所以每一步动手前先把意图落盘，
# --fw restore / --fw repair 按标记逐项还原。
# 标记同时记着最后一次固件命令的时刻——见 FW_QUIET_SECONDS。

FW_MARKER_VERSION = 1
# 独显断电后的窗口期里读 EC / 固件有前科（2026-10 实测：AML 死锁约 3 分钟、
# ACPI 蓝屏 0xA5，崩溃的都是并行读，裸停用本身没崩过）。窗口内一切判据只看
# 设备节点与图形栈；满 60s 之后才允许单次读固件状态位。
FW_QUIET_SECONDS = 60.0


def fw_marker_path() -> str:
    return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                        "GpuModeSwitcher", "fw_switch.pending")


def fw_marker_read() -> dict | None:
    """读未完成事务标记；没有或已损坏返回 None。"""
    try:
        with open(fw_marker_path(), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def fw_marker_write(stage: str, **fields) -> None:
    """落盘事务标记（原子写）。stage 是当前进行到的阶段名。"""
    path = fw_marker_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    cur = fw_marker_read() or {}
    cur.update(fields)
    cur.update(stage=stage, version=FW_MARKER_VERSION,
               host=os.environ.get("COMPUTERNAME", ""),
               started_at=cur.get("started_at") or time.strftime("%Y-%m-%d %H:%M:%S"),
               updated_at=time.strftime("%Y-%m-%d %H:%M:%S"))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cur, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def fw_marker_clear() -> None:
    try:
        os.remove(fw_marker_path())
    except OSError:
        pass


def fw_quiet_remaining() -> float:
    """距断电静默窗口结束还剩几秒（0 = 不在窗口内）。跨进程：窗口记在事务标记里。"""
    marker = fw_marker_read()
    if not marker:
        return 0.0
    try:
        left = float(marker.get("quiet_until") or 0) - time.time()
    except (TypeError, ValueError):
        return 0.0
    # 写入时最多只留 FW_QUIET_SECONDS + 30 的余量；超出的是损坏 / 被改过的标记，
    # 不认（否则一个坏标记就能把固件入口永久锁死）
    return left if 0.0 < left <= FW_QUIET_SECONDS + 30 else 0.0


def fw_wait_quiet(what: str = "等静默窗口结束") -> float:
    """把断电静默窗口等满再返回（一共等了几秒；不在窗口内直接返回 0）。

    等满的判据是窗口本身（fw_quiet_remaining() 归零），不是「睡够某个秒数」：
    睡眠按单调时钟计，窗口按墙钟判，睡醒时墙钟可能还差零点几秒到点，紧接着的
    固件调用就被窗口拦下（2026-12-04 实弹：下线成功后的收尾复核栽在这里）。
    所以睡完再读一次窗口，没归零就接着等。累计等了远超窗口长度还没归零（时钟被
    往回拨之类）就不再死等，如实返回，由调用方决定怎么收尾。
    """
    waited = 0.0
    while True:
        left = fw_quiet_remaining()
        if left <= 0:
            return waited
        _sleep_with_progress(left, what)
        waited += left
        if waited > FW_QUIET_SECONDS + 30:
            return waited


# ---------------------------------------------------------------------------
# 固件通道：直调 ACPI WMI，不经控制中心
# ---------------------------------------------------------------------------
# 固件入口是 AMW0 的 WMBC（PNP0C14 WMI 设备）：先 methodId=3 选中 0x0300 命令组，
# 再 methodId=4 带 8 字节参数（byte0 = 子命令，dword@4 = 0x0300）。子命令：
#   0 = 独显重新上线   1 = 独显下线   2 = 查询（0x55 已断电 / 0xAA 在线）   3 = 是否支持（0x55 支持）
# 实例回退链 1_0 → 1_1：先走本机实测通的那个，打不开换下一个。

FW_GUID = "ABBC0F6F-8EA1-11D1-00A0-C90629100000"
FW_INSTANCES = (r"ACPI\PNP0C14\1_0", r"ACPI\PNP0C14\1_1")
FW_SA_IGPS_OFF, FW_SA_IGPS_ON, FW_SA_DGPS, FW_SA_SUPPORT = 0, 1, 2, 3
FW_TRUE, FW_FALSE = 0x55, 0xAA
FW_LAST_INSTANCE = ""      # 最近一次调通的实例（诊断展示用）
# NVIDIA 容器服务：官方切换时控制中心联动的就是前两个；后两个部分驱动版本才有
FW_NV_SERVICES = ("NVDisplay.ContainerLocalSystem", "NVContainerLocalSystem",
                  "NVDisplay.ContainerUser", "NVContainerUser")
# 退出码：语义分开，方便脚本化与排障
FW_EXIT_OK, FW_EXIT_ERROR, FW_EXIT_REFUSED, FW_EXIT_UNCONFIRMED, FW_EXIT_UNVERIFIED, FW_EXIT_ADMIN = \
    0, 1, 2, 3, 4, 5


class FirmwareQuietWindow(RuntimeError):
    """断电静默窗口内：不读固件。"""

    def __init__(self, remaining: float):
        super().__init__(f"断电静默窗口内（还剩 {remaining:.0f}s），不读固件")
        self.remaining = remaining


_wmi = None


def _load_wmi():
    """wmi.dll 惰性单例（同 _load_pdh 的模式）。"""
    global _wmi
    if _wmi is None:
        lib = ctypes.WinDLL("wmi.dll")
        lib.WmiOpenBlock.argtypes = [ctypes.c_void_p, wintypes.ULONG,
                                     ctypes.POINTER(wintypes.HANDLE)]
        lib.WmiOpenBlock.restype = ctypes.c_long
        lib.WmiExecuteMethodW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.ULONG,
                                          wintypes.ULONG, ctypes.c_void_p,
                                          ctypes.POINTER(wintypes.ULONG), ctypes.c_void_p]
        lib.WmiExecuteMethodW.restype = ctypes.c_long
        lib.WmiCloseBlock.argtypes = [wintypes.HANDLE]
        lib.WmiCloseBlock.restype = ctypes.c_long
        _wmi = lib
    return _wmi


def _guid_bytes(s: str) -> bytes:
    h = s.replace("-", "")
    return (struct.pack("<IHH", int(h[0:8], 16), int(h[8:12], 16), int(h[12:16], 16))
            + bytes.fromhex(h[16:32]))


def fw_call(sa00: int, initiate: bool = False) -> int:
    """向固件入口发一条命令，返回固件给的 1 字节结果。

    静默窗口内抛 FirmwareQuietWindow；入口打不开 / 全部实例不通抛 OSError
    （读 root\\WMI 通常要管理员）。

    initiate=True 只给「发起下线事务」的那一条命令（子命令 1）用：发令前先把窗口落盘
    是崩溃保护，这一次调用自己不受它限制。进到发令那一步的前提是前置判定已确认没有
    别人的事务标记，越过的只会是自己刚立的窗口。别的子命令带 initiate 直接拒绝：
    窗口内不能借它去读固件。
    """
    global FW_LAST_INSTANCE
    if initiate and sa00 != FW_SA_IGPS_ON:
        raise ValueError("initiate 只用于发起下线事务的那一条命令")
    left = 0.0 if initiate else fw_quiet_remaining()
    if left > 0:
        raise FirmwareQuietWindow(left)
    w = _load_wmi()
    guid = ctypes.create_string_buffer(_guid_bytes(FW_GUID), 16)
    handle = wintypes.HANDLE()
    st = w.WmiOpenBlock(ctypes.byref(guid), 0x10, ctypes.byref(handle)) & 0xFFFFFFFF
    if st != 0:
        raise OSError(f"WmiOpenBlock 失败 0x{st:08X}")
    errors: list[str] = []
    try:
        for iname in FW_INSTANCES:
            out, size = ctypes.create_string_buffer(256), wintypes.ULONG(256)
            st3 = w.WmiExecuteMethodW(handle, iname, 3, 8, struct.pack("<Q", 0x0300),
                                      ctypes.byref(size), out) & 0xFFFFFFFF
            st4 = -1
            if st3 == 0:
                payload = struct.pack("<BBBB I", sa00, 0, 0, 0, 0x0300)
                st4 = w.WmiExecuteMethodW(handle, iname, 4, 8, payload,
                                          ctypes.byref(size), out) & 0xFFFFFFFF
            if st3 == 0 and st4 == 0 and size.value >= 1:
                FW_LAST_INSTANCE = iname
                return out.raw[0]
            errors.append(f"{iname}: methodId3=0x{st3:08X} methodId4=0x{st4:08X} out={size.value}B")
    finally:
        w.WmiCloseBlock(handle)
    raise OSError("; ".join(errors))


def fw_preflight() -> dict:
    """把「能不能把独显下线」的判据一次读全（只读）。体检 / 空跑 / 实跑共用。"""
    info: dict = {"admin": is_admin(), "support": None, "support_err": "",
                  "state": None, "state_err": ""}
    for key, sa in (("support", FW_SA_SUPPORT), ("state", FW_SA_DGPS)):
        try:
            info[key] = fw_call(sa)
        except (FirmwareQuietWindow, OSError) as e:
            info[key + "_err"] = str(e)
    st = read_display_mode_state()
    enrich_with_nvram(st)
    enrich_with_gcu_status(st)
    info.update(st=st, panel=st.panel, mode=st.mode)
    found = _online_dgpu()
    info["dgpu_id"], info["dgpu_state"] = found if found else ("", "")
    info["dgpu_power"] = device_power_state(info["dgpu_id"]) if info["dgpu_id"] else ""
    info["bridge_id"] = parent_instance_id(info["dgpu_id"]) if info["dgpu_id"] else ""
    info["bridge_state"] = _devnode_state(info["bridge_id"]) if info["bridge_id"] else ""
    info["marker"] = fw_marker_read()
    info["nv_services"] = enrich_with_nv_services(st)
    return info


MODE_SHORT = {"hybrid": "混合", "dgpu_direct": "独显直连", "igpu_only": "仅核显",
              "unknown": "未知取值"}   # 徽章等窄空间用的模式短名（GUI 同用）


def fw_state_text(state: int | None, dgpu_present: bool) -> str:
    """固件状态位（桥电源资源自报）结合设备实况的解读。

    状态位 = 0x55 表示桥的电源资源自报已断，但独显空闲自动断电时也是这个值
    （2026-12-03 本机实测：驱动 621.24 下独显空闲 2 秒即回 D3）——单看它分不清
    「空闲断电、可唤醒」和「已从系统下线」，必须结合设备是否在场。
    """
    if state is None:
        return "读不到"
    if state == FW_TRUE:
        return ("桥电源资源自报已断，设备也不在场——独显已下线" if not dgpu_present
                else "桥电源资源自报已断——独显空闲断电中，可被唤醒（不是已下线）")
    if state == FW_FALSE:
        return ("设备不在场但桥仍报带电——异常组合" if not dgpu_present
                else "桥电源资源带电——独显正在工作")
    return "未知取值"


def fw_decide(info: dict) -> tuple[bool, str, list[str]]:
    """前置判定 → (可执行?, 结论, 提示)。拒绝顺序从「会出事」排到「做不了」。

    实况以设备与内屏路由为准；固件状态位只作展示（见 fw_state_text）。
    """
    st: DisplayModeState = info["st"]
    no_hint: list[str] = []
    if st.mode == "igpu_only":
        return False, "独显已下线，无需再切", no_hint
    marker = info["marker"]
    if marker:
        if marker.get("stage") == "removed":
            # 走到这里说明独显此刻在场（否则上面 igpu_only 已拦）：下线事务没收尾
            return False, (f"上次固件通道的下线事务还没收尾（{marker.get('started_at')}），"
                           "独显此刻在场"), ["先用 --fw restore / --fw repair 收尾"]
        return False, (f"有未完成的固件通道事务（阶段 {marker.get('stage')}，"
                       f"{marker.get('started_at')}）"), ["先用 --fw repair 把上次的事务还原干净"]
    if st.mode == "dgpu_direct":
        return False, "内屏正由独显驱动（独显直连）：下线独显会黑屏，拒绝", ["先切到混合模式（要重启）再来"]
    if st.mode == "direct_pending":
        return False, "挂着待重启的直连切换指令：此刻下线独显，重启后会落空", ["先重启（或撤回直连指令）再来"]
    if st.panel != "integrated":
        return False, "内屏路由不可判定，不赌（万一是直连，下线独显会黑屏）", [
            "拔掉外接屏后重试"]
    if st.mode != "hybrid":
        return False, f"当前显示模式不干净（{MODE_LABELS.get(st.mode, st.mode)}）", [
            "先恢复到干净的混合模式再来"]
    if info["support_err"]:
        return False, f"读不到命令组应答：{info['support_err']}", (
            [] if info["admin"] else ["读固件入口需要管理员：以管理员身份运行"])
    if info["support"] != FW_TRUE:
        return False, (f"命令组应答不是预期的 0x55（读到 0x{info['support']:02X}）："
                       "固件入口不是已知形态，不往下走"), no_hint
    if not info["dgpu_id"]:
        return False, "找不到在线的 NVIDIA 显示设备", no_hint
    if info["bridge_id"] and info["bridge_state"] not in ("online",):
        return False, f"独显所在的根端口状态异常（{STATE_LABELS.get(info['bridge_state'], info['bridge_state'])}）", no_hint
    if st.persistent == "dgpu_direct":
        return False, "持久设置是独显直连：此刻的混合是临时态，重启后会回到直连", [
            "先在控制中心切到混合模式并重启"]
    if st.persistent == "igpu_only":
        return False, "持久设置已是仅核显：重启后本机就是核显模式，无需运行时切换", no_hint
    basis = ["内屏路由=核显（显示路径实测）"]
    if st.persistent:
        basis.append(f"持久设置={MODE_SHORT.get(st.persistent, st.persistent)}"
                     f"（UEFI 变量{'实测' if st.persistent_verified else '，该取值未经真机验证'}）")
    else:
        basis.append("持久设置=读不到，仅以内屏路由为准")
    if info["state"] is not None:
        basis.append(f"固件状态位=0x{info['state']:02X}")
    return True, "依据：" + "；".join(basis), no_hint


def _fw_print_common(info: dict) -> None:
    """判据部分（体检 / 空跑 / 实跑共用）。"""
    st: DisplayModeState = info["st"]
    print(f"权限        : {'管理员' if info['admin'] else '非管理员（固件与设备操作都需要管理员）'}")
    print(f"固件入口    : {FW_LAST_INSTANCE + '（可用）' if FW_LAST_INSTANCE else '无可用实例'}")
    v = info["support"]
    if v is None:
        print(f"命令组应答  : 读不到（{info['support_err']}）")
    else:
        # 固件对这条查询恒回 0x55（AML 无条件返回）：只证明入口活着，不证明支持断电
        print(f"命令组应答  : 0x{v:02X}（入口活着；固件对这条查询恒回 0x55，不代表支持断电）")
    v = info["state"]
    if v is None:
        print(f"固件状态位  : 读不到（{info['state_err']}）")
    else:
        print(f"固件状态位  : 0x{v:02X} —— {fw_state_text(v, bool(info['dgpu_id']))}")
    panel_label = {"discrete": "独显", "integrated": "核显"}.get(st.panel, "不可判定")
    print(f"内屏路由    : {panel_label}")
    print(f"当前模式    : {MODE_LABELS.get(st.mode, st.mode)}")
    print(f"独显电源状态: {info.get('dgpu_power') or '读不到'}（只读查询，不唤醒）")
    print(f"持久设置    : {st.persistent_text}")
    if st.persistent_hint:
        print(f"              注意：{st.persistent_hint}")
    if st.gcu_direct_status or st.gcu_igpu_status:
        print(f"控制中心账目: 直连={st.gcu_direct_status or '—'}  核显省电={st.gcu_igpu_status or '—'}")
    for label, id_key, state_key in (("独显   ", "dgpu_id", "dgpu_state"),
                                     ("根端口 ", "bridge_id", "bridge_state")):
        iid, state = info[id_key], info[state_key]
        if not iid:
            print(f"{label}     : 未找到")
        else:
            print(f"{label}     : {iid}")
            print(f"              状态 {STATE_LABELS.get(state, state)}")
    print(f"NVIDIA 服务 : {nv_services_text(info['nv_services'])}")
    marker = info["marker"]
    if not marker:
        print("事务标记    : 无")
    elif marker.get("stage") == "removed":
        print(f"事务标记    : 独显已由固件通道下线（{marker.get('started_at')}）"
              "——用 --fw restore 恢复")
    else:
        print(f"事务标记    : 有未完成事务（阶段 {marker.get('stage')}，"
              f"{marker.get('started_at')}）——用 --fw repair 还原")


def print_fw_probe(counters: GpuCounters | None, adapters_meta: list[Adapter] | None,
                   full: bool) -> int:
    """--fw status（判据）/ --fw probe（再加驱动与占用）。只读，不做任何写入。"""
    print(f"=== 固件通道 · {'只读体检' if full else '状态'}（不做任何写入）===")
    info = fw_preflight()
    _fw_print_common(info)
    own = counters is None
    if own:
        try:
            counters = GpuCounters()
        except OSError as e:
            print(f"X 计数器打开失败，占用清点跳过：{e}")
            counters = None
    try:
        if adapters_meta is None:
            try:
                adapters_meta = enumerate_adapters()
            except OSError:
                adapters_meta = []
        if full:
            print(f"nvidia-smi  : {'可用（驱动在线）' if smi_alive() else '失联 / 未找到'}"
                  "（此查询会把独显短暂唤醒）")
        if counters is not None:
            candidates, _skipped, drv_holders, stale = collect_gpu_holders(counters, adapters_meta)
            if stale:
                print(f"（已过滤陈旧计数器实例 {stale} 个：进程已退出）")
            names = sorted({proc_name(r["image"]) for r in candidates}
                           | {name for _pid, name, _mods in drv_holders})
            print(f"独显占用    : 用户软件 {len(names)} 个"
                  f"（图形上下文 {len(candidates)} + 驱动层 {len(drv_holders)}）"
                  + ("" if names else "——清场无事可做"))
            for n in names:
                print(f"              {n}")
    finally:
        if own and counters is not None:
            counters.close()
    ok, verdict, hints = fw_decide(info)
    print(f"可执行性    : {'可以' if ok else '不可'} —— {verdict}")
    for h in hints:
        print(f"              提示：{h}")
    return FW_EXIT_OK


def _fw_clean(counters: GpuCounters, adapters_meta: list[Adapter]) -> list[str]:
    """结束占用独显的用户软件（图形上下文持有者 + 驱动层持有者），系统组件不动。

    返回清场后仍在场的用户软件名单（空 = 清干净）。守护 / 自启拉回的软件会出现在
    名单里——腾不空就由调用方中止，不硬着头皮往下走。
    """
    candidates, skipped, drv_holders, _stale = collect_gpu_holders(counters, adapters_meta)
    if candidates:
        print_eco_rows(candidates, f"图形上下文持有（{len(candidates)} 个，结束）")
    if drv_holders:
        print(f"驱动层持有（{len(drv_holders)} 个，结束）：")
        for pid, name, mods in drv_holders:
            print(f"  pid {pid:<7} {name}  [{', '.join(sorted(mods))}]")
    if skipped:
        print_eco_rows(skipped, f"系统/服务组件（{len(skipped)} 个，不动）")
    names = sorted({proc_name(r["image"]) for r in candidates}
                   | {name for _pid, name, _mods in drv_holders})
    if not names:
        print("  独显无用户软件持有，无需结束。")
        return []
    print(f"\n--- 结束占用（taskkill /F /T /IM，共 {len(names)} 个进程名）---")
    for name in names:
        ok, msg = kill_by_name(name)
        print(f"  {'✓' if ok else '✗'} {name}" + ("" if ok else f" —— {msg[:120]}"))
    time.sleep(2.0)  # 给图形上下文销毁、计数器实例消失留时间
    c2, _s2, drv2, _st2 = collect_gpu_holders(counters, adapters_meta)
    return sorted({proc_name(r["image"]) for r in c2} | {name for _pid, name, _m in drv2})


# IGPS 的返回值就是固件里的 IGPU 变量（AML 实录）：下线时弹出成功回 1、等到超时回 2、
# 桥仍带电时走「仍带电」分支回 0xAA（那一次没有走弹出流程，只让根端口进了一次 D3）；
# 上线时带电回 0xAA、断电态回 0。
_FW_IGPS_RET = {0x55: "固件报已断电", 0xAA: "固件走了「仍带电」分支：没有走弹出流程",
                1: "下线流程走完（设备已弹出）", 2: "下线流程等到超时（弹出未获系统确认）",
                0: "固件报已上线"}


def _fw_wait_gone(timeout_sec: float) -> tuple[bool, str]:
    """等独显离场：设备节点从总线消失 + 图形栈枚举不到 + nvidia-smi 失联。

    「停用但仍在总线」不算离场。先只看设备节点（注册表 + 配置管理器，碰不到设备
    电源）；节点没断之前不碰图形栈、不调 nvidia-smi——这类查询会把独显叫醒，
    把断电现场搅乱。节点断了之后才拿后两项收尾。全程不读 EC / 固件。
    """
    print(f"  （静默窗口 {FW_QUIET_SECONDS:.0f}s 内只看设备与图形栈，不读 EC / 固件）")
    deadline = time.monotonic() + timeout_sec
    while True:
        states = nvidia_pnp_states()
        pnp_gone = bool(states) and all(s in ("disconnected", "absent") for _i, s in states)
        dxgi_gone = smi_gone = False
        if pnp_gone:
            try:
                dxgi_gone = not [a for a in enumerate_adapters()
                                 if a.vendor_id == VENDOR_NVIDIA and not a.software]
            except OSError:
                dxgi_gone = False
            smi_gone = not smi_alive()
            if dxgi_gone and smi_gone:
                return True, "设备已从总线消失 + 图形栈不可见 + nvidia-smi 失联"
        if time.monotonic() >= deadline:
            shown = "/".join(sorted({STATE_LABELS.get(s, s).split("（")[0] for _i, s in states})) or "无节点"
            if not pnp_gone:
                return False, f"设备={shown}（仍在总线）；图形栈与 nvidia-smi 未测（设备在场时不碰，免得把它叫醒）"
            return False, (f"设备={shown}；图形栈={'不可见' if dxgi_gone else '可见'}；"
                           f"nvidia-smi={'失联' if smi_gone else '在线'}")
        print(f"  … 等待独显离场（还剩 {deadline - time.monotonic():.0f}s）", flush=True)
        time.sleep(2.0)


def cmd_fw_remove(dry_run: bool = False, auto_yes: bool = False,
                  timeout_sec: float = 120.0, verify_recheck: bool = True,
                  counters: GpuCounters | None = None,
                  adapters_meta: list[Adapter] | None = None) -> int:
    """固件通道 · 独显下线：清场 → 停 NVIDIA 服务 → 等空闲断电 → 固件下线命令。

    入口有三个：--fw remove；核显省电编排改道（控制中心不可用，或设置里勾了
    固件直调，见 eco_route）；界面上点「核显省电」落到上面那条。
    全程不停用设备。2026-12-04 实弹：停用独显、再停用根端口之后固件仍判桥带电，
    下线命令不走弹出流程，设备只是从系统里消失，电没断。下线命令只在桥电源资源
    已断时才弹出设备，所以先等独显自己回落到空闲断电。
    验证不过不自动恢复（现场保留，事务标记留着给 --fw restore / --fw repair）。
    """
    print("=== 固件通道 · 独显下线 ===")
    if dry_run:
        print("空跑：只打印判定与计划，不发命令、不动设备")
    info = fw_preflight()
    _fw_print_common(info)
    ok, verdict, hints = fw_decide(info)
    print(f"可执行性    : {'可以' if ok else '不可'} —— {verdict}")
    for h in hints:
        print(f"              提示：{h}")
    if not ok:
        if not dry_run:
            return FW_EXIT_REFUSED
        print("（判定未通过：实跑会在这里拒绝，下面只是预览计划）")

    own = counters is None
    if own:
        try:
            counters = GpuCounters()
        except OSError as e:
            print(f"\nX 计数器打开失败，无法清场：{e}")
            return FW_EXIT_ERROR
    try:
        if adapters_meta is None:
            try:
                adapters_meta = enumerate_adapters()
            except OSError:
                adapters_meta = []
        if dry_run:
            candidates, skipped, drv_holders, _stale = collect_gpu_holders(counters, adapters_meta)
            print("\n--- 将被结束的占用软件 ---")
            print_eco_rows(candidates, f"图形上下文持有（{len(candidates)} 个）")
            for pid, name, mods in drv_holders:
                print(f"  pid {pid:<7} {name}  [{', '.join(sorted(mods))}]")
            print_eco_rows(skipped, f"系统/服务组件（{len(skipped)} 个，不动）")
            print("\n--- 将被停止的 NVIDIA 服务 ---")
            for svc, v in info["nv_services"].items():
                if v == "4":
                    print(f"  {svc}")
            print("\n计划步骤：")
            print("  1) 结束以上占用软件，复查至零持有")
            print("  2) 停止以上 NVIDIA 服务")
            print("  3) 等独显回落到空闲断电（固件状态位翻 0x55，≤30s）")
            print("  4) 固件命令：独显下线")
            print(f"  5) 验证（≤{timeout_sec:g}s）：设备从总线消失 + 图形栈不可见 + "
                  "nvidia-smi 失联；不过不自动恢复")
            print("\n未做任何写入。")
            return FW_EXIT_OK

        if not auto_yes:
            choice = ask("\n确认执行「独显下线」？\n"
                         "  会结束占用独显的软件、停止 NVIDIA 容器服务，然后让独显从总线消失。\n"
                         "  控制中心不记这个状态，它仍显示混合模式；重启后回到混合模式。\n"
                         "  独显 30 秒内闲不下来会中止并还原；验证不过不自动恢复。\n"
                         "  [1] 继续  [回车/其他] 取消")
            if choice != "1":
                print("已取消，未做任何改动。")
                return FW_EXIT_UNCONFIRMED

        dgpu_id = info["dgpu_id"]
        nv_running = _fw_running_services(info["nv_services"])   # 这次会停掉的，还原只认这份名单

        def _abort_after_services(why: str, code: int = FW_EXIT_REFUSED) -> int:
            """停服务之后的任何中止：把这次停掉的服务拉回来，再看结果收尾。"""
            print(f"\n{why}")
            if _fw_restore_services(nv_running):
                fw_marker_clear()
                return code
            print("  服务没能全部恢复：事务标记保留，用 --fw repair 重试（重启也会恢复）。")
            return FW_EXIT_ERROR

        fw_marker_write("start", dgpu_id=dgpu_id, nv_running=nv_running,
                        nv_stopped=False, acpi_on=False, quiet_until=0)

        print("\n--- 清场：结束占用独显的软件 ---")
        left = _fw_clean(counters, adapters_meta)
        if left:
            print(f"\nX 清场后仍有用户软件持有独显（{', '.join(left)}）——腾不空就中止，不强来。")
            print("  这些软件多半有守护 / 自启拉回，或是某个服务的进程：请在软件内退出、"
                  "停止它的服务或先禁用自启后重试。")
            fw_marker_clear()
            return FW_EXIT_REFUSED

        print("\n--- 停止 NVIDIA 容器服务 ---")
        fw_marker_write("cleaned", nv_stopped=True)
        for svc in nv_running:
            if not _set_service(svc, False):
                print(f"  ✗ 停不了 {svc}")
                return _abort_after_services("  NVIDIA 服务停不下来，中止并还原。")
            print(f"  ✓ 已停止 {svc}")
        wait_nv_components_gone(20.0)

        # 下线命令只在桥电源资源已断时才走弹出流程；独显带电时固件走带电分支（返回
        # 0xAA），设备不会离场。清场后等独显自己回落到空闲断电。
        print("\n--- 等独显回落到空闲断电（固件状态位翻 0x55）---")
        deadline = time.monotonic() + 30
        while True:
            try:
                state = fw_call(FW_SA_DGPS)
            except OSError as e:
                state = None
                print(f"  固件状态位读不到：{e}")
            if state == FW_TRUE:
                print("  ✓ 桥电源资源已自报断电")
                break
            if time.monotonic() >= deadline:
                shown = "?" if state is None else f"0x{state:02X}"
                return _abort_after_services(
                    f"  X 30 秒内独显仍在工作（固件状态位 {shown}），中止并还原。\n"
                    "  仍有软件在用独显：核对上面的占用清点。")
            print(f"  … 独显电源状态 {device_power_state(dgpu_id) or '?'}，"
                  f"固件状态位 {'?' if state is None else f'0x{state:02X}'}"
                  f"（还剩 {deadline - time.monotonic():.0f}s）", flush=True)
            time.sleep(2.0)

        print("\n--- 固件命令：独显下线 ---")
        # 先记意图再发命令：这条命令发出去就可能开始断电，窗口从现在算起——万一发令后
        # 进程被杀，别的进程也不会在断电窗口里读固件。这一次调用自己不受窗口限制
        # （initiate=True），否则被刚立的窗口挡住，命令永远发不出去（2026-12-04 实弹）
        fw_marker_write("nv_stopped", acpi_on=True, quiet_until=time.time() + FW_QUIET_SECONDS + 30)
        try:
            ret = fw_call(FW_SA_IGPS_ON, initiate=True)
            print(f"  ✓ 已发送，固件返回 0x{ret:02X}"
                  f"（{_FW_IGPS_RET.get(ret, '未知取值')}；是否真离场以下面的设备判据为准）")
        except OSError as e:
            # 命令没送达就不算已发：还原时不必多发一条「上线」命令
            print(f"  ✗ 固件命令发送失败：{e}")
            fw_marker_write("nv_stopped", acpi_on=False, igps_error=str(e), quiet_until=0)
            return _abort_after_services("  命令没发出去：把这次停掉的服务拉回来，收尾。",
                                         FW_EXIT_ERROR)
        fw_marker_write("acpi_on", igps_return=ret,
                        quiet_until=time.time() + FW_QUIET_SECONDS)

        print(f"\n--- 验证（≤{timeout_sec:g}s）---")
        gone, detail = _fw_wait_gone(timeout_sec)
        print(f"  {detail}")
        if not gone:
            print("\nX 验证未通过 —— 不自动恢复，现场保留（事务标记留着）。")
            print("  需要恢复：--fw restore；或 --fw repair 按事务标记逐项还原。")
            print("  重启不等于还原：事务标记也不会自己消失。")
            return FW_EXIT_UNVERIFIED
        if verify_recheck:
            fw_wait_quiet()
            state = None
            if fw_quiet_remaining() > 0:
                # 设备判据已经通过，复核只是补充信息：窗口迟迟不结束就不读，不让收尾炸掉
                print("  静默窗口迟迟不结束：跳过状态位复核（设备判据已通过，结论不变）")
            else:
                try:
                    state = fw_call(FW_SA_DGPS)
                except OSError as e:
                    print(f"  固件状态位复核读不到：{e}")
            if state is not None:
                print(f"  静默后复核固件状态位：0x{state:02X}"
                      f"（{'已断电' if state == FW_TRUE else '固件仍报独显在线'}）")
                if state != FW_TRUE:
                    print("  设备已离场，但固件没有确认断电——功耗未必下降。")
        # 标记留着（阶段 removed）：--fw restore / --fw repair 靠它认出「独显是固件通道下线的」，
        # 按名单恢复服务；还原成功后才清。控制中心不记这个状态（它仍显示混合）。
        fw_marker_write("removed", acpi_on=True)
        print("\n✓ 独显已离线：设备从总线消失 + 图形栈不可见 + nvidia-smi 失联。")
        print("  回到混合：--fw restore，或界面上点「混合模式」。"
              "控制中心不记这个状态，它仍显示混合。")
        return FW_EXIT_OK
    finally:
        if own:
            counters.close()


def _fw_recover(marker: dict | None, send_firmware: bool, timeout_sec: float = 60.0) -> bool:
    """把独显拉回来：（固件上线命令）→ 扫描 → 启用不在线的独显 → 启 NVIDIA 服务 → 校验。

    send_firmware：发「独显重新上线」固件命令。独显物理离场时只有它能唤回，
    设备层操作无能为力。独显本来在线时这条命令的表现没有单独实测过（AML 里两个
    分支都有动作：桥带电让根端口进 D3，桥断电发两次总线检查），别当成没事发生。
    marker：按事务标记逐项还原；None 时启用所有不在位的 NVIDIA 显示设备。
    """
    marker = marker or {}
    if send_firmware:
        fw_wait_quiet()
        if fw_quiet_remaining() > 0:
            # 窗口迟迟不结束：不在窗口里发固件命令，也不死等——设备层恢复照做
            print("静默窗口迟迟不结束：跳过固件上线命令，只做设备层恢复")
        else:
            print("固件命令：独显重新上线")
            try:
                ret = fw_call(FW_SA_IGPS_OFF)
                print(f"  ✓ 已发送，固件返回 0x{ret:02X}（{_FW_IGPS_RET.get(ret, '未知取值')}）")
            except OSError as e:
                print(f"  ✗ 固件命令发送失败：{e}——继续尝试设备层恢复")
        time.sleep(2.0)
    _pnputil("/scan-devices")
    time.sleep(2.0)
    targets = [inst for inst, state in nvidia_pnp_states() if state != "online"]
    for inst in targets:
        ok, text = _pnputil("/enable-device", inst)
        print(f"启用独显：{inst}\n  退出码 {'0' if ok else '非 0'}：{text}")
    _pnputil("/scan-devices")
    # 服务：按标记里记的名单恢复（这次停掉的那几个）；没有名单（救回独显 / 旧标记）
    # 时谁不在运行就启谁
    recorded = marker.get("nv_running")
    pending = [svc for svc in (recorded if recorded is not None else FW_NV_SERVICES)
               if _service_state(svc) not in ("", "4")]
    _fw_restore_services(pending)
    print(f"校验（≤{timeout_sec:g}s）：设备在线 + 图形栈可见 + nvidia-smi 可用")
    deadline = time.monotonic() + timeout_sec
    while True:
        online = _online_dgpu()
        try:
            visible = bool([a for a in enumerate_adapters()
                            if a.vendor_id == VENDOR_NVIDIA and not a.software])
        except OSError:
            visible = False
        smi_ok = smi_alive() if (online and visible) else False
        if online and visible and smi_ok:
            return True
        if time.monotonic() >= deadline:
            print(f"  结果：设备{'在线' if online else '不在线'}；"
                  f"图形栈{'可见' if visible else '不可见'}；nvidia-smi {'可用' if smi_ok else '不可用'}")
            return False
        if not (online and visible):
            _pnputil("/scan-devices")
        print(f"  … 等待独显上线（还剩 {deadline - time.monotonic():.0f}s）", flush=True)
        time.sleep(2.0)


def cmd_fw_restore(auto_yes: bool = False, timeout_sec: float = 60.0) -> int:
    """--fw restore：固件通道下线后回到混合（固件上线命令 + 设备层恢复）。"""
    print("=== 固件通道 · 还原（独显重新上线）===")
    marker = fw_marker_read()
    st = read_display_mode_state()
    print_mode_state(st)
    if _online_dgpu() and not marker:
        print("\n独显在线且没有固件通道事务标记，无需还原。")
        return FW_EXIT_OK
    if not auto_yes:
        choice = ask("\n确认还原？会发固件「独显重新上线」命令并启用设备"
                     "  [1] 继续  [回车/其他] 取消")
        if choice != "1":
            print("已取消，未做任何改动。")
            return FW_EXIT_UNCONFIRMED
    ok = _fw_recover(marker, send_firmware=True, timeout_sec=timeout_sec)
    if ok:
        fw_marker_clear()
        print("\n✓ 独显已重新上线（设备在线 + 图形栈可见 + nvidia-smi 可用）。")
        return FW_EXIT_OK
    print("\nX 独显未完全回来：事务标记保留。重启是最强兜底（设备节点随枚举重建）。")
    return FW_EXIT_ERROR


def cmd_fw_repair(auto_yes: bool = False) -> int:
    """--fw repair：按事务标记把未完成的固件通道事务逐项还原（幂等）。"""
    print("=== 固件通道 · 修复（按事务标记还原）===")
    marker = fw_marker_read()
    if not marker:
        print("没有未完成的固件通道事务，无事可做。")
        return FW_EXIT_OK
    if marker.get("stage") == "removed":
        print(f"事务标记：独显已由固件通道下线，开始于 {marker.get('started_at')}，"
              f"主机 {marker.get('host')}")
    else:
        print(f"未完成事务：阶段 {marker.get('stage')}，开始于 {marker.get('started_at')}，"
              f"主机 {marker.get('host')}")
    for key, name in (("nv_stopped", "NVIDIA 服务已停"), ("acpi_on", "已发固件下线命令")):
        if marker.get(key):
            print(f"  {name}")
    if marker.get("igps_error"):
        print(f"  固件下线命令没送达：{marker['igps_error']}")
    if not auto_yes:
        choice = ask("\n确认按标记逐项还原？  [1] 继续  [回车/其他] 取消")
        if choice != "1":
            print("已取消，现场保持原样。")
            return FW_EXIT_UNCONFIRMED
    ok = _fw_recover(marker, send_firmware=bool(marker.get("acpi_on")))
    if ok:
        fw_marker_clear()
        print("\n✓ 事务已还原：独显在线。")
        return FW_EXIT_OK
    print("\nX 未完全还原：事务标记保留，可重跑 --fw repair；重启是最强兜底。")
    return FW_EXIT_ERROR


def cmd_gpu_rescue(auto_yes: bool = False, timeout_sec: float = 60.0) -> int:
    """--rescue：救回独显。不发切换命令、不动固件，只做设备层恢复。

    针对「已切回混合，但独显在设备管理器里不见 / 报错」的情况：扫描 → 启用 →
    启动 NVIDIA 服务 → 校验。
    """
    print("=== 救回独显（扫描 → 启用 → 启动驱动服务 → 校验；不发切换命令、不动固件）===")
    if fw_marker_read():
        # 固件通道的事（没做完的、或已下线待恢复的）：独显可能已被固件弹出，纯设备层
        # 救不回——改走按事务标记还原，那条路会连固件那一步一起做
        print("检测到固件通道的事务标记：改走「按事务标记还原」（会连固件那一步一起还原）。")
        return cmd_fw_repair(auto_yes=auto_yes)
    st = read_display_mode_state()
    enrich_with_gcu_status(st)
    print_mode_state(st)
    if _online_dgpu():
        print("\n独显在线，无需救回。")
        return FW_EXIT_OK
    if st.base_mode == "igpu_only" and resolve_igpu_status(st.gcu_igpu_status) == 0:
        print("\n当前是核显省电态（控制中心也记着省电开启）：独显断电是它的正常形态。")
        print("  要回混合请用 --hybrid（控制中心同款命令）。本命令只救「已切回混合但独显没回来」。")
        return FW_EXIT_ERROR
    if not auto_yes:
        choice = ask("\n确认救回独显？只做设备层恢复  [1] 继续  [回车/其他] 取消")
        if choice != "1":
            print("已取消，未做任何改动。")
            return FW_EXIT_UNCONFIRMED
    ok = _fw_recover(None, send_firmware=False, timeout_sec=timeout_sec)
    if ok:
        print("\n✓ 独显已回来（设备在线 + 图形栈可见 + nvidia-smi 可用）。")
        return FW_EXIT_OK
    print("\nX 设备层没能把独显拉回来：独显可能不在总线上（物理离场）或驱动启动失败。")
    print("  重启是最强兜底；反复出现请带上本次日志反馈。")
    return FW_EXIT_ERROR


def _run_logged(prefix: str, fn):
    """动作统一外壳：输出双写 logs/<prefix>_*.txt，跑完停窗（提权新窗口的输出靠留档）。"""
    log_path = eco_log_path(prefix)
    log = _Tee(log_path)
    sys.stdout = log
    try:
        print(f"（本次运行日志: {log_path}）")
        return fn()
    finally:
        sys.stdout = log._out
        log.close()
        if sys.stdin and sys.stdin.isatty():
            try:
                input("\n按回车关闭窗口…")
            except EOFError:
                pass


def _relaunch_elevated(params: str) -> bool:
    """UAC 提权重启自身并带上给定参数（打包后的 exe 重启 exe 自身）。"""
    if getattr(sys, "frozen", False):
        full = params
    else:
        full = f'"{os.path.abspath(__file__)}" {params}'
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, full, None, 1)
    return rc > 32


def cmd_status() -> int:
    """--status：当前显示模式与全部凭证（设备 / 内屏路由 / GCU 账本 / 持久设置 / NVIDIA 容器服务
    / 固件通道事务标记）。只读。"""
    st = read_display_mode_state()
    if enrich_with_gcu_status(st) != "ok":
        print("（GCU 意图回报不可得——离线或通道被占；以下仅本地凭证判定）")
    enrich_with_nvram(st)
    enrich_with_nv_services(st)
    print_mode_state(st)
    marker = fw_marker_read()
    if marker and marker.get("stage") == "removed":
        print(f"  事务标记: 独显已由固件通道下线（{marker.get('started_at')}）"
              "——用 --fw restore 恢复")
    elif marker:
        print(f"  事务标记: 固件通道有未完成事务，阶段 {marker.get('stage')}"
              f"（{marker.get('started_at')}）——用 --fw repair 还原")
    return 0


def main() -> int:
    # pythonw / 无控制台运行（run_eco_yes.ps1 提权无人值守）：stdio 为 None，
    # print 直接炸——兜底为丢弃流；编排输出本就由 _Tee 双写 logs/ 留档
    for _name in ("stdout", "stderr"):
        if getattr(sys, _name, None) is None:
            setattr(sys, _name, open(os.devnull, "w", encoding="utf-8"))
    ap = argparse.ArgumentParser(
        description="识别哪个进程在占用独立显卡（WDDM 性能计数器，任务管理器同款数据）")
    ap.add_argument("--list-gpus", action="store_true", help="列出所有显卡适配器后退出")
    ap.add_argument("--all", action="store_true", help="非独显适配器（核显等）也一并报告")
    ap.add_argument("--json", action="store_true", help="JSON 输出（一次性快照）")
    ap.add_argument("--watch", action="store_true", help="持续监视独显持有变化")
    ap.add_argument("--eco", nargs="*", choices=["on", "off", "lite", "reconcile"],
                    metavar="{on,off,lite,'lite off',reconcile}",
                    help="核显省电切换编排（全程自动，GCU 控制通道与控制中心同路线）："
                         "on = 检测独显占用并清场后发官方同款命令开启核显省电并验证（默认）；"
                         "off = 发命令切回混合模式并验证；"
                         "lite = 官方运行时省电（30/40 常规机型：断输出+降刷新率+设备软禁用，"
                         "非整卡断电）；lite off = 关闭运行时省电恢复混合；"
                         "无 MUX 省电档的机型 --eco 自动改走 lite；"
                         "控制中心不可用（没装 / 后台没在跑）或 settings.json 里 "
                         "firmware_first 为 true 时，混合态改走固件直道（等同 --fw remove）；"
                         "reconcile = 账外省电态补账（直连直达落下后对齐官方控制台识别，"
                         "幂等，RunOnce 无人值守自动跑）")
    ap.add_argument("--direct", nargs="?", const="on", choices=["on", "off"],
                    metavar="{on,off}",
                    help="独显直连切换（MUX 切换，重启后生效）："
                         "on = 发直连命令并确认，重启三选（默认；核显省电态自动归位省电账本，"
                         "一次重启直达直连）；"
                         "off = 直连回混合，同构编排")
    ap.add_argument("--hybrid", action="store_true",
                    help="切回混合模式（目标态入口，按当前态自动路由）："
                         "核显省电态走 MQTT 恢复混合（30/50 系无需重启；40 系可能需重启兑现，"
                         "编排会提示）；直连/待重启态走 MUX 切换（重启三选）；已混合则无事可做")
    ap.add_argument("--gcu-info", action="store_true",
                    help="打印 GCU 探测结果（代际/词表/能力位/意图回报，诊断入口）")
    ap.add_argument("--status", action="store_true",
                    help="报告当前显示模式与凭证（内屏路由 / PnP problem code / DXGI / "
                         "GCU 注册表与意图回报）")
    ap.add_argument("--interval", type=float, default=1.0, help="watch 间隔秒数（默认 1）")
    ap.add_argument("--yes", action="store_true",
                    help="eco on 清场确认自动应答 1（无人值守；会直接强杀候选进程）")
    ap.add_argument("--keep", metavar="NAMES",
                    help="eco on 清场豁免名单（逗号分隔进程名，不区分大小写）：其余候选照杀、"
                         "豁免者保留在场，用于实测豁免对象是否挡切换判据（无人值守）")
    ap.add_argument("--fw", nargs="+", choices=["probe", "status", "remove", "restore", "repair"],
                    metavar="{probe,status,remove,restore,repair}",
                    help="固件通道（实验性，真机验证进行中，出错可能蓝屏；直调固件、不经控制中心；"
                         "写操作需管理员）："
                         "probe = 只读体检（固件入口/支持位/内屏路由/持久设置/设备/占用/可执行性，"
                         "会调 nvidia-smi 把独显短暂唤醒）；"
                         "status = 判据与占用清点（不调 nvidia-smi、不唤醒独显）；"
                         "remove = 独显下线（清场→停 NVIDIA 服务→等独显空闲断电→"
                         "固件下线命令，不停用设备；配 --dry-run 空跑看计划）；"
                         "restore = 独显重新上线；repair = 按事务标记还原未完成的操作。"
                         "退出码 0 成功 / 1 出错 / 2 前置拒绝 / 3 未确认 / 4 验证未过 / 5 需要管理员")
    ap.add_argument("--fw-timeout", type=float, default=120.0,
                    help="--fw remove 的验证上限秒数（默认 120）")
    ap.add_argument("--dry-run", action="store_true",
                    help="--fw remove 空跑：只打印判定、将被结束的软件与计划步骤，不发命令不动设备")
    ap.add_argument("--rescue", action="store_true",
                    help="救回独显：已切回混合但独显在设备管理器里不见或报错时，"
                         "扫描→启用→启动 NVIDIA 服务→校验；不发切换命令、不动固件（需管理员）")
    args = ap.parse_args()
    # --eco 值归一化：nargs="*" 支持 "lite off" 双词形式，其余收敛回单值字符串
    if args.eco is not None:
        if not args.eco:
            args.eco = "on"                       # 裸 --eco 等同 --eco on
        elif args.eco == ["lite", "off"]:
            args.eco = "lite-off"
        elif len(args.eco) == 1:
            args.eco = args.eco[0]
        else:
            ap.error("参数 --eco 的形式为 on/off/lite/'lite off'/reconcile")

    if args.gcu_info:
        print_gcu_info(probe_gcu())
        return 0

    try:
        adapters_meta = enumerate_adapters()
    except OSError as e:
        print(f"DXGI 枚举失败: {e}", file=sys.stderr)
        return 1

    if args.list_gpus:
        print_list_gpus(adapters_meta)
        return 0

    if args.status:
        return cmd_status()

    if args.fw:
        action = args.fw[0]
        dry = action == "remove" and args.dry_run
        if action in ("remove", "restore", "repair") and not dry and not is_admin():
            params = f"--fw {action} --fw-timeout {args.fw_timeout:g}"
            if args.yes:
                params += " --yes"
            print("设备操作与固件命令需要管理员，提权继续…")
            if _relaunch_elevated(params):
                print("已在提权的新窗口继续，本窗口退出；完整输出见软件旁 logs/ 目录"
                      f"（{os.path.dirname(eco_log_path())}）。")
                return FW_EXIT_OK
            print("提权被取消，退出。")
            return FW_EXIT_ADMIN

        def _dispatch() -> int:
            if action == "probe":
                return print_fw_probe(None, adapters_meta, full=True)
            if action == "status":
                return print_fw_probe(None, adapters_meta, full=False)
            if action == "remove":
                return cmd_fw_remove(dry_run=dry, auto_yes=args.yes,
                                     timeout_sec=args.fw_timeout)
            if action == "repair":
                return cmd_fw_repair(auto_yes=args.yes)
            return cmd_fw_restore(auto_yes=args.yes)

        return _run_logged(f"fw_{action}" + ("_dryrun" if dry else ""), _dispatch)

    if args.rescue:
        if not is_admin():
            print("设备层恢复需要管理员，提权继续…")
            if _relaunch_elevated("--rescue" + (" --yes" if args.yes else "")):
                print("已在提权的新窗口继续，本窗口退出；完整输出见软件旁 logs/ 目录"
                      f"（{os.path.dirname(eco_log_path())}）。")
                return FW_EXIT_OK
            print("提权被取消，退出。")
            return FW_EXIT_ADMIN
        return _run_logged("rescue", lambda: cmd_gpu_rescue(auto_yes=args.yes))

    if args.hybrid:
        log_path = eco_log_path("hybrid")
        log = _Tee(log_path)
        sys.stdout = log  # 双写：终端 + 日志
        try:
            print(f"（本次运行日志: {log_path}）")
            return cmd_hybrid()
        finally:
            sys.stdout = log._out
            log.close()
            # 跑完停窗：提权重启的新窗口在进程退出后即关闭，输出会丢；
            # 管道/重定向（无人值守）不停
            if sys.stdin and sys.stdin.isatty():
                try:
                    input("\n按回车关闭窗口…")
                except EOFError:
                    pass

    if args.direct == "off" or args.direct == "on":
        log_path = eco_log_path("direct")
        log = _Tee(log_path)
        sys.stdout = log  # 双写：终端 + 日志
        try:
            print(f"（本次运行日志: {log_path}）")
            return cmd_direct_off() if args.direct == "off" else cmd_direct_on()
        finally:
            sys.stdout = log._out
            log.close()
            # 跑完停窗：提权重启的新窗口在进程退出后即关闭，输出会丢；
            # 管道/重定向（无人值守）不停
            if sys.stdin and sys.stdin.isatty():
                try:
                    input("\n按回车关闭窗口…")
                except EOFError:
                    pass

    if args.eco == "reconcile":
        log_path = eco_log_path("eco_reconcile")
        log = _Tee(log_path)
        sys.stdout = log  # 双写：终端（有则）+ 日志；RunOnce 无人值守靠日志留档
        try:
            print(f"（本次运行日志: {log_path}）")
            return cmd_eco_reconcile()
        finally:
            sys.stdout = log._out
            log.close()

    if args.eco == "off":
        return cmd_eco_off(adapters_meta)

    if args.eco in ("lite", "lite-off"):
        return cmd_eco_lite(on=(args.eco == "lite"))

    if args.eco == "on":
        try:
            counters = GpuCounters()
        except OSError as e:
            print(f"PDH 计数器打开失败: {e}", file=sys.stderr)
            return 1
        log_path = eco_log_path()
        log = _Tee(log_path)
        sys.stdout = log  # 双写：终端 + 日志
        try:
            print(f"（本次运行日志: {log_path}）")
            keep = {s.strip() for s in args.keep.split(",") if s.strip()} if args.keep else set()
            return cmd_eco_on(counters, adapters_meta, auto_yes=args.yes, keep_names=keep)
        finally:
            counters.close()
            sys.stdout = log._out
            log.close()
            # 跑完停窗：提权重启的新窗口在进程退出后即关闭，输出会丢；
            # 管道/重定向（无人值守）不停。
            if sys.stdin and sys.stdin.isatty() and not (args.yes or args.keep):
                try:
                    input("\n按回车关闭窗口…")
                except EOFError:
                    pass

    try:
        counters = GpuCounters()
    except OSError as e:
        print(f"PDH 计数器打开失败: {e}", file=sys.stderr)
        return 1

    try:
        if args.watch:
            watch(counters, adapters_meta, args.interval)
            return 0
        time.sleep(0.5)  # 引擎利用率是 rate 计数器，打底后需真实间隔才有读数
        if args.json:
            print(json.dumps(sample_once(counters, adapters_meta, args.all),
                             ensure_ascii=False, indent=2))
            return 0
        print_report(sample_once(counters, adapters_meta, args.all))
        return 0
    finally:
        counters.close()


if __name__ == "__main__":
    sys.exit(main())
