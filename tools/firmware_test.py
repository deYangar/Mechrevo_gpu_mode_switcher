r"""固件通道 / 持久设置 / 救回独显 单测（全部 mock：不碰真机固件、设备、服务、进程）。

F1  持久设置解码：Intel 4/2/1、AMD 0/1/2、未知取值、读不到、平台不认识不拿表猜
F2  持久设置读取：变量不存在 / 长度不足 / 无权限 / 正常；CPU 厂商四态；
    读 UEFI 变量的调用姿势（真调一次：非管理员须报 1300，管理员须读回 bytes）
F3  实况与持久设置矛盾才提醒；省电态下持久=混合不提醒；读不到不提醒
F4  固件状态位四象限解读（结合设备是否在场）+ 读不到
F5  前置判定：各拒绝分支各归其位；通过分支的依据如实标注验证状态
F6  只读体检：只发查询（子命令 2/3），绝不发下线 / 上线（1/0）；--fw status 不调 nvidia-smi
F7  事务标记：原子写读清、静默窗口内不读固件（另起进程验证跨进程生效）、
    过期放行、损坏与超长窗口不认
F8  固件调用：GUID 字节序、命令字节、实例回退、失败详情、句柄必关
F9  控制台命令外壳：不存在的命令 / 超时 / 非零退出码都不抛；pnputil 走列表参数
F10 下线编排：空跑零写入；清场残留 / 停服务失败 / 等不到空闲断电 / 全程不停用设备
    → 中止且不发固件命令、只恢复这次停掉的服务；验证不过保留现场；
    验证通过后标记留给还原
F11 还原编排：按标记启用不在线的独显、服务只按名单恢复、没名单时谁停着启谁、幂等
F12 三条恢复入口认事务标记：救回独显 / 混合模式 / restore 与 repair
F13 下线编排 × 真实 fw_call（只换最底层的 wmi.dll）：下线命令真的能发出去
    （2026-12-04 实弹暴露：发令被自己刚立的静默窗口挡住，全 mock 的用例测不出来）；
    入口打不开时标记如实记「没发」；窗口内只有发起下线的那一条命令能过；
    静默后的收尾复核：睡醒时墙钟差一点也读得到（第二处实弹崩溃），时钟病态时如实跳过不崩
F14 省电改道：settings.json 读-改-写不抹别的键、开关只认布尔 true；控制中心三态
    （没装 / 没在跑 / 可用）；eco_route 两种进固件的情况；cmd_eco_on 改道时的透传、
    --keep 不改道、非管理员先提权、直连态与已在省电态不改道、退出码不包装
F15 界面这头：固件下线的确认提示渲染成「说明段 + 继续 + 取消」；日志汇整段收多行
    提问（只取最后一行会让说明全丢）；按钮门在控制中心不可用时放开核显省电；
    开关存盘 / 失败弹回；探测线程把可用性算好传回；切换结束后的两次探测串行
F16 省电只做了一半（2026-12-04 事故）：控制中心路线的三个失败出口都撤回它已经做掉的
    部分（先拉回这次被停的容器服务、再归位省电账本），顺序、快照口径、账本读不到 /
    归位没翻 / 服务拉不起来 / 非管理员都如实说；验证结束后才生效的按成功算；
    cmd_hybrid 认得半截并归位、完整则照旧无事可做；--status 列出容器服务并点明不完整
F17 界面这头：半截时徽章换警示色写「不完整」、凭证行点出缘由（不带服务名单）；
    这时点「混合模式」不再落「已是混合模式」；容器服务状态随探测线程传回并存缓存

用法：python tools/firmware_test.py；全过退出码 0。
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import types

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJ)
import dgpu_detective as eng  # noqa: E402

results = []


def check(name, ok, detail=""):
    # 断言表达式必须是布尔：`a == 1 and text` 这种以非空值结尾的写法恒真，等于没测
    assert isinstance(ok, bool), f"断言表达式不是布尔：{name} → {ok!r}"
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))


def _capture(fn, *args, **kwargs):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        out = fn(*args, **kwargs)
    return buf.getvalue(), out


def _flat(text, n=200):
    return text[:n].replace("\n", " | ")


class _P:
    """临时替换模块属性 / 函数；restore() 后进先出还原。"""

    def __init__(self):
        self._saved = []

    def set(self, obj, name, value):
        self._saved.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def restore(self):
        while self._saved:
            obj, name, old = self._saved.pop()
            setattr(obj, name, old)


class _Rec:
    """留痕替身：result 为固定返回值，或按参数算返回值的函数。"""

    def __init__(self, result=None):
        self.calls = []
        self.result = result

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        r = self.result
        return r(*args, **kwargs) if callable(r) else r


class _Clock:
    """假单调时钟：每读一次前进 step 秒（让带超时的循环瞬间走完）。"""

    def __init__(self, step=2.0):
        self.t = 1000.0
        self.step = step

    def monotonic(self):
        self.t += self.step
        return self.t


class _Wall:
    """假墙钟：静默窗口按它判（fw_quiet_remaining 用 time.time），由睡眠替身推进。
    起点取真实墙钟：标记里的时间戳量级与真实一致，测试在还原时钟之后比较也成立。"""

    def __init__(self, t=None):
        self.t = time.time() if t is None else t

    def __call__(self):
        return self.t


DGPU_ID = r"PCI\VEN_10DE&DEV_2C19&SUBSYS_60411D05&REV_A1\22EFF655CD2DB04800"
BRIDGE_ID = r"PCI\VEN_8086&DEV_AE4E&SUBSYS_00000000&REV_10\3&11583659&0&33"
SVC_A, SVC_B = "NVDisplay.ContainerLocalSystem", "NVContainerLocalSystem"
SVC_C, SVC_D = "NVDisplay.ContainerUser", "NVContainerUser"
SERVICES = {SVC_A: "4", SVC_B: "4", SVC_C: "", SVC_D: ""}   # 本机实况：后两个没装
RUNNING = [SVC_A, SVC_B]

MARKER_FILE = ""   # main() 里指到临时目录——测试绝不碰真实的 %ProgramData% 标记


# ------------------------------------------------------------------ 构造器

def _st(panel="integrated", problems=(("PCI\\VEN_10DE&DEV_1", "online"),), **kw):
    return eng.DisplayModeState(problems=list(problems), dxgi_names=[], panel=panel, **kw)


def _gone_st(**kw):
    return _st(problems=(("X", "disconnected"),), **kw)


def _info(**kw):
    st = kw.pop("st", _st())
    base = dict(admin=True, support=0x55, support_err="", state=0x55, state_err="",
                st=st, panel=st.panel, mode=st.mode,
                dgpu_id=DGPU_ID, dgpu_state="online", dgpu_power="D3",
                bridge_id=BRIDGE_ID, bridge_state="online", marker=None,
                nv_services=dict(SERVICES))
    base.update(kw)
    return base


def _row(pid, name):
    return {"pid": pid, "image": f"C:\\Apps\\{name}", "engines": {}, "local_mb": 1.5}


def _sub_cmds(rec):
    """fw_call 替身收到的子命令序列。"""
    return [args[0] for args, _kw in rec.calls]


# ------------------------------------------------------------------ F1-F3 持久设置

def f1_decode():
    cases = [
        ((4, "intel"), ("hybrid", True)), ((2, "intel"), ("dgpu_direct", True)),
        ((1, "intel"), ("igpu_only", False)),            # 仅核显：取值未经真机验证
        ((3, "intel"), ("unknown", False)),
        ((0, "amd"), ("hybrid", False)), ((1, "amd"), ("dgpu_direct", False)),
        ((2, "amd"), ("igpu_only", False)), ((4, "amd"), ("unknown", False)),
        ((1, "unknown"), ("unknown", False)),            # 同一个 1：Intel 仅核显 / AMD 直连
        ((1, "zhaoxin"), ("unknown", False)),            # 平台不认识，不拿任何一家的表猜
        ((None, "intel"), ("", False)),
    ]
    bad = [(raw, vendor, got, want) for (raw, vendor), want in cases
           if (got := eng.decode_nvram_display_mode(raw, vendor)) != want]
    check("F1 持久设置解码 12 组", not bad, str(bad[:3]))
    check("F1 偏移常量 = 98", eng.NVRAM_DISPLAY_MODE_OFFSET == 98)


class _Key:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def f2_read():
    p = _P()
    try:
        for value, want in (("GenuineIntel", "intel"), ("AuthenticAMD", "amd"),
                            ("CentaurHauls", "unknown"), (None, "unknown")):
            def open_key(root, path, *a, _v=value, **k):
                if _v is None:
                    raise OSError(2, "找不到")
                return _Key(_v)

            p.set(eng.winreg, "OpenKey", open_key)
            p.set(eng.winreg, "QueryValueEx", lambda k, name: (k.value, 1))
            check(f"F2 CPU 厂商 {value!r} → {want}", eng.cpu_vendor() == want)

        blob = bytes(180)
        nv = types.SimpleNamespace()
        box = {"value": None, "exc": None}

        def read_fn(name, guid):
            if box["exc"] is not None:
                raise box["exc"]
            return box["value"]

        p.set(eng, "cpu_vendor", lambda: "intel")
        p.set(eng, "_read_firmware_variable", read_fn)

        def run(**kw):
            box.update({"value": None, "exc": None})
            box.update(kw)
            return eng.read_nvram_display_mode()
        nv.missing = run(value=None)                                    # 变量不存在
        nv.short = run(value=bytes(50))                                 # 长度不足
        nv.ok = run(value=blob[:98] + bytes([4]) + blob[99:])           # 本机混合模式实测值
        nv.odd = run(value=blob[:98] + bytes([7]) + blob[99:])          # 表外取值
        nv.denied = run(exc=OSError(1300, "读 UEFI 变量需要管理员权限"))  # 无权限
        p.set(eng, "cpu_vendor", lambda: "amd")
        nv.amd = run(value=blob[:98] + bytes([1]) + blob[99:])          # AMD：同一字节另一张表
    finally:
        p.restore()

    m = nv.missing
    check("F2 变量不存在 → raw=None + 说明",
          m.raw is None and m.mode == "" and not m.verified and "不存在" in m.note
          and "0 字节" in m.note, str(m))
    s = nv.short
    check("F2 长度不足 → raw=None + 字节数如实",
          s.raw is None and s.mode == "" and "长度不足" in s.note and "50 字节" in s.note, str(s))
    o = nv.ok
    check("F2 正常 → 0x04 = 混合（实测印证）",
          (o.raw, o.mode, o.verified, o.vendor, o.note) == (4, "hybrid", True, "intel", ""), str(o))
    d = nv.odd
    check("F2 表外取值 → unknown 且不标实测",
          (d.raw, d.mode, d.verified) == (7, "unknown", False), str(d))
    n = nv.denied
    check("F2 无权限 → 只取消息本身（不带 [Errno] 前缀）",
          n.raw is None and n.note == "读 UEFI 变量需要管理员权限", f"note={n.note!r}")
    a = nv.amd
    check("F2 AMD 平台 0x01 = 独显直连（未验证）",
          (a.raw, a.mode, a.verified, a.vendor) == (1, "dgpu_direct", False, "amd"), str(a))

    # 真·调用姿势（只读）：结构体 / 参数错会抛出别的异常类型，在这里暴露
    try:
        raw = eng._read_firmware_variable(eng.NVRAM_OEM_VARIABLE, eng.NVRAM_OEM_GUID)
    except OSError as e:
        check("F2 读 UEFI 变量：非管理员报 1300", e.errno == 1300, f"errno={e.errno} {e.strerror}")
    else:
        check("F2 读 UEFI 变量：管理员读回 bytes",
              isinstance(raw, (bytes, type(None))), f"type={type(raw).__name__} len={len(raw) if raw else 0}")


def f3_hint():
    cases = [
        (_st(persistent="dgpu_direct"), "重启后会回到独显直连"),
        (_st(panel="discrete", persistent="hybrid"), "重启后会退出独显直连"),
        (_st(panel="discrete", persistent="igpu_only"), "重启后会退出独显直连"),
        (_st(persistent="hybrid"), ""),
        (_gone_st(persistent="hybrid"), ""),        # 省电态：持久=混合是正常现象，不提醒
        (_st(persistent=""), ""),
        (_st(panel="discrete", persistent="unknown"), ""),
    ]
    bad = []
    for st, want in cases:
        hint = st.persistent_hint
        if (want == "" and hint != "") or (want and want not in hint):
            bad.append((st.persistent, st.panel, hint))
    check("F3 持久设置提醒 7 组（矛盾才提醒）", not bad, str(bad))
    check("F3 提醒文案带来源",
          "持久设置是混合模式" in _st(panel="discrete", persistent="hybrid").persistent_hint)

    t_empty = _st(persistent="", persistent_note="读 UEFI 变量需要管理员权限").persistent_text
    t_none = _st(persistent="", persistent_note="").persistent_text
    t_ok = _st(persistent="hybrid", persistent_raw=4, persistent_verified=True,
               persistent_vendor="intel").persistent_text
    t_unv = _st(persistent="igpu_only", persistent_raw=1, persistent_vendor="intel").persistent_text
    check("F3 展示文本：读不到带原因", t_empty == "读不到 —— 读 UEFI 变量需要管理员权限", t_empty)
    check("F3 展示文本：未读取", t_none == "读不到 —— 未读取", t_none)
    check("F3 展示文本：实测印证不带保留",
          t_ok == "OemMagicVariable[98] = 0x04 → 混合模式（intel 平台，重启后按它走）", t_ok)
    check("F3 展示文本：未验证取值带保留", "仅核显" in t_unv and "未经真机验证" in t_unv, t_unv)
    check("F3 展示文本：无原始值显示 ?", "= ?" in _st(persistent="hybrid").persistent_text)

    p = _P()
    try:
        nv = eng.NvramDisplayMode(raw=4, mode="hybrid", verified=True, vendor="intel")
        p.set(eng, "read_nvram_display_mode", lambda: nv)
        st = _st()
        check("F3 enrich_with_nvram 回传读数", eng.enrich_with_nvram(st) is nv)
        check("F3 enrich 把读数灌进状态",
              (st.persistent, st.persistent_raw, st.persistent_verified, st.persistent_vendor,
               st.persistent_note) == ("hybrid", 4, True, "intel", ""))
        st2 = _st(persistent="dgpu_direct", persistent_raw=2)      # 上一次读的旧值
        eng.enrich_with_nvram(st2)
        check("F3 enrich 覆盖旧值", st2.persistent == "hybrid" and st2.persistent_raw == 4
              and st2.persistent_hint == "")
    finally:
        p.restore()


# ------------------------------------------------------------------ F4-F6 固件通道判定与体检

def f4_state_text():
    got = {
        "none": eng.fw_state_text(None, True),
        "off_gone": eng.fw_state_text(0x55, False),
        "off_here": eng.fw_state_text(0x55, True),
        "on_here": eng.fw_state_text(0xAA, True),
        "on_gone": eng.fw_state_text(0xAA, False),
        "odd": eng.fw_state_text(0x00, True),
    }
    check("F4 读不到", got["none"] == "读不到", got["none"])
    check("F4 0x55 + 设备不在场 = 已下线", "已下线" in got["off_gone"], got["off_gone"])
    check("F4 0x55 + 设备在场 = 空闲断电（明说不是已下线）",
          "空闲断电" in got["off_here"] and "不是已下线" in got["off_here"], got["off_here"])
    check("F4 0xAA + 设备在场 = 正在工作", "正在工作" in got["on_here"], got["on_here"])
    check("F4 0xAA + 设备不在场 = 异常组合", "异常" in got["on_gone"], got["on_gone"])
    check("F4 其他取值", got["odd"] == "未知取值", got["odd"])
    check("F4 常量：0x55 / 0xAA", (eng.FW_TRUE, eng.FW_FALSE) == (0x55, 0xAA))


def f5_decide():
    dec = eng.fw_decide
    ok, v, h = dec(_info(st=_gone_st(), marker={"stage": "acpi_on"}))
    check("F5 已下线 → 无需再切（排在最前，压过事务标记）",
          not ok and "已下线" in v and h == [], v)
    ok, v, h = dec(_info(marker={"stage": "acpi_on", "started_at": "T1"}))
    check("F5 未完成事务 → 拒绝 + 指去 repair",
          not ok and "acpi_on" in v and "T1" in v and any("repair" in x for x in h), f"{v} {h}")
    ok, v, h = dec(_info(marker={"stage": "removed", "started_at": "T2"}))
    check("F5 已下线的事务没收尾（独显却在线）→ 拒绝",
          not ok and "没收尾" in v and any("restore" in x for x in h), f"{v} {h}")
    ok, v, h = dec(_info(st=_st(panel="discrete")))
    check("F5 独显直连 → 拒绝（黑屏）",
          not ok and "黑屏" in v and any("混合" in x for x in h), v)
    ok, v, h = dec(_info(st=_st(gcu_direct_status="DGPU_DIRECT_CONNECT_TOGGLE_ON")))
    check("F5 直连待重启 → 拒绝",
          not ok and "待重启" in v and any("重启" in x for x in h), v)
    ok, v, h = dec(_info(st=_st(panel="unknown")))
    check("F5 内屏路由不可判定 → 拒绝",
          not ok and "不可判定" in v and any("外接屏" in x for x in h), v)
    ok, v, h = dec(_info(st=_st(problems=(("X", "disabled"),))))
    check("F5 模式不干净（软禁用残留）→ 拒绝", not ok and "不干净" in v, v)
    ok, v, h = dec(_info(admin=False, support=None, support_err="WmiOpenBlock 失败"))
    check("F5 入口读不到（非管理员）→ 拒绝 + 提权提示",
          not ok and "读不到命令组应答" in v and any("管理员" in x for x in h), f"{v} {h}")
    ok, v, h = dec(_info(admin=True, support=None, support_err="x"))
    check("F5 入口读不到（已是管理员）→ 拒绝且不甩锅权限", not ok and h == [], f"{v} {h}")
    ok, v, h = dec(_info(support=0xAA))
    check("F5 应答不是 0x55 → 拒绝", not ok and "0xAA" in v, v)
    ok, v, h = dec(_info(dgpu_id="", dgpu_state="", bridge_id="", bridge_state=""))
    check("F5 找不到在线独显 → 拒绝", not ok and "NVIDIA" in v, v)
    ok, v, h = dec(_info(bridge_id="", bridge_state=""))
    check("F5 取不到根端口不拦（下线流程不停用设备，用不到它）", ok, v)
    ok, v, h = dec(_info(bridge_state="problem-45"))
    check("F5 根端口状态异常 → 拒绝", not ok and "根端口" in v, v)
    ok, v, h = dec(_info(st=_st(persistent="dgpu_direct")))
    check("F5 持久设置=直连 → 拒绝",
          not ok and "持久设置是独显直连" in v and any("控制中心" in x for x in h), v)
    ok, v, h = dec(_info(st=_st(persistent="igpu_only")))
    check("F5 持久设置=仅核显 → 拒绝", not ok and "仅核显" in v and h == [], v)
    ok, v, h = dec(_info(st=_st(persistent="hybrid", persistent_verified=True), state=0xAA))
    check("F5 全部通过：依据列出内屏 / 持久 / 状态位",
          ok and h == [] and "内屏路由=核显" in v and "持久设置=混合" in v
          and "实测" in v and "状态位=0xAA" in v, v)
    ok, v, h = dec(_info(st=_st(persistent=""), state=None))
    check("F5 持久读不到也能过：依据如实写「仅以内屏路由为准」",
          ok and "持久设置=读不到" in v and "状态位" not in v, v)
    ok, v, h = dec(_info(st=_st(persistent="unknown", persistent_raw=7)))
    check("F5 持久取值未知也能过：带保留",
          ok and "未知取值" in v and "未经真机验证" in v, v)
    ok, v, h = dec(_info(state=0x55))
    check("F5 状态位 0x55 不拦（独显在场时它只说明空闲断电）", ok, v)
    check("F5 子命令常量：0 上线 / 1 下线 / 2 查询 / 3 支持位",
          (eng.FW_SA_IGPS_OFF, eng.FW_SA_IGPS_ON, eng.FW_SA_DGPS, eng.FW_SA_SUPPORT) == (0, 1, 2, 3))


def f6_probe():
    p = _P()
    try:
        fw = _Rec(lambda sa: 0x55)
        st = _st()
        p.set(eng, "fw_call", fw)
        p.set(eng, "is_admin", lambda: True)
        p.set(eng, "read_display_mode_state", lambda: st)
        p.set(eng, "enrich_with_nvram", lambda s: eng.NvramDisplayMode())
        p.set(eng, "enrich_with_gcu_status", lambda s, listen_secs=4.0: "ok")
        p.set(eng, "_online_dgpu", lambda: (DGPU_ID, "online"))
        p.set(eng, "device_power_state", lambda iid: "D3")
        p.set(eng, "parent_instance_id", lambda iid: BRIDGE_ID)
        p.set(eng, "_devnode_state", lambda iid: "online")
        p.set(eng, "fw_marker_read", lambda: None)
        p.set(eng, "_service_state", lambda name: SERVICES[name])
        info = eng.fw_preflight()
        seq = _sub_cmds(fw)
        check("F6 体检只发查询（子命令 3 与 2），绝不发下线 / 上线",
              sorted(seq) == [eng.FW_SA_DGPS, eng.FW_SA_SUPPORT]
              and eng.FW_SA_IGPS_ON not in seq and eng.FW_SA_IGPS_OFF not in seq, str(seq))
        want = {"admin": True, "support": 0x55, "support_err": "", "state": 0x55, "state_err": "",
                "panel": "integrated", "mode": "hybrid", "dgpu_id": DGPU_ID, "dgpu_state": "online",
                "dgpu_power": "D3", "bridge_id": BRIDGE_ID, "bridge_state": "online",
                "marker": None, "nv_services": SERVICES, "st": st}
        wrong = [k for k, v in want.items() if info.get(k) != v]
        check("F6 体检字段齐全且取值正确", not wrong and set(info) == set(want), str(wrong))

        # 入口打不开 / 静默窗口内：不炸，原因落进 *_err，其余照读
        p.set(eng, "fw_call", _Rec(lambda sa: (_ for _ in ()).throw(OSError("WmiOpenBlock 失败 0x80070005"))))
        info = eng.fw_preflight()
        check("F6 入口打不开 → support/state 置空 + 原因留档，其余照读",
              info["support"] is None and info["state"] is None
              and "80070005" in info["support_err"] and "80070005" in info["state_err"]
              and info["dgpu_id"] == DGPU_ID and info["bridge_id"] == BRIDGE_ID, info["support_err"])
        p.set(eng, "fw_call", _Rec(lambda sa: (_ for _ in ()).throw(eng.FirmwareQuietWindow(12.0))))
        info = eng.fw_preflight()
        check("F6 静默窗口内体检 → 同样不炸",
              info["support"] is None and "静默" in info["support_err"], info["support_err"])
    finally:
        p.restore()

    # --fw status / probe：status 不调 nvidia-smi（查询会把独显叫醒），probe 才调
    p = _P()
    try:
        info = _info(st=_st(persistent="hybrid", persistent_verified=True, persistent_vendor="intel"))
        p.set(eng, "fw_preflight", lambda: info)
        smi = _Rec(True)
        p.set(eng, "smi_alive", smi)
        p.set(eng, "enumerate_adapters", lambda: [])
        made = []

        class _Counters:
            def __init__(self):
                made.append(self)
                self.closed = False

            def close(self):
                self.closed = True

        p.set(eng, "GpuCounters", _Counters)
        p.set(eng, "collect_gpu_holders",
              lambda c, a: ([_row(11, "Foxmail.exe")], [], [(22, "HwMonitor64.exe", {"nvml.dll"})], 0))
        out, rc = _capture(eng.print_fw_probe, None, None, False)
        check("F6 --fw status：不调 nvidia-smi（不唤醒独显）、计数器用完关闭、返回 0",
              rc == eng.FW_EXIT_OK and not smi.calls and len(made) == 1 and made[0].closed,
              f"rc={rc}")
        check("F6 --fw status：判据与可执行性都打印",
              all(k in out for k in ("固件状态位", "内屏路由", "持久设置", "可执行性", "可以")),
              _flat(out, 120))
        out, rc = _capture(eng.print_fw_probe, None, None, True)
        check("F6 --fw probe：调 nvidia-smi 且标注会唤醒、清点用户软件、关计数器",
              rc == eng.FW_EXIT_OK and len(smi.calls) == 1 and len(made) == 2
              and all(c.closed for c in made)
              and "会把独显短暂唤醒" in out and "用户软件 2 个" in out
              and "Foxmail.exe" in out and "HwMonitor64.exe" in out, _flat(out[-260:], 260))

        info["marker"] = {"stage": "removed", "started_at": "2026-12-03 20:00:00"}
        info["st"] = _gone_st()
        out, rc = _capture(eng.print_fw_probe, None, None, False)
        check("F6 已下线待恢复：如实打印「已由固件通道下线」+ 指去 restore + 无需再切",
              "已由固件通道下线" in out and "--fw restore" in out and "无需再切" in out,
              _flat(out[-160:], 160))
        info["marker"] = {"stage": "acpi_on", "started_at": "2026-12-03 20:00:00"}
        info["st"] = _st()
        out, rc = _capture(eng.print_fw_probe, None, None, False)
        check("F6 有未完成事务：打印阶段 + 指去 repair、判不可执行",
              "未完成事务" in out and "--fw repair" in out and "可执行性    : 不可" in out, _flat(out[-200:], 200))
    finally:
        p.restore()


# ------------------------------------------------------------------ F7 事务标记

def f7_marker():
    path = eng.fw_marker_path()
    check("F7 标记路径在测试临时目录内（绝不碰真实 ProgramData）",
          path == MARKER_FILE and "fw_marker_test_" in path and os.path.basename(path) == "fw_switch.pending", path)
    eng.fw_marker_clear()
    check("F7 初始无标记", eng.fw_marker_read() is None and eng.fw_quiet_remaining() == 0.0)

    eng.fw_marker_write("start", dgpu_id=DGPU_ID, quiet_until=0)
    m = eng.fw_marker_read()
    check("F7 写后可读：阶段 / 版本 / 主机 / 开始时刻",
          m["stage"] == "start" and m["version"] == eng.FW_MARKER_VERSION and "started_at" in m
          and "host" in m and m["dgpu_id"] == DGPU_ID, str(m))
    eng.fw_marker_write("cleaned", nv_stopped=True)
    m2 = eng.fw_marker_read()
    check("F7 续写保留旧字段、只换阶段、开始时刻不变",
          m2["stage"] == "cleaned" and m2["dgpu_id"] == DGPU_ID and m2["nv_stopped"] is True
          and m2["started_at"] == m["started_at"], str(m2))
    left = os.listdir(os.path.dirname(path))
    check("F7 原子写：不留 .tmp、目录里只有标记本身", left == ["fw_switch.pending"], str(left))
    eng.fw_marker_clear()
    check("F7 清除后再读为空、重复清除不炸",
          eng.fw_marker_read() is None and eng.fw_marker_clear() is None)

    p = _P()
    try:
        def boom():
            raise AssertionError("静默窗口内不该去加载 wmi.dll")

        p.set(eng, "_load_wmi", boom)
        eng.fw_marker_write("acpi_on", acpi_on=True, quiet_until=time.time() + 30)
        left = eng.fw_quiet_remaining()
        try:
            eng.fw_call(eng.FW_SA_DGPS)
            raised = None
        except Exception as e:  # noqa: BLE001 —— 就是要看抛的是哪一种
            raised = e
        check("F7 窗口内 fw_call 抛静默窗口异常（带剩余秒数）、不碰 wmi.dll",
              isinstance(raised, eng.FirmwareQuietWindow) and 0 < raised.remaining <= 30
              and "不读固件" in str(raised), repr(raised))
        check("F7 fw_quiet_remaining 读数", 0 < left <= 30, f"{left}")

        # 跨进程：另一个解释器读同一份标记，同样看到窗口
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import dgpu_detective as e; "
                "e.fw_marker_path = lambda: sys.argv[2]; print(e.fw_quiet_remaining())")
        r = subprocess.run([sys.executable, "-c", code, PROJ, path], capture_output=True, text=True,
                           timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            other = float(r.stdout.strip())
        except ValueError:
            other = -1.0
        check("F7 静默窗口跨进程生效（另一个解释器读到同一窗口）",
              r.returncode == 0 and 0 < other <= 30,
              f"rc={r.returncode} out={r.stdout.strip()!r} err={r.stderr[-160:]!r}")

        eng.fw_marker_write("acpi_on", quiet_until=time.time() - 1)
        check("F7 窗口过期放行", eng.fw_quiet_remaining() == 0.0)
        eng.fw_marker_write("acpi_on", quiet_until="不是数字")
        check("F7 窗口字段损坏当没有", eng.fw_quiet_remaining() == 0.0)
        eng.fw_marker_write("acpi_on", quiet_until=None)
        check("F7 没有窗口字段当没有", eng.fw_quiet_remaining() == 0.0)
        eng.fw_marker_write("acpi_on", quiet_until=time.time() + 3600)
        try:
            eng.fw_call(eng.FW_SA_DGPS)
            raised = "quiet"      # 不该走到这里；走到了也说明没被静默异常拦
        except eng.FirmwareQuietWindow:
            raised = "quiet"
        except AssertionError:
            raised = "passed"     # 放行到了加载 wmi.dll（替身在此引爆）
        except Exception as e:  # noqa: BLE001
            raised = repr(e)
        check("F7 超长窗口不认（坏标记锁不死固件入口）",
              eng.fw_quiet_remaining() == 0.0 and raised == "passed", f"{raised}")
    finally:
        p.restore()

    with open(path, "w", encoding="utf-8") as f:
        f.write("{不是 json")
    check("F7 内容损坏 → 当没有标记", eng.fw_marker_read() is None)
    with open(path, "w", encoding="utf-8") as f:
        f.write("[1, 2, 3]")
    check("F7 内容不是对象 → 当没有标记", eng.fw_marker_read() is None)
    eng.fw_marker_write("start")
    m = eng.fw_marker_read()
    check("F7 损坏后仍可续写（不带着坏数据）",
          m["stage"] == "start" and set(m) == {"stage", "version", "host", "started_at", "updated_at"}, str(m))
    eng.fw_marker_clear()


# ------------------------------------------------------------------ F8 固件调用

class _FakeWmi:
    """wmi.dll 替身：按实例给 (methodId3 状态, methodId4 状态, 输出的 1 字节)。
    第三个值也可以是函数（按 8 字节入参算返回值，给「查询与下线回不同值」的场景）；
    open_status 非 0 = 入口打不开。"""

    def __init__(self, plan):
        self.plan = plan
        self.calls = []
        self.opens = self.closes = 0
        self.guid = b""
        self.flags = None
        self.open_status = 0

    def WmiOpenBlock(self, guid, flags, handle):
        self.opens += 1
        self.guid = bytes(guid._obj)
        self.flags = flags
        if isinstance(self.open_status, list):      # 依次给，用完后保持最后一个
            return self.open_status.pop(0) if len(self.open_status) > 1 else self.open_status[0]
        return self.open_status

    def WmiExecuteMethodW(self, handle, iname, method_id, in_size, in_buf, size_ptr, out_buf):
        self.calls.append((iname, method_id, bytes(in_buf)))
        st3, st4, value = self.plan.get(iname, (0x80070005, -1, None))
        if method_id == 3:
            return st3
        if callable(value):
            value = value(bytes(in_buf))
        if value is None:
            size_ptr._obj.value = 0
        else:
            out_buf[0] = value
            size_ptr._obj.value = 1
        return st4

    def WmiCloseBlock(self, handle):
        self.closes += 1
        return 0


def f8_fw_call():
    p = _P()
    try:
        eng.fw_marker_clear()
        want_guid = bytes.fromhex("6F0FBCABA18ED11100A0C90629100000")
        check("F8 GUID 字节序（前三段小端）", eng._guid_bytes(eng.FW_GUID) == want_guid,
              eng._guid_bytes(eng.FW_GUID).hex().upper())
        i0, i1 = eng.FW_INSTANCES
        check("F8 实例回退链 1_0 → 1_1", (i0, i1) == (r"ACPI\PNP0C14\1_0", r"ACPI\PNP0C14\1_1"))

        w = _FakeWmi({i0: (0, 0, 0x55)})
        p.set(eng, "_load_wmi", lambda: w)
        p.set(eng, "FW_LAST_INSTANCE", "")
        pick = bytes.fromhex("0003000000000000")            # methodId 3：选中 0x0300 命令组
        for sa in (eng.FW_SA_DGPS, eng.FW_SA_SUPPORT, eng.FW_SA_IGPS_ON, eng.FW_SA_IGPS_OFF):
            eng.fw_call(sa)
        want_calls = []
        for sa in (2, 3, 1, 0):
            want_calls.append((i0, 3, pick))
            want_calls.append((i0, 4, bytes([sa, 0, 0, 0, 0, 3, 0, 0])))   # methodId 4：byte0=子命令
        check("F8 每次调用都是「先选中命令组 3，再带 8 字节参数调 4」，字节与实测通的姿势一致",
              w.calls == want_calls, str(w.calls[:4]))
        check("F8 传入的 GUID / 标志位", w.guid == want_guid and w.flags == 0x10,
              f"{w.guid.hex()} {w.flags:#x}")
        check("F8 记下调通的实例", eng.FW_LAST_INSTANCE == i0)
        check("F8 句柄打开几次就关几次", w.opens == w.closes == 4, f"{w.opens}/{w.closes}")

        w = _FakeWmi({i1: (0, 0, 0xAA)})
        p.set(eng, "FW_LAST_INSTANCE", "")
        got = eng.fw_call(eng.FW_SA_DGPS)
        check("F8 第一个实例不通 → 回退到第二个",
              got == 0xAA and eng.FW_LAST_INSTANCE == i1
              and [(n, m) for n, m, _b in w.calls] == [(i0, 3), (i1, 3), (i1, 4)], str(w.calls))

        w = _FakeWmi({i0: (0, 5, 0x55), i1: (0, 0, None)})
        p.set(eng, "FW_LAST_INSTANCE", "保留")
        try:
            eng.fw_call(eng.FW_SA_DGPS)
            err = ""
        except OSError as e:
            err = str(e)
        check("F8 全不通 → 抛 OSError，逐实例给出两个 method 的状态与输出长度",
              i0 in err and i1 in err and "methodId4=0x00000005" in err and "out=0B" in err, err)
        check("F8 全不通时不动「调通的实例」记录", eng.FW_LAST_INSTANCE == "保留")
    finally:
        p.restore()
    check("F8 退出码语义各不相同",
          (eng.FW_EXIT_OK, eng.FW_EXIT_ERROR, eng.FW_EXIT_REFUSED, eng.FW_EXIT_UNCONFIRMED,
           eng.FW_EXIT_UNVERIFIED, eng.FW_EXIT_ADMIN) == (0, 1, 2, 3, 4, 5))


# ------------------------------------------------------------------ F9 控制台命令外壳

def f9_run_console():
    rc, text = eng._run_console(["不存在的命令_fw_test_xyz"], timeout=10)
    check("F9 找不到命令 → (-1, 原因) 不抛", rc == -1 and bool(text), f"rc={rc} {text[:60]}")
    rc, text = eng._run_console([sys.executable, "-c", "print(123)"], timeout=60)
    check("F9 正常 → 退出码 0 + 输出", (rc, text) == (0, "123"), f"rc={rc} text={text!r}")
    rc, text = eng._run_console([sys.executable, "-c", "import sys; sys.exit(3)"], timeout=60)
    check("F9 非零退出码如实返回", rc == 3, f"rc={rc}")
    rc, text = eng._run_console([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)
    check("F9 超时 → (-1, 命令超时) 不抛", rc == -1 and text == "命令超时", f"rc={rc} {text!r}")

    p = _P()
    try:
        seen = []
        p.set(eng, "_run_console", lambda cmd, timeout=60.0: (seen.append(cmd) or 0, "ok"))
        check("F9 pnputil 包装：退出码 0 → (True, 输出)", eng._pnputil("/disable-device", DGPU_ID) == (True, "ok"))
        p.set(eng, "_run_console", lambda cmd, timeout=60.0: (seen.append(cmd) or 87, "拒绝"))
        check("F9 pnputil 包装：非 0 → (False, 输出)", eng._pnputil("/disable-device", DGPU_ID) == (False, "拒绝"))
        check("F9 pnputil 走列表参数不经 shell（实例 ID 里的 & 安全）",
              seen == [["pnputil", "/disable-device", DGPU_ID]] * 2, str(seen[:1]))
    finally:
        p.restore()

    # ---- kill_by_name 按结果判成败（2026-12-04 实弹：父进程带树被结束后，子进程还在退出途中，
    # 紧接着按子进程名再结束，taskkill 报「无法终止 PID…没有此任务的实例在运行」，人已经走了
    # 却被显示成「✗ 失败」。那种中间态的返回码没用替身抓到，所以这里按行为测：不看回话看结果）
    # kill_by_name 本体要跑真实代码（测的就是它），它内部的 _run_console 逐条换成替身；
    # 函数本体在护栏手里，显式放行——放行期间没有替身的调用会被护栏接住
    import testguard
    name = "HwMonitor64.exe"
    there = f'"{name}","32132","Console","1","104,104 K"\r\n"GamePP.exe","33716","Console","1","175,392 K"'
    gone = '"System Idle Process","0","Console","0","108 K"\r\n"System","4","Console","1","240 K"'
    with testguard.allow("kill_by_name"):
        for title, kill, listing, want, want_msg, want_looks in (
                ("taskkill 回 0", (0, "成功: 已终止 PID 32132"), [there], True, "", 0),
                ("taskkill 回 128（本来就不在）", (128, '错误: 没有找到进程 "HwMonitor64.exe"。'), [there], True, "", 0),
                ("taskkill 报无法终止、进程稍后才消失（实弹那种）",
                 (1, "错误: 无法终止 PID 32132 (属于 PID 33716 子进程)的进程。\r\n原因: 没有此任务的在运行"),
                 [there, there, gone], True, "", "==3"),
                ("taskkill 报无法终止、进程一直在（真失败，查到超时才放弃）",
                 (1, "错误: 无法终止 PID 32132 的进程。\r\n原因: 拒绝访问。"),
                 [there], False, "错误: 无法终止 PID 32132 的进程。 | 原因: 拒绝访问。", ">=2")):
            p = _P()
            try:
                kill_q, list_q, asked = [kill], [(0, text) for text in listing], []

                def console(cmd, timeout=60.0, _k=kill_q, _l=list_q, _a=asked):
                    _a.append(cmd[0])
                    seq = _k if cmd[0] == "taskkill" else _l
                    return seq.pop(0) if len(seq) > 1 else seq[0]

                p.set(eng, "_run_console", console)
                p.set(time, "monotonic", _Clock(step=1.0).monotonic)     # 时钟 1 秒一步：3 秒上限内查得到 3 次
                p.set(time, "sleep", _Rec())
                got = eng.kill_by_name(name)
            finally:
                p.restore()
            looks = asked.count("tasklist")
            looks_ok = looks == want_looks if isinstance(want_looks, int) else looks >= 2
            check(f"F9 kill_by_name · {title} → {'已结束' if want else '失败并保留原文'}",
                  got[0] is want
                  and (want or got[1].replace("\r", "") == want_msg)
                  and looks_ok,
                  f"got=({got[0]}, {got[1][:40]!r}) 查了进程表 {looks} 次")


# ------------------------------------------------------------------ F10 下线编排

def _remove_env(p, info, events, *, first=(), second=(), drv_first=(), drv_second=(),
                stop_fail=(), start_fail=(), dgps=0x55, igps=0x01, igps_exc=None,
                gone=(True, "设备已离场"),
                ask_answer="1", wmi=None, sleep_lag=0.0, sleep_lag_every=False):
    """给 cmd_fw_remove 换测试环境：每个外部动作都是留痕替身，先后顺序记进 events。

    默认把 fw_call 整个换成替身；给了 wmi（wmi.dll 替身）就不换 fw_call，
    静默窗口检查与事务标记的读写走真实代码。墙钟是假的（_Wall），由等静默窗口的
    睡眠替身推进；sleep_lag 是每次睡醒时墙钟还差的秒数（第一次睡之后不再差，
    除非 sleep_lag_every），用来模拟单调时钟与墙钟的微差。"""
    rec = types.SimpleNamespace(made=[])

    class _Counters:
        def __init__(self):
            rec.made.append(self)
            self.closed = False

        def close(self):
            self.closed = True

    rounds = [(list(first), [], list(drv_first), 0), (list(second), [], list(drv_second), 0)]
    wall = _Wall()
    lag = [sleep_lag]

    def collect(_c, _a):
        return rounds.pop(0) if len(rounds) > 1 else rounds[0]

    def svc(name, running):
        events.append(("svc", name, running))
        if running:
            return name not in start_fail
        return name not in stop_fail

    def fw(sa, *, initiate=False):
        events.append(("fw", sa))
        if initiate:
            events.append(("initiate", sa))       # 放行只应伴随下线命令出现
        if sa == eng.FW_SA_IGPS_ON:
            if igps_exc is not None:
                raise igps_exc
            return igps
        return dgps(sa) if callable(dgps) else dgps

    def sleep_progress(seconds, what):
        events.append(("sleep_progress", seconds))
        wall.t += max(0.0, seconds - lag[0])
        lag[0] = sleep_lag if sleep_lag_every else 0.0

    p.set(time, "monotonic", _Clock().monotonic)
    p.set(time, "time", wall)
    p.set(time, "sleep", _Rec())
    p.set(eng, "fw_preflight", lambda: info)
    p.set(eng, "GpuCounters", _Counters)
    p.set(eng, "enumerate_adapters", lambda: [])
    p.set(eng, "collect_gpu_holders", collect)
    p.set(eng, "kill_by_name", lambda name: (events.append(("kill", name)), (True, ""))[1])
    p.set(eng, "_set_service", svc)
    p.set(eng, "wait_nv_components_gone", lambda s: True)
    p.set(eng, "device_power_state", lambda iid: "D3")
    p.set(eng, "_pnputil", lambda *a: (events.append(("pnputil",) + a), (True, ""))[1])
    if wmi is None:
        p.set(eng, "fw_call", fw)
    else:
        p.set(eng, "_load_wmi", lambda: wmi)
        p.set(eng, "FW_LAST_INSTANCE", "")
    p.set(eng, "_fw_wait_gone", lambda t: (events.append(("gone",)), gone)[1])
    p.set(eng, "_sleep_with_progress", sleep_progress)
    p.set(eng, "ask", lambda prompt, default="": (events.append(("ask", prompt)), ask_answer)[1])
    return rec


def _run_remove(info, events, auto_yes=True, **kw):
    p = _P()
    try:
        rec = _remove_env(p, info, events, **kw)
        out, rc = _capture(eng.cmd_fw_remove, auto_yes=auto_yes, verify_recheck=False)
    finally:
        p.restore()
    return out, rc, rec


def _kind(events, kind):
    return [e for e in events if e[0] == kind]


def f10_remove():
    eng.fw_marker_clear()
    holders = ({"pid": 1, "image": r"C:\A\Foxmail.exe", "engines": {}, "local_mb": 1.0},)
    drv = [(22, "HwMonitor64.exe", {"nvml.dll"})]
    stopped = [("svc", SVC_A, False), ("svc", SVC_B, False)]
    restarted = [("svc", SVC_A, True), ("svc", SVC_B, True)]

    # ---- 空跑：零写入
    events = []
    p = _P()
    try:
        rec = _remove_env(p, _info(), events, first=holders, drv_first=drv)
        out, rc = _capture(eng.cmd_fw_remove, dry_run=True)
    finally:
        p.restore()
    seg = out.split("将被停止的 NVIDIA 服务 ---")[1].split("计划步骤")[0]
    check("F10 空跑：返回 0、列出将被结束的软件、只列在跑的服务、计划步骤齐全且不含停用设备",
          rc == eng.FW_EXIT_OK and "Foxmail.exe" in out and "HwMonitor64.exe" in out
          and SVC_A in seg and SVC_C not in seg
          and all(s in out for s in ("计划步骤", "等独显回落到空闲断电", "固件命令：独显下线", "未做任何写入"))
          and "pnputil" not in out and "停用" not in out,
          _flat(out[-280:], 280))
    check("F10 空跑：零写入（不发固件命令、不动设备、不动服务、不杀进程、不写标记、不问确认）",
          events == [] and eng.fw_marker_read() is None, str(events))
    check("F10 空跑：计数器用完关闭", len(rec.made) == 1 and rec.made[0].closed)

    # ---- 空跑遇判定不通过：仍是预览
    events = []
    p = _P()
    try:
        _remove_env(p, _info(st=_st(panel="discrete")), events)
        out, rc = _capture(eng.cmd_fw_remove, dry_run=True)
    finally:
        p.restore()
    check("F10 空跑遇判定不通过：仍给出计划预览并返回 0、零动作",
          rc == eng.FW_EXIT_OK and "判定未通过" in out and "计划步骤" in out and events == [],
          _flat(out[60:200], 140))

    # ---- 实跑的前置拒绝
    events = []
    out, rc, _rec = _run_remove(_info(st=_st(panel="discrete")), events)
    check("F10 实跑判定不通过 → 退出码 2（前置拒绝）、零动作、无标记",
          rc == eng.FW_EXIT_REFUSED and events == [] and eng.fw_marker_read() is None, f"rc={rc} {events}")
    events = []
    out, rc, _rec = _run_remove(_info(), events, auto_yes=False, ask_answer="")
    check("F10 用户取消 → 退出码 3、只问过一次确认、零动作、无标记",
          rc == eng.FW_EXIT_UNCONFIRMED and len(events) == 1 and events[0][0] == "ask"
          and eng.fw_marker_read() is None, f"rc={rc} {events}")

    # ---- 清场腾不空
    events = []
    out, rc, _rec = _run_remove(_info(), events, first=holders, drv_first=drv, drv_second=drv)
    check("F10 清场腾不空 → 退出码 2、不发固件命令、不动服务、标记清掉",
          rc == eng.FW_EXIT_REFUSED and not _kind(events, "fw") and not _kind(events, "svc")
          and ("kill", "HwMonitor64.exe") in events and eng.fw_marker_read() is None
          and "腾不空" in out, f"rc={rc} {events}")

    # ---- 停服务失败
    events = []
    out, rc, _rec = _run_remove(_info(), events, stop_fail=(SVC_B,))
    check("F10 停服务失败 → 退出码 2、只把这次要停的拉回来（不碰没装的）、不发固件命令、标记清掉",
          rc == eng.FW_EXIT_REFUSED and _kind(events, "svc") == stopped + restarted
          and not _kind(events, "fw") and not _kind(events, "pnputil")
          and eng.fw_marker_read() is None, f"rc={rc} {_kind(events, 'svc')}")
    events = []
    out, rc, _rec = _run_remove(_info(), events, stop_fail=(SVC_B,), start_fail=(SVC_A,))
    check("F10 服务恢复失败 → 退出码 1、标记保留（交给 repair）",
          rc == eng.FW_EXIT_ERROR and eng.fw_marker_read() is not None and "repair" in out, f"rc={rc}")
    eng.fw_marker_clear()

    # ---- 等不到空闲断电（30 秒）
    events = []
    out, rc, _rec = _run_remove(_info(), events, dgps=0xAA)
    fw_ev = _kind(events, "fw")
    check("F10 等不到空闲断电 → 30 秒后中止、期间只发过查询、不动设备、服务恢复、标记清掉",
          rc == eng.FW_EXIT_REFUSED and 7 <= len(fw_ev) <= 9
          and all(e[1] == eng.FW_SA_DGPS for e in fw_ev) and "仍在工作" in out
          and not _kind(events, "pnputil")
          and [e for e in _kind(events, "svc") if e[2]] == restarted
          and eng.fw_marker_read() is None, f"rc={rc} 查询 {len(fw_ev)} 次")

    # ---- 等到空闲断电才发下线命令
    seq = [0xAA, 0xAA, 0x55]
    events = []
    out, rc, _rec = _run_remove(
        _info(), events, dgps=lambda sa: seq.pop(0) if len(seq) > 1 else seq[0])
    check("F10 查询到 0x55 才发下线命令、全程不动设备、验证通过返回 0",
          rc == eng.FW_EXIT_OK
          and _kind(events, "fw") == [("fw", eng.FW_SA_DGPS)] * 3 + [("fw", eng.FW_SA_IGPS_ON)]
          and not _kind(events, "pnputil") and ("gone",) in events,
          f"rc={rc} {_kind(events, 'fw')}")
    m = eng.fw_marker_read() or {}
    check("F10 验证通过 → 标记保留在 removed 阶段（还原靠它）、记全 nv_running、不再带停用字段",
          m.get("stage") == "removed" and m.get("acpi_on") is True and m.get("nv_running") == RUNNING
          and m.get("dgpu_id") == DGPU_ID
          and not {"card_disabled", "bridge_disabled", "bridge_id", "level"} & set(m), str(m))
    check("F10 通过输出点明控制中心不记这个状态", "控制中心不记" in out)
    check("F10 通过输出：不承诺「重启也会恢复」（重启后事务标记不会自己消失），也不提停用",
          "重启也会恢复" not in out and "停用" not in out and "重启" not in out,
          _flat(out[-160:], 160))

    # ---- 顺序与放行标志
    events = []
    out, rc, _rec = _run_remove(_info(), events)
    order = [e for e in events if e[0] in ("svc", "pnputil", "fw", "gone")]
    check("F10 顺序：停服务 → 查到空闲断电 → 固件下线 → 验证，中间不碰设备",
          rc == eng.FW_EXIT_OK and order == stopped + [
              ("fw", eng.FW_SA_DGPS), ("fw", eng.FW_SA_IGPS_ON), ("gone",)], str(order))
    check("F10 放行标志只跟下线命令出现一次，查询不带",
          _kind(events, "initiate") == [("initiate", eng.FW_SA_IGPS_ON)], str(_kind(events, "initiate")))

    # ---- 验证不过：保留现场
    events = []
    out, rc, _rec = _run_remove(_info(), events, gone=(False, "设备=在线（仍在总线）"))
    m = eng.fw_marker_read()
    check("F10 验证不过 → 退出码 4、不自动恢复、现场与标记都保留",
          rc == eng.FW_EXIT_UNVERIFIED and m["stage"] == "acpi_on" and m["acpi_on"] is True
          and m["igps_return"] == 0x01 and m["quiet_until"] > time.time()
          and not [e for e in _kind(events, "svc") if e[2]]
          and not [e for e in _kind(events, "pnputil") if e[1] == "/enable-device"]
          and "不自动恢复" in out and "--fw restore" in out
          and "事务标记也不会自己消失" in out and "停用" not in out
          and "重启也会恢复" not in out,
          f"rc={rc} stage={m['stage']}")
    eng.fw_marker_clear()

    # ---- 固件命令发不出去（入口打不开）：命令确定没送达，不算已发
    events = []
    out, rc, _rec = _run_remove(
        _info(), events, igps_exc=OSError("WmiOpenBlock 失败 0x80070005"))
    check("F10 固件命令发不出去 → 不炸、不进验证、把这次停掉的服务拉回来、标记清掉、退出码 1",
          rc == eng.FW_EXIT_ERROR and "发送失败" in out and "命令没发出去" in out
          and eng.fw_marker_read() is None
          and [e for e in _kind(events, "svc") if e[2]] == restarted
          and not _kind(events, "gone") and not _kind(events, "pnputil"),
          f"rc={rc} {_kind(events, 'svc')}")

    # 命令没送达、服务又恢复不了：标记留着并如实记「没发」，还原时不多发上线命令
    events = []
    out, rc, _rec = _run_remove(_info(), events, igps_exc=OSError("WmiOpenBlock 失败 0x80070005"),
                                start_fail=(SVC_A,))
    m = eng.fw_marker_read() or {}
    check("F10 固件命令发不出去且服务恢复失败 → 退出码 1、标记保留并如实记「没发」、指去 repair",
          rc == eng.FW_EXIT_ERROR and m.get("acpi_on") is False
          and "WmiOpenBlock" in m.get("igps_error", "") and "igps_return" not in m
          and "repair" in out, f"rc={rc} {m}")
    eng.fw_marker_clear()

    # ---- 验证通过 + 静默后复核（发令前查到 0x55，复核时读到 0xAA）
    events = []
    seq = [0x55, 0xAA]
    p = _P()
    try:
        _remove_env(p, _info(), events, dgps=lambda sa: seq.pop(0) if len(seq) > 1 else seq[0])
        out, rc = _capture(eng.cmd_fw_remove, auto_yes=True, verify_recheck=True)
    finally:
        p.restore()
    check("F10 验证通过后：先等静默窗口结束（约 60 秒）再复核固件状态位、如实提示功耗未必下降",
          rc == eng.FW_EXIT_OK and _kind(events, "sleep_progress")
          and 55 <= _kind(events, "sleep_progress")[0][1] <= 60
          and _kind(events, "fw") == [("fw", eng.FW_SA_DGPS), ("fw", eng.FW_SA_IGPS_ON),
                                      ("fw", eng.FW_SA_DGPS)]
          and "静默后复核固件状态位：0xAA" in out and "功耗未必下降" in out
          and "停用" not in out and "重启也会恢复" not in out,
          f"rc={rc} {_kind(events, 'sleep_progress')}")
    eng.fw_marker_clear()

    # ---- 确认环节
    events = []
    out, rc, _rec = _run_remove(_info(), events, auto_yes=False, ask_answer="")
    check("F10 确认环节写明后果（验证不过不自动恢复）、取消退出码 3",
          rc == eng.FW_EXIT_UNCONFIRMED and len(events) == 1 and "不自动恢复" in events[0][1]
          and "已取消" in out, f"rc={rc} {events}")
    check("F10 全程没留标记", eng.fw_marker_read() is None)


# ------------------------------------------------------------------ F11 还原编排

def _recover_env(p, events, *, pnp=((DGPU_ID, "online"),), svc_states=None, online=(DGPU_ID, "online"),
                 visible=True, smi=True, quiet_left=0.0):
    states = dict(pnp)
    svc_states = svc_states if svc_states is not None else dict(SERVICES)

    def fw(sa):
        events.append(("fw", sa))
        return 0x00

    p.set(time, "monotonic", _Clock().monotonic)
    p.set(time, "sleep", _Rec())
    p.set(eng, "fw_quiet_remaining", lambda: quiet_left)
    p.set(eng, "fw_call", fw)
    p.set(eng, "_pnputil", lambda *a: (events.append(("pnputil",) + a), (True, ""))[1])
    p.set(eng, "nvidia_pnp_states", lambda: [(i, states.get(i, "online")) for i, _s in pnp])
    p.set(eng, "_service_state", lambda name: svc_states[name])
    p.set(eng, "_set_service", lambda name, running: (events.append(("svc", name, running)), True)[1])
    p.set(eng, "_online_dgpu", lambda: online)
    nv = types.SimpleNamespace(vendor_id=0x10DE, software=False)
    p.set(eng, "enumerate_adapters", lambda: [nv] if visible else [])
    p.set(eng, "smi_alive", lambda: smi)


ALL_STOPPED = {SVC_A: "1", SVC_B: "1", SVC_C: "", SVC_D: ""}


def f11_recover():
    p = _P()
    try:
        # 按标记还原：不在线的独显 + 名单内的服务
        events = []
        _recover_env(p, events, pnp=((DGPU_ID, "disabled"),), svc_states=ALL_STOPPED)
        marker = {"stage": "removed", "acpi_on": True, "nv_running": [SVC_A]}
        _out, ok = _capture(eng._fw_recover, marker, True, 6.0)
        order = [e for e in events if e[0] in ("fw", "pnputil", "svc")]
        check("F11 按标记还原顺序：固件上线 → 扫描 → 启用不在线的独显 → 扫描 → 启名单内服务 → 校验通过",
              ok is True and order == [
                  ("fw", eng.FW_SA_IGPS_OFF),
                  ("pnputil", "/scan-devices"), ("pnputil", "/enable-device", DGPU_ID),
                  ("pnputil", "/scan-devices"), ("svc", SVC_A, True)], str(order))
        check("F11 服务只恢复名单里的（名单外哪怕是停着的也不碰）",
              _kind(events, "svc") == [("svc", SVC_A, True)], str(_kind(events, "svc")))

        # 没名单（救回独显 / 旧标记）：谁停着启谁；没装的不启
        events = []
        _recover_env(p, events, svc_states=ALL_STOPPED)
        _out, ok = _capture(eng._fw_recover, None, False, 6.0)
        check("F11 没名单时谁停着启谁、没装的不启、不发固件命令",
              ok is True and _kind(events, "svc") == [("svc", SVC_A, True), ("svc", SVC_B, True)]
              and not _kind(events, "fw"), str(_kind(events, "fw") + _kind(events, "svc")))

        # 幂等：独显本来就在线
        events = []
        _recover_env(p, events)
        _out, ok = _capture(eng._fw_recover, {"stage": "removed", "acpi_on": True, "nv_running": [SVC_A]},
                            True, 6.0)
        check("F11 幂等：独显已在线时不重复启用设备、照样发固件上线命令、不启服务",
              ok is True and not [e for e in _kind(events, "pnputil") if e[1] == "/enable-device"]
              and _kind(events, "fw") == [("fw", eng.FW_SA_IGPS_OFF)] and not _kind(events, "svc"),
              str(events))

        # 校验不过：超时如实报
        events = []
        _recover_env(p, events, online=None, visible=False)
        out, ok = _capture(eng._fw_recover, {"stage": "removed", "acpi_on": True, "nv_running": [SVC_A]},
                           False, 6.0)
        scans = [e for e in _kind(events, "pnputil") if e[1] == "/scan-devices"]
        check("F11 校验不过 → 反复扫描直到超时、如实报告三项都不达标、返回 False",
              ok is False and len(scans) >= 2 and "设备不在线" in out and "图形栈不可见" in out
              and "nvidia-smi 不可用" in out, f"ok={ok} 扫描 {len(scans)} 次")

        # 静默窗口内要先等：睡一次后窗口还没归零（墙钟差一点），接着等到归零才发
        events = []
        _recover_env(p, events, quiet_left=12.0)
        seq = [12.0, 0.4, 0.0]
        p.set(eng, "fw_quiet_remaining", lambda: seq.pop(0) if len(seq) > 1 else seq[0])
        sp = _Rec()
        p.set(eng, "_sleep_with_progress", sp)
        _out, ok = _capture(eng._fw_recover, {"stage": "removed", "acpi_on": True, "nv_running": []},
                            True, 6.0)
        check("F11 静默窗口未满时还原：等窗口真正归零才发固件上线命令（睡一次没归零就接着等）",
              ok is True and [c[0][0] for c in sp.calls] == [12.0, 0.4]
              and _kind(events, "fw") == [("fw", eng.FW_SA_IGPS_OFF)]
              and _kind(events, "pnputil")[:1] == [("pnputil", "/scan-devices")], f"sleep={sp.calls}")

        # 窗口迟迟不归零（时钟被往回拨之类）：不死等、不在窗口里发固件命令，设备层恢复照做
        events = []
        _recover_env(p, events, quiet_left=12.0)
        sp = _Rec()
        p.set(eng, "_sleep_with_progress", sp)
        out, ok = _capture(eng._fw_recover, {"stage": "removed", "acpi_on": True, "nv_running": []},
                           True, 6.0)
        check("F11 窗口迟迟不结束 → 等满窗口长度的余量就停（不无限等）、跳过固件上线命令、"
              "设备层恢复照做、如实说明",
              ok is True and len(sp.calls) == 8 and sum(c[0][0] for c in sp.calls) == 96.0
              and not _kind(events, "fw") and "跳过固件上线命令" in out
              and ("pnputil", "/scan-devices") in _kind(events, "pnputil"),
              f"sleep={len(sp.calls)} 次 fw={_kind(events, 'fw')}")

        # 固件上线命令发不出去：继续设备层恢复
        events = []
        _recover_env(p, events, pnp=((DGPU_ID, "disabled"),))

        def fw_boom(sa):
            events.append(("fw", sa))
            raise OSError("WmiOpenBlock 失败")

        p.set(eng, "fw_call", fw_boom)
        out, ok = _capture(eng._fw_recover, {"stage": "removed", "acpi_on": True}, True, 6.0)
        check("F11 固件上线命令发不出去 → 如实报告、继续设备层恢复",
              ok is True and ("pnputil", "/enable-device", DGPU_ID) in events and "继续尝试设备层恢复" in out,
              _flat(out[:200], 200))
    finally:
        p.restore()


# ------------------------------------------------------------------ F12 三条恢复入口

def f12_entries():
    eng.fw_marker_clear()
    real_marker_read, real_restore, real_repair = (eng.fw_marker_read, eng.cmd_fw_restore,
                                                   eng.cmd_fw_repair)
    p = _P()
    try:
        # 救回独显：有事务标记 → 转按标记还原
        p.set(eng, "fw_marker_read", lambda: {"stage": "acpi_on", "acpi_on": True})
        rep = _Rec(eng.FW_EXIT_OK)
        p.set(eng, "cmd_fw_repair", rep)
        out, rc = _capture(eng.cmd_gpu_rescue, auto_yes=True)
        check("F12 救回独显遇事务标记 → 转按标记还原（会连固件那一步一起做）",
              rc == eng.FW_EXIT_OK and len(rep.calls) == 1 and rep.calls[0][1] == {"auto_yes": True}
              and "按事务标记还原" in out, f"rc={rc} {rep.calls}")

        # 救回独显：无标记 + 独显在线
        rec = _Rec(True)
        p.set(eng, "fw_marker_read", lambda: None)
        p.set(eng, "read_display_mode_state", lambda: _st())
        p.set(eng, "enrich_with_gcu_status", lambda st, listen_secs=4.0: "ok")
        p.set(eng, "_online_dgpu", lambda: (DGPU_ID, "online"))
        p.set(eng, "_fw_recover", rec)
        out, rc = _capture(eng.cmd_gpu_rescue, auto_yes=True)
        check("F12 救回独显：独显在线 → 无需救回、零动作",
              rc == eng.FW_EXIT_OK and not rec.calls and "无需救回" in out, f"rc={rc}")

        # 救回独显：无标记 + 省电态（控制中心也记着省电开）= 正常形态
        eco = _gone_st(gcu_igpu_status="IGPU_ONLY_CONNECT_RB_ON")
        p.set(eng, "read_display_mode_state", lambda: eco)
        p.set(eng, "_online_dgpu", lambda: None)
        out, rc = _capture(eng.cmd_gpu_rescue, auto_yes=True)
        check("F12 救回独显：省电态是正常形态 → 指去 --hybrid、不乱动",
              rc == eng.FW_EXIT_ERROR and not rec.calls and "--hybrid" in out, f"rc={rc}")

        # 救回独显：无标记 + 混合态但独显不见 → 纯设备层恢复（不发固件命令）
        p.set(eng, "read_display_mode_state", lambda: _st(problems=(("X", "problem-45"),)))
        out, rc = _capture(eng.cmd_gpu_rescue, auto_yes=True)
        call = rec.calls[-1] if rec.calls else None
        check("F12 救回独显：混合态独显不见 → 纯设备层恢复（不发固件命令）",
              rc == eng.FW_EXIT_OK
              and call == ((None,), {"send_firmware": False, "timeout_sec": 60.0}), str(call))

        # 混合模式按钮：独显由固件通道下线 → 走固件还原
        rst = _Rec(eng.FW_EXIT_OK)
        p.set(eng, "fw_marker_read", lambda: {"stage": "removed"})
        p.set(eng, "cmd_fw_restore", rst)
        boom = _Rec(_st())
        p.set(eng, "read_display_mode_state", boom)
        out, rc = _capture(eng.cmd_hybrid)
        check("F12 混合模式按钮遇「已由固件通道下线」→ 走固件还原、不再确认、不去读控制中心通道",
              rc == eng.FW_EXIT_OK and rst.calls == [((), {"auto_yes": True})] and not boom.calls,
              f"rc={rc} {rst.calls}")
        p.set(eng, "fw_marker_read", lambda: None)
        p.set(eng, "cmd_fw_restore", lambda auto_yes=False, timeout_sec=60.0: 99)
        p.set(eng, "enrich_with_gcu_status", lambda st, listen_secs=4.0: "ok")
        # 完整与否要看容器服务：显式给「都在运行 / 没装」，不随真机当天的服务状态变
        p.set(eng, "_service_state", lambda name: SERVICES.get(name, ""))
        out, rc = _capture(eng.cmd_hybrid)
        check("F12 混合模式按钮：无事务标记 → 照旧走控制中心通道",
              rc == 0 and "无需切换" in out and "按事务标记还原" not in out, f"rc={rc}")

        # --fw restore / --fw repair（标记读写与两个入口都用真实实现，路径已在临时目录）
        p.set(eng, "fw_marker_read", real_marker_read)
        p.set(eng, "cmd_fw_restore", real_restore)
        p.set(eng, "cmd_fw_repair", real_repair)
        p.set(eng, "device_power_state", lambda iid: "")
        p.set(eng, "_online_dgpu", lambda: (DGPU_ID, "online"))
        out, rc = _capture(eng.cmd_fw_restore, auto_yes=True)
        check("F12 --fw restore：独显在线且无标记 → 无需还原", rc == eng.FW_EXIT_OK and "无需还原" in out, f"rc={rc}")
        p.set(eng, "_online_dgpu", lambda: None)
        p.set(eng, "ask", lambda prompt, default="": "")
        out, rc = _capture(eng.cmd_fw_restore)
        check("F12 --fw restore：取消 → 退出码 3、不动手", rc == eng.FW_EXIT_UNCONFIRMED, f"rc={rc}")
        p.set(eng, "ask", lambda prompt, default="": "1")
        eng.fw_marker_write("removed", acpi_on=True, quiet_until=0)
        rec = _Rec(True)
        p.set(eng, "_fw_recover", rec)
        out, rc = _capture(eng.cmd_fw_restore, auto_yes=True)
        call = rec.calls[-1] if rec.calls else None
        check("F12 --fw restore：按标记还原（含固件上线命令）、成功后清标记",
              rc == eng.FW_EXIT_OK and call[0][0].get("stage") == "removed"
              and call[1] == {"send_firmware": True, "timeout_sec": 60.0}
              and eng.fw_marker_read() is None, f"rc={rc} {call}")
        eng.fw_marker_write("removed", acpi_on=True)
        p.set(eng, "_fw_recover", _Rec(False))
        out, rc = _capture(eng.cmd_fw_restore, auto_yes=True)
        check("F12 --fw restore：没恢复成功 → 退出码 1、标记保留",
              rc == eng.FW_EXIT_ERROR and eng.fw_marker_read() is not None, f"rc={rc}")
        eng.fw_marker_clear()
        rec = _Rec(True)
        p.set(eng, "_fw_recover", rec)
        out, rc = _capture(eng.cmd_fw_repair, auto_yes=True)
        check("F12 --fw repair：没有事务 → 无事可做、返回 0、不调还原",
              rc == eng.FW_EXIT_OK and "无事可做" in out and not rec.calls, f"rc={rc}")
        eng.fw_marker_write("removed", acpi_on=True)
        out, rc = _capture(eng.cmd_fw_repair, auto_yes=True)
        call = rec.calls[-1] if rec.calls else None
        check("F12 --fw repair：removed 标记照样还原（含固件上线命令）、文案如实、成功后清标记",
              rc == eng.FW_EXIT_OK and call[0][0].get("stage") == "removed"
              and call[1] == {"send_firmware": True} and "已由固件通道下线" in out
              and "未完成事务" not in out and eng.fw_marker_read() is None, f"rc={rc} {call}")
        eng.fw_marker_write("cleaned", nv_stopped=True, acpi_on=False, nv_running=[SVC_A])
        out, rc = _capture(eng.cmd_fw_repair, auto_yes=True)
        call = rec.calls[-1] if rec.calls else None
        check("F12 --fw repair：标记里没发过固件命令 → 不发、文案按未完成事务",
              rc == eng.FW_EXIT_OK and call[1] == {"send_firmware": False} and "未完成事务" in out
              and eng.fw_marker_read() is None, f"rc={rc}")
    finally:
        p.restore()
    eng.fw_marker_clear()


# ------------------------------------------------------------------ F13 下线编排 × 真实 fw_call

def _wmi(igps=0x01, dgps=0x55, open_status=0):
    """wmi.dll 替身：查询回 dgps、下线命令回 igps；open_status 非 0 = 入口打不开，
    给列表 = 每次打开入口依次取一个（用完后保持最后一个）。"""
    w = _FakeWmi({eng.FW_INSTANCES[0]: (0, 0, lambda buf: dgps if buf[0] == eng.FW_SA_DGPS else igps)})
    w.open_status = open_status
    return w


def _outcome(fn, *args, **kwargs):
    """跑一个调用但不让它抛出来：返回 ("ok", 值) 或 (异常类名, 异常对象)。"""
    try:
        return ("ok", fn(*args, **kwargs))
    except Exception as e:  # noqa: BLE001 —— 要看的就是抛没抛、抛的哪种
        return (type(e).__name__, e)


def f13_remove_real_fw_call():
    """2026-12-04 本机实弹暴露的缺陷：发令前先把静默窗口落盘（崩溃保护），而 fw_call 对所有调用
    一律查窗口，把发起事务的那一条下线命令也挡了；异常不在捕获范围，进程崩、服务停在半路。
    此前 F10 把 fw_call 整个换成替身，测不出来。这一组只换最底层的 wmi.dll，
    窗口检查与事务标记的读写都走真实代码。"""
    i0 = eng.FW_INSTANCES[0]
    pick = bytes.fromhex("0003000000000000")
    igps_bytes = bytes([eng.FW_SA_IGPS_ON, 0, 0, 0, 0, 3, 0, 0])
    restarted = [("svc", SVC_A, True), ("svc", SVC_B, True)]

    eng.fw_marker_clear()
    events, out, rc, err = [], "", None, ""
    w = _wmi()
    p = _P()
    try:
        _remove_env(p, _info(), events, wmi=w)
        out, rc = _capture(eng.cmd_fw_remove, auto_yes=True, verify_recheck=False)
    except Exception as e:  # noqa: BLE001 —— 要看的就是崩没崩
        out, rc, err = "", None, repr(e)
    finally:
        p.restore()
    m = eng.fw_marker_read() or {}
    sent = [c for c in w.calls if c[1] == 4 and c[2] == igps_bytes]
    check("F13 × 真实 fw_call：下线命令真的送达固件入口且只发一次、进程不崩、"
          "验证通过、标记记下返回值",
          rc == eng.FW_EXIT_OK and err == "" and len(sent) == 1 and w.opens == w.closes
          and m.get("stage") == "removed" and m.get("acpi_on") is True
          and m.get("igps_return") == 0x01 and w.calls[w.calls.index((i0, 4, igps_bytes)) - 1] == (i0, 3, pick),
          f"rc={rc} err={err} 送达={len(sent)} 标记={m.get('stage')}/{m.get('igps_return')!r}")
    eng.fw_marker_clear()

    # 入口打不开：命令确定没送达 → 不算已发。流程先要查得到空闲断电才走到发令，
    # 所以入口是「查询通、发令时打不开」
    eng.fw_marker_clear()
    events = []
    w = _wmi(open_status=[0, 0x80070005])
    p = _P()
    try:
        _remove_env(p, _info(), events, wmi=w)
        out, rc = _capture(eng.cmd_fw_remove, auto_yes=True, verify_recheck=False)
    finally:
        p.restore()
    m = eng.fw_marker_read()
    check("F13 × 发令时入口打不开（此前的查询是通的）→ 服务恢复、标记清掉、不进验证、退出码 1",
          rc == eng.FW_EXIT_ERROR and m is None and "发送失败" in out and w.opens == 2
          and [e for e in _kind(events, "svc") if e[2]] == restarted
          and not _kind(events, "gone"), f"rc={rc} 标记={m} 打开 {w.opens} 次")
    # 若连查询都打不开：走不到发令，按「等不到空闲断电」中止还原（既有行为）
    eng.fw_marker_clear()
    events = []
    p = _P()
    try:
        _remove_env(p, _info(), events, wmi=_wmi(open_status=0x80070005))
        out, rc = _capture(eng.cmd_fw_remove, auto_yes=True, verify_recheck=False)
    finally:
        p.restore()
    check("F13 × 查询就打不开 → 等满 30 秒按「仍在工作」中止、服务恢复、标记清掉、退出码 2",
          rc == eng.FW_EXIT_REFUSED and eng.fw_marker_read() is None and "读不到" in out
          and "仍在工作" in out and [e for e in _kind(events, "svc") if e[2]] == restarted,
          f"rc={rc}")
    eng.fw_marker_clear()

    # initiate 的边界：窗口内只有发起下线的那一条能过，别的子命令不能借它越过窗口
    w = _wmi()
    p = _P()
    try:
        p.set(eng, "_load_wmi", lambda: w)
        eng.fw_marker_write("nv_stopped", acpi_on=True, quiet_until=time.time() + 60)
        q_dgps = _outcome(eng.fw_call, eng.FW_SA_DGPS)
        go = _outcome(eng.fw_call, eng.FW_SA_IGPS_ON, initiate=True)
        q_dgps_force = _outcome(eng.fw_call, eng.FW_SA_DGPS, initiate=True)
        off_force = _outcome(eng.fw_call, eng.FW_SA_IGPS_OFF, initiate=True)
        check("F13 窗口内：查询被挡；下线命令（initiate）放行并送达；查询 / 上线命令带 initiate 也被拒且不碰固件",
              q_dgps[0] == "FirmwareQuietWindow" and go == ("ok", 0x01)
              and q_dgps_force[0] == "ValueError" and off_force[0] == "ValueError"
              and [c[2][0] for c in w.calls if c[1] == 4] == [eng.FW_SA_IGPS_ON],
              f"{q_dgps[0]} {go} {q_dgps_force[0]} {off_force[0]} {[c[2][0] for c in w.calls if c[1] == 4]}")
        eng.fw_marker_clear()
        check("F13 没有事务标记时 initiate 照常可用（发令前一刻标记由调用方写）",
              eng.fw_call(eng.FW_SA_IGPS_ON, initiate=True) == 0x01)
    finally:
        p.restore()
    eng.fw_marker_clear()

    # 静默后的收尾复核（2026-12-04 实弹第二处崩溃）：睡眠按单调时钟计、窗口按墙钟判，
    # 睡醒时墙钟还差一点到点，「睡一次就读」被窗口拦下后进程崩掉，独显明明已经离场
    def sent(w):
        return [c[2][0] for c in w.calls if c[1] == 4]        # 固件入口收到的子命令序列

    def close(got, want):                                     # 秒数比较：墙钟推进有浮点误差
        return len(got) == len(want) and all(abs(g - w) < 1e-6 for g, w in zip(got, want))

    def stalled(got):
        """时钟病态：先睡一次整窗口，之后每轮只差一点，累计过了窗口长度的余量才停。"""
        return (len(got) >= 2 and abs(got[0] - 60.0) < 1e-6
                and all(abs(g - 0.4) < 1e-6 for g in got[1:])
                and 88.0 < sum(got) <= 90.5)                  # 每轮 0.4000000953：第 75 轮后过线

    q, on = eng.FW_SA_DGPS, eng.FW_SA_IGPS_ON
    for name, kw, rechecked, want_sleep in (
            ("墙钟一次性差 0.4s", dict(sleep_lag=0.4), True, [60.0, 0.4]),
            ("墙钟不差", dict(), True, [60.0]),
            ("墙钟每次都差 0.4s（时钟病态，窗口迟迟不结束）",
             dict(sleep_lag=0.4, sleep_lag_every=True), False, "stalled")):
        eng.fw_marker_clear()
        events, out, rc, err = [], "", None, ""
        w = _wmi()
        p = _P()
        try:
            _remove_env(p, _info(), events, wmi=w, **kw)
            out, rc = _capture(eng.cmd_fw_remove, auto_yes=True, verify_recheck=True)
        except Exception as e:  # noqa: BLE001 —— 要看的就是崩没崩
            out, rc, err = "", None, repr(e)
        finally:
            p.restore()
        m = eng.fw_marker_read() or {}
        slept = [e[1] for e in _kind(events, "sleep_progress")]
        # 入口收到的子命令：发令前的查询 +「下线」+（复核再查一次）
        want_sent = [q] + [on] + ([q] if rechecked else [])
        check(f"F13 静默后复核 × {name}：进程不崩、复核{'真的读了' if rechecked else '如实跳过'}、"
              "标记进到 removed、退出码 0",
              rc == eng.FW_EXIT_OK and err == "" and m.get("stage") == "removed"
              and sent(w) == want_sent
              and ("静默后复核固件状态位：0x55" in out) == rechecked
              and ("跳过状态位复核" in out) == (not rechecked)
              and (stalled(slept) if want_sleep == "stalled" else close(slept, want_sleep)),
              f"rc={rc} err={err[:80]} 入口收到={sent(w)} 睡={slept[:3]}…共 {len(slept)} 次 合计 {sum(slept):.3f}s 标记={m.get('stage')}")
    eng.fw_marker_clear()


# ------------------------------------------------------------------ F14 省电改道

def _gcu(connected=False, note="无法连接 127.0.0.1:13688（拒绝）—— GCUBridge 未运行？",
         vocab=None, **kw):
    base = dict(connected=connected, connect_note=note, generation="gen50",
                gen_source="测试", vocab={"IGPU_ONLY_CONNECT_RB_ON"} if vocab is None else vocab,
                three_mode=None, igpu_only=True, dgpu_direct=True, igpu_source="", dgpu_source="",
                hot_swap_note="", is_mechrevo=True, identity={}, direct_status="", igpu_status="",
                raw={})
    base.update(kw)
    return eng.GcuInfo(**base)


def _eco_env(p, *, st=None, info=None, svc="4", admin=True, settings=None, elev=True,
             fw_rc=None):
    """给 cmd_eco_on 换测试环境（只到改道判定这一层）。返回的 calls 收各路留痕：
    fw=固件下线被调的参数，direct=直连态编排，elev=提权重来的附加参数，mqtt=发过的
    MQTT 命令（改道路由一条都不该发，发了直接炸）。"""
    calls = types.SimpleNamespace(fw=[], direct=[], elev=[], mqtt=[])
    p.set(eng, "read_display_mode_state", lambda: _st() if st is None else st)
    p.set(eng, "enrich_with_gcu_status", lambda s, listen_secs=4.0: "ok")
    p.set(eng, "probe_gcu", lambda listen_secs=4.0: _gcu(connected=True, note="在线")
          if info is None else info)
    p.set(eng, "_service_state", lambda name: svc)
    p.set(eng, "load_settings", lambda: dict(settings or {}))
    p.set(eng, "is_admin", lambda: admin)
    p.set(eng, "relaunch_elevated_eco",
          lambda extra_args="": (calls.elev.append(extra_args), elev)[1])

    def fw_remove(auto_yes=False, counters=None, adapters_meta=None, **_kw):
        calls.fw.append({"auto_yes": auto_yes, "has_counters": counters is not None,
                         "adapters": list(adapters_meta or [])})
        return eng.FW_EXIT_OK if fw_rc is None else fw_rc

    def mqtt(*a, **k):
        calls.mqtt.append((a, k))
        raise AssertionError("改道路由不该发控制中心命令")

    p.set(eng, "cmd_fw_remove", fw_remove)
    p.set(eng, "_eco_on_from_direct", lambda s: (calls.direct.append(s), 7)[1])
    p.set(eng, "gcu_mqtt_command", mqtt)

    def no_real(*_a, **_k):
        raise AssertionError("单测不许碰真实的占用清点 / 清场 / 运行时省电")

    for name in ("collect_gpu_holders", "kill_by_name", "cmd_eco_lite", "cmd_eco_off"):
        p.set(eng, name, no_real)
    return calls


def _eco_case(label, expect, eco_kwargs=None, **env):
    """跑一次 cmd_eco_on（改道这一层的环境全是替身）。

    expect(out, rc, calls) → (是否通过, 备注)。误入原路径的真实动作会抛
    AssertionError——记成这条用例失败并写明碰了什么，不算测试崩。"""
    p = _P()
    try:
        calls = _eco_env(p, **env)
        out, rc = _capture(eng.cmd_eco_on, object(), ["适配器哨兵"], **(eco_kwargs or {}))
    except AssertionError as e:
        check(label, False, f"误碰真实动作：{e}")
        return
    finally:
        p.restore()
    ok, detail = expect(out, rc, calls)
    check(label, ok, detail)


def f14_route():
    tmpdir = tempfile.mkdtemp(prefix="fw_settings_test_")
    sp = os.path.join(tmpdir, "settings.json")
    p = _P()
    try:
        p.set(eng, "settings_path", lambda: sp)

        # --- 设置读写 ---
        check("F14 设置文件不存在 → 读到空", eng.load_settings() == {})
        eng.save_setting("log_retention", "3d")
        eng.save_setting("firmware_first", True)
        eng.save_setting("log_retention", "7d")     # 改一个键
        with open(sp, encoding="utf-8") as f:
            raw = json.load(f)
        check("F14 改一个键不抹别的键（切日志档位不会把固件直调开关抹掉）",
              raw == {"log_retention": "7d", "firmware_first": True}, str(raw))
        check("F14 原子写不留 tmp", not os.path.exists(sp + ".tmp"))
        with open(sp, "w", encoding="utf-8") as f:
            f.write("{垃圾不是json")
        check("F14 设置文件损坏 → 读到空", eng.load_settings() == {})
        with open(sp, "w", encoding="utf-8") as f:
            json.dump([1, 2], f)
        check("F14 设置文件顶层不是对象 → 读到空", eng.load_settings() == {})
        eng.save_setting("firmware_first", True)
        check("F14 勾了固件直调 → 开关为真", eng.firmware_first_enabled() is True)
        eng.save_setting("firmware_first", False)
        check("F14 取消勾选 → 开关为假", eng.firmware_first_enabled() is False)
        for bad in ("true", 1, "yes", None):
            eng.save_setting("firmware_first", bad)
            check(f"F14 开关只认布尔 true（{bad!r} 不算勾选）",
                  eng.firmware_first_enabled() is False)
        os.remove(sp)

        # --- 控制中心三态 ---
        p.set(eng, "_service_state", lambda name: "")
        check("F14 服务查不到 → 没装（不看 MQTT）",
              "可能没装" in eng.gcu_unavailable_reason(_gcu(connected=True, note="在线")))
        p.set(eng, "_service_state", lambda name: "1")
        check("F14 服务停着 + 没应答 → 后台没在跑",
              eng.gcu_unavailable_reason(_gcu(note="无法连接")) == "控制中心后台没有应答（无法连接）")
        p.set(eng, "_service_state", lambda name: "4")
        check("F14 服务在跑 + 有应答 → 可用", eng.gcu_unavailable_reason(
            _gcu(connected=True, note="在线")) == "")
        check("F14 服务在跑 + 没应答 → 不可用（原因带通道失败形态）",
              "三槽均被拒" in eng.gcu_unavailable_reason(_gcu(note="broker 拒绝连接：三槽均被拒")))

        # --- 路由 ---
        eng.save_setting("firmware_first", False)
        check("F14 没勾 + 控制中心可用 → 走控制中心",
              eng.eco_route(_gcu(connected=True, note="在线")) == ("gcu", ""))
        p.set(eng, "_service_state", lambda name: "")
        route, why = eng.eco_route(_gcu(connected=True, note="在线"))
        check("F14 没勾 + 控制中心没装 → 改走固件（原因写明没装）",
              route == "firmware" and "没装" in why, f"{route} {why}")
        eng.save_setting("firmware_first", True)
        p.set(eng, "_service_state", lambda name: "4")
        route, why = eng.eco_route(_gcu(connected=True, note="在线"))
        check("F14 勾了 + 控制中心可用 → 仍走固件（手动开关优先）",
              route == "firmware" and "勾了" in why, f"{route} {why}")
        p.set(eng, "_service_state", lambda name: "")
        route, why = eng.eco_route(_gcu())
        check("F14 勾了 + 控制中心没装 → 原因仍说「勾了」（不谎称不可用）",
              route == "firmware" and "勾了" in why and "不可用" not in why, why)
        eng.save_setting("firmware_first", False)
    finally:
        p.restore()
        for name in os.listdir(tmpdir):     # 单文件删：只动自己刚建的临时目录
            os.remove(os.path.join(tmpdir, name))
        os.rmdir(tmpdir)

    # --- cmd_eco_on 改道（以下 settings 全走替身，不碰任何文件）---
    off = dict(svc="", info=_gcu())             # 控制中心没装
    on = dict(svc="4", info=_gcu(connected=True, note="在线"))
    FIRST = {"firmware_first": True}

    _eco_case(
        "F14 混合态 + 没勾 + 控制中心没装 → 改走固件下线，计数器与适配器原样透传",
        lambda out, rc, c: (rc == eng.FW_EXIT_OK
                            and c.fw == [{"auto_yes": True, "has_counters": True,
                                          "adapters": ["适配器哨兵"]}]
                            and "改走固件直道" in out and "仍显示混合模式" in out
                            and "可能没装" in out and not c.mqtt and not c.direct,
                            f"rc={rc} {c.fw}"),
        eco_kwargs={"auto_yes": True}, **off)

    _eco_case(
        "F14 混合态 + 勾了固件直调 + 控制中心可用 → 改走固件（auto_yes 缺省为假 = 要确认）",
        lambda out, rc, c: (rc == eng.FW_EXIT_OK and len(c.fw) == 1
                            and c.fw[0]["auto_yes"] is False
                            and "勾了固件直调" in out and not c.mqtt, f"rc={rc} {c.fw}"),
        settings=FIRST, **on)

    _eco_case(
        "F14 没勾 + 控制中心可用 → 不改道（走原路径；非管理员提权被取消如实退出）",
        lambda out, rc, c: (rc == 1 and not c.fw and c.elev == [" --yes"]
                            and "提权被取消" in out and "固件直道" not in out,
                            f"rc={rc} fw={c.fw} elev={c.elev}"),
        eco_kwargs={"auto_yes": True}, admin=False, elev=False, **on)

    _eco_case(
        "F14 带 --keep 豁免名单 → 不改道、不动手（固件直道的清场不认豁免）",
        lambda out, rc, c: (rc == 1 and not c.fw and not c.mqtt and "--keep" in out
                            and "未做任何改动" in out, f"rc={rc} fw={c.fw}"),
        eco_kwargs={"keep_names": {"steam.exe"}}, **off)

    _eco_case(
        "F14 改道 + 非管理员 → 提权重来（带 --yes），这一程不动手",
        lambda out, rc, c: (rc == 0 and not c.fw and c.elev == [" --yes"]
                            and "提权的新窗口" in out, f"rc={rc} fw={c.fw} elev={c.elev}"),
        eco_kwargs={"auto_yes": True}, admin=False, elev=True, **off)

    _eco_case(
        "F14 改道 + 非管理员 + 不要自动应答 → 提权重来不带 --yes",
        lambda out, rc, c: (rc == 0 and not c.fw and c.elev == [""], f"rc={rc} elev={c.elev}"),
        admin=False, elev=True, **off)

    _eco_case(
        "F14 改道 + 提权被取消 → 退出码 1、不动手",
        lambda out, rc, c: (rc == 1 and not c.fw and "提权被取消" in out, f"rc={rc}"),
        eco_kwargs={"auto_yes": True}, admin=False, elev=False, **off)

    _eco_case(
        "F14 直连态 + 勾了固件直调 + 控制中心没装 → 不改道（固件通道在直连态会黑屏）",
        lambda out, rc, c: (rc == 7 and len(c.direct) == 1 and not c.fw,
                            f"rc={rc} {len(c.direct)}"),
        st=_st(panel="discrete"), settings=FIRST, **off)

    _eco_case(
        "F14 固件下线的退出码原样透传（验证不过 = 4，不包装成成功）",
        lambda out, rc, c: (rc == eng.FW_EXIT_UNVERIFIED, f"rc={rc}"),
        eco_kwargs={"auto_yes": True}, fw_rc=eng.FW_EXIT_UNVERIFIED, **off)

    _eco_case(
        "F14 已在省电态 → 无需切换，不动手",
        lambda out, rc, c: (rc == 0 and not c.fw and "无需切换" in out, f"rc={rc}"),
        eco_kwargs={"auto_yes": True}, st=_gone_st(), settings=FIRST, **off)

    lite_vocab = {"GPU_POWERSAVEINGMODE", "DGPU_DIRECT_CONNECT_TOGGLE_ON"}
    _eco_case(
        "F14 已在运行时省电态（PnP 软禁用）→ 仍按原口径判「已在省电」，不拿固件再去下一次",
        lambda out, rc, c: (rc == 0 and not c.fw and "已在 lite 省电态" in out, f"rc={rc}"),
        eco_kwargs={"auto_yes": True}, st=_st(problems=(("X", "disabled"),)),
        **{**off, "info": _gcu(generation="gen30", vocab=lite_vocab, igpu_only=False)})

    _eco_case(
        "F14 改道不看控制中心能力位（注册表回落读到「不支持」也照样改道）",
        lambda out, rc, c: (rc == eng.FW_EXIT_OK and len(c.fw) == 1
                            and "不支持核显省电" not in out, f"rc={rc} fw={c.fw}"),
        eco_kwargs={"auto_yes": True},
        **{**off, "info": _gcu(generation="gen30", igpu_only=False)})


def f15_gui():
    """界面这头：确认框怎么渲染、日志汇怎么收提示、按钮门与开关。"""
    try:
        import dgpu_gui as gui
    except Exception as e:  # noqa: BLE001 —— 缺界面库就如实报失败，不静默跳过
        check("F15 界面模块可导入", False, repr(e))
        return
    import queue
    import threading

    # --- 固件下线的确认提示到了界面是什么样 ---
    events = []
    info = _info()
    out, rc, _rec = _run_remove(info, events, auto_yes=False, ask_answer="")
    prompts = [e[1] for e in _kind(events, "ask")]
    intro, opts, cancel = gui.parse_ask_prompt(prompts[0] + ": ")
    check("F15 固件下线确认框 = 说明段 + 一个「继续」+ 取消项",
          len(prompts) == 1 and opts == [("1", "继续")] and cancel.startswith("取消")
          and "控制中心不记这个状态" in intro and "重启后回到混合模式" in intro
          and "会结束占用独显的软件" in intro and "[1]" not in intro,
          f"opts={opts} cancel={cancel!r} intro={_flat(intro, 160)}")
    check("F15 取消 → 不发固件命令、退出码 3", rc == eng.FW_EXIT_UNCONFIRMED
          and not _kind(events, "fw") and not _kind(events, "initiate"))

    out, rc, _rec = _run_remove(_info(), [], auto_yes=True)
    check("F15 下线成功后的提示指得到界面入口（点「混合模式」）",
          rc == eng.FW_EXIT_OK and "界面上点「混合模式」" in out)

    # --- 日志汇：提问提示的收法 ---
    sink = gui._LogSink(queue.Queue())
    sink.write("=== 普通一行 ===\n")
    check("F15 日志汇：收了行 → 没有待答提示", sink.pending == "")
    sink.write("  … 不收行的片段")
    sink.write("\n")
    check("F15 日志汇：片段 + 换行收行 → 清空", sink.pending == "")
    multi = ("\n确认执行「独显下线」？\n  第一行说明\n  第二行说明\n"
             "  [1] 继续  [回车/其他] 取消: ")
    sink.write(multi)
    check("F15 日志汇：多行提问提示整段保留（说明行不丢）", sink.pending == multi,
          repr(sink.pending))
    sink.write("提问之后的普通输出\n")
    check("F15 日志汇：提问收尾后的输出清掉旧提示", sink.pending == "")
    sink.write("\n[1] 结束以上候选并继续  [2] 不关闭直接继续  [回车/其他] 取消: ")
    intro, opts, cancel = gui.parse_ask_prompt(sink.pending)
    check("F15 日志汇：单行提问照旧（清场三选的解析结果没变）",
          intro == "" and [n for n, _d in opts] == ["1", "2"] and cancel.startswith("取消"),
          f"intro={intro!r} opts={opts}")

    # --- 按钮门 ---
    class _Btn:
        def __init__(self):
            self.kw = {}

        def configure(self, **kw):
            self.kw.update(kw)

    def fake_app(gcu_info, gcu_down, mode="hybrid"):
        app = types.SimpleNamespace(
            last_st=_st() if mode == "hybrid" else _gone_st(), switch_running=False,
            gcu_info=gcu_info, _gcu_down=gcu_down, direct_on_btn=_Btn(), hybrid_btn=_Btn(),
            eco_on_btn=_Btn())
        app._style_switch = lambda *a: None
        app._switch_buttons = lambda: (app.direct_on_btn, app.hybrid_btn, app.eco_on_btn)
        return app

    g30 = _gcu(generation="gen30", igpu_only=False)       # 30 系注册表位读到「不支持」
    app = fake_app(g30, "")
    gui.App._update_switch_buttons(app)
    check("F15 按钮门：控制中心可用 + 能力位说不支持 → 核显省电禁用（原口径不变）",
          app.eco_on_btn.kw["state"] == "disabled" and app.direct_on_btn.kw["state"] == "normal",
          str(app.eco_on_btn.kw))
    app = fake_app(g30, "没找到控制中心后台服务（GCUBridge），控制中心可能没装")
    gui.App._update_switch_buttons(app)
    check("F15 按钮门：控制中心不可用 → 核显省电可点（改道固件），直连按钮不因此禁用",
          app.eco_on_btn.kw["state"] == "normal" and app.direct_on_btn.kw["state"] == "normal",
          str(app.eco_on_btn.kw))
    app = fake_app(g30, "控制中心后台没有应答（x）")
    app.switch_running = True
    gui.App._update_switch_buttons(app)
    check("F15 按钮门：切换进行中 → 三按钮全禁（控制中心可不可用都一样）",
          all(b.kw["state"] == "disabled" for b in app._switch_buttons()))

    # --- 开关：存盘、失败弹回 ---
    tmpdir = tempfile.mkdtemp(prefix="fw_settings_test_")
    sp = os.path.join(tmpdir, "settings.json")
    p = _P()
    try:
        p.set(eng, "settings_path", lambda: sp)

        class _Var:
            def __init__(self, v):
                self.v = v

            def get(self):
                return self.v

            def set(self, v):
                self.v = v

        app = types.SimpleNamespace(firmware_var=_Var(0), log_q=queue.Queue())
        app.firmware_var.set(1)
        gui.App._on_firmware_first(app)
        logs = app.log_q.get_nowait()
        check("F15 勾选固件直调 → 存盘为 true，日志说明控制中心不会记这个状态",
              eng.firmware_first_enabled() is True and "固件直调已开启" in logs
              and "仍显示混合模式" in logs, _flat(logs, 120))
        gui._save_log_retention("7d")
        with open(sp, encoding="utf-8") as f:
            raw = json.load(f)
        check("F15 切日志档位后固件直调开关还在", raw.get("firmware_first") is True
              and gui._load_log_retention() == "7d", str(raw))
        app.firmware_var.set(0)
        gui.App._on_firmware_first(app)
        logs = app.log_q.get_nowait()
        check("F15 取消勾选 → 存盘为 false，日志说明控制中心不可用时仍会自动改道",
              eng.firmware_first_enabled() is False and "固件直调已关闭" in logs
              and "自动改走固件" in logs, _flat(logs, 120))

        def boom(key, value):
            raise OSError("盘只读")

        p.set(eng, "save_setting", boom)
        app.firmware_var.set(1)
        gui.App._on_firmware_first(app)
        logs = app.log_q.get_nowait()
        check("F15 存盘失败 → 勾弹回、日志如实说没生效",
              app.firmware_var.get() == 0 and "没有生效" in logs and "盘只读" in logs,
              f"var={app.firmware_var.get()} {_flat(logs, 100)}")
    finally:
        p.restore()
        for name in os.listdir(tmpdir):
            os.remove(os.path.join(tmpdir, name))
        os.rmdir(tmpdir)

    # --- 探测结果怎么传回主线程；切换结束后的两次探测必须串行 ---
    p = _P()
    try:
        order = []
        p.set(eng, "probe_gcu", lambda listen_secs=4.0: _gcu())
        p.set(eng, "_service_state", lambda name: "")
        q = queue.Queue()
        app = types.SimpleNamespace(q=q, log_q=queue.Queue())
        gui.App._gcu_probe_once(app)
        msg = q.get_nowait()
        check("F15 探测线程把「控制中心不可用的原因」随 GcuInfo 一起算好传回（主线程不起子进程）",
              len(msg) == 3 and msg[0] == "gcuinfo" and msg[1] is not None
              and "可能没装" in msg[2], str(msg)[:120])

        def tag(name):
            def run():
                order.append((name, threading.get_ident()))
            return run

        gui.App._post_switch_probe(types.SimpleNamespace(
            _refresh_gcu_intent=tag("意图"), _gcu_probe_once=tag("探测")))
        check("F15 切换结束后：先拉意图回报、再重探控制中心，同一线程串行（并发会互踢）",
              [n for n, _t in order] == ["意图", "探测"]
              and order[0][1] == order[1][1], str(order))
    finally:
        p.restore()


# ------------------------------------------------------------------ F16 省电只做了一半：失败收尾 / 半截识别 / 显示

RB_ON, RB_OFF = "IGPU_ONLY_CONNECT_RB_ON", "IGPU_ONLY_CONNECT_RB_OFF"
LEDGER_FIELD = "IGpuOnlyConnectionSwitch_Status"
DIRECT_OFF = "DGPU_DIRECT_CONNECT_TOGGLE_OFF"
CODE1 = [("Setting/Status", json.dumps({"CheckDGpuStatusforIGpuOnlyOnSuccess": "1"}))]
ALL_RUNNING = dict(SERVICES)                      # 本机实况：前两个运行、后两个没装
INCIDENT_SVC = {SVC_A: "1", SVC_B: "1", SVC_C: "", SVC_D: ""}   # 事故留下的服务状态


class _FakeGcu:
    """假控制中心：记着省电账本，按报文应答。查询回报账本现值；控制命令留在 sent 里
    （按先后）。auto_ledger：收到 RB_ON / RB_OFF 自动翻账本（真实 GCU 如此）；on_eco_on：
    收到省电命令时的联动（事故形态是翻账本 + 停两个容器服务，独显没断）；replies：
    某条控制命令的 (状态, 回报)，可以是以自身为参数的函数；down 非空 = 通道不可用；
    query_field=None = 查询不回报省电账本字段。"""

    def __init__(self, ledger=RB_OFF, *, on_eco_on=None, auto_ledger=True, replies=None):
        self.ledger, self.on_eco_on, self.auto_ledger = ledger, on_eco_on, auto_ledger
        self.replies = replies or {}
        self.down, self.query_field, self.trace = "", LEDGER_FIELD, None
        self.query_raises = None                        # 查询时抛这个异常（通道中途断开）
        self.sent, self.queries = [], 0

    def __call__(self, payload, listen_secs=8.0, stop_keys=()):
        text = str(payload)
        if self.down:
            return self.down, []
        if text == eng.GCU_GETSTATUS_CMD:
            self.queries += 1
            if self.query_raises:
                raise self.query_raises
            data = {LEDGER_FIELD: self.ledger} if self.query_field else {}
            return "ok", [("Setting/Status", json.dumps(data))]
        self.sent.append(text)
        if self.trace is not None:
            self.trace.append(("send", text))
        if self.auto_ledger:
            if text == eng.GCU_ECO_ON_CMD:
                self.ledger = RB_ON
            elif text == eng.GCU_ECO_OFF_CMD:
                self.ledger = RB_OFF
        if text == eng.GCU_ECO_ON_CMD and self.on_eco_on:
            self.on_eco_on(self)
        r = self.replies.get(text, ("ok", []))
        return r(self) if callable(r) else r


def _incident_linkage(svc):
    """控制中心收到省电命令后做掉的前半截（2026-12-04 事故实录）：翻账本、停两个容器服务。"""
    def link(gcu):
        gcu.ledger = RB_ON
        svc.update({SVC_A: "1", SVC_B: "1"})
    return link


def _svc_stub(p, svc, calls, *, admin, fails=False):
    """容器服务状态表 svc 就是机器：_service_state 读它，_set_service 替身改它。"""

    def set_service(name, running):
        calls.set_service.append((name, running))
        calls.order.append(("service", name))
        if fails:
            return False
        svc[name] = "4" if running else "1"
        return True

    def state(name):
        # 控制中心后台服务固定「在跑」：这里测的是控制中心路线，不许它改道
        return "4" if name == eng.GCU_SERVICE else svc.get(name, "")

    p.set(eng, "_service_state", state)
    p.set(eng, "_set_service", set_service)
    p.set(eng, "is_admin", lambda: admin)
    return set_service


def _run_eco_on(*, gcu=None, svc=None, admin=True, after=None):
    """跑一次 cmd_eco_on 的控制中心路线（清场到失败收尾全程替身，收尾本身走真实代码）。

    svc 是发令前的容器服务状态；after 是验证失败之后读到的显示状态（缺省仍是混合）。
    返回 (输出, 退出码, calls, gcu)：calls.set_service / order / slept。
    """
    p = _P()
    gcu = _FakeGcu() if gcu is None else gcu
    svc = dict(SERVICES) if svc is None else svc
    calls = types.SimpleNamespace(set_service=[], order=[], slept=[])
    gcu.trace = calls.order
    hybrid = _st()
    n = {"reads": 0}

    def read_state():
        n["reads"] += 1
        return hybrid if after is None or n["reads"] == 1 else after

    p.set(eng, "read_display_mode_state", read_state)
    p.set(eng, "print_mode_state", lambda s: None)
    p.set(eng, "enrich_with_gcu_status", lambda s, listen_secs=4.0: "ok")
    p.set(eng, "probe_gcu", lambda listen_secs=4.0: _gcu(connected=True, note="在线"))
    p.set(eng, "load_settings", lambda: {})
    p.set(eng, "gcu_mqtt_command", gcu)
    p.set(eng, "collect_gpu_holders", lambda c, a: ([], [], [], 0))
    p.set(eng, "sample_once", lambda c, a, include_all=False: [])
    p.set(eng, "nv_module_holders", lambda exclude: [])
    p.set(eng, "wait_for_mode", lambda target, timeout_sec=180.0: hybrid)
    p.set(eng, "wait_nv_components_gone", lambda timeout_sec=40.0: True)
    p.set(time, "sleep", lambda s: calls.slept.append(s))
    _svc_stub(p, svc, calls, admin=admin)
    try:
        out, rc = _capture(eng.cmd_eco_on, object(), [])
    finally:
        p.restore()
    return out, rc, calls, gcu


def _run_revert(gcu, svc, *, admin=True, names=None, fails=False):
    """直接跑收尾函数（环境同上）。返回 (输出, 是否确认完整, calls)。"""
    p = _P()
    calls = types.SimpleNamespace(set_service=[], order=[])
    gcu.trace = calls.order
    p.set(eng, "gcu_mqtt_command", gcu)
    _svc_stub(p, svc, calls, admin=admin, fails=fails)
    try:
        out, ok = _capture(eng._revert_partial_eco_on, names)
    finally:
        p.restore()
    return out, ok, calls


def _run_hybrid(gcu, svc, *, st=None, admin=True, after=None, eco_off=0):
    """跑一次 cmd_hybrid：账本读取、容器服务查询、半截判定、收尾全走真实代码，
    只替最底层（显示状态、MQTT、服务表、权限）。返回 (输出, 退出码, calls, gcu)；
    省电态路由到的 cmd_eco_off 替身留在 calls.eco_off。"""
    p = _P()
    calls = types.SimpleNamespace(set_service=[], order=[])
    gcu.trace = calls.order
    hybrid = _st() if st is None else st
    n = {"reads": 0}

    def read_state():
        n["reads"] += 1
        return hybrid if after is None or n["reads"] == 1 else after

    p.set(eng, "read_display_mode_state", read_state)
    p.set(eng, "device_power_state", lambda iid: "D3")
    p.set(eng, "fw_marker_read", lambda: None)
    p.set(eng, "enumerate_adapters", lambda: [])
    p.set(eng, "gcu_mqtt_command", gcu)
    calls.eco_off = off = _Rec(eco_off)
    p.set(eng, "cmd_eco_off", off)
    p.set(eng, "cmd_direct_off", _Rec(0))
    p.set(eng, "cmd_fw_restore", _Rec(0))
    _svc_stub(p, svc, calls, admin=admin)
    try:
        out, rc = _capture(eng.cmd_hybrid)
    finally:
        p.restore()
    return out, rc, calls, gcu


def f16_partial_eco():
    # ---- 判据：hybrid_defects ----
    a_stopped = {**ALL_RUNNING, SVC_A: "1"}
    check("F16 判据：混合 + 账本记着开启 + 服务都在跑 → 缺「省电账本记着开启」",
          eng.hybrid_defects(_st(gcu_igpu_status=RB_ON, nv_services=ALL_RUNNING))
          == ["省电账本记着开启"])
    check("F16 判据：混合 + 账本关闭 + 一个容器服务停着 → 点名停的那个",
          eng.hybrid_defects(_st(gcu_igpu_status=RB_OFF, nv_services=a_stopped))
          == [f"NVIDIA 容器服务停着（{SVC_A}）"])
    check("F16 判据：两样都有 → 两项都列，单句文本用顿号连",
          eng.hybrid_defects(_st(gcu_igpu_status=RB_ON, nv_services=a_stopped))
          == ["省电账本记着开启", f"NVIDIA 容器服务停着（{SVC_A}）"]
          and eng.hybrid_intact_reason(_st(gcu_igpu_status=RB_ON, nv_services=a_stopped))
          == f"省电账本记着开启、NVIDIA 容器服务停着（{SVC_A}）")
    check("F16 判据：账本读不到、服务没查 → 不凭空报",
          eng.hybrid_defects(_st()) == [] and eng.hybrid_intact_reason(_st()) == "")
    check("F16 判据：没装的不算停着；状态码 2（启动中）算没在运行",
          eng.stopped_nv_services(ALL_RUNNING) == []
          and eng.stopped_nv_services({SVC_A: "2"}) == [SVC_A] and eng.stopped_nv_services(None) == [])
    check("F16 判据：省电态下账本记着开启 + 服务停着是正常形态，不报",
          eng.hybrid_defects(_gone_st(gcu_igpu_status=RB_ON, nv_services=a_stopped)) == [])
    check("F16 判据：直连实况不判",
          eng.hybrid_defects(_st(panel="discrete", gcu_igpu_status=RB_ON,
                                 nv_services=a_stopped)) == [])
    check("F16 判据：账本是 AUTO 不算记着开启",
          eng.hybrid_defects(_st(gcu_igpu_status="IGPU_ONLY_CONNECT_RB_AUTO",
                                 nv_services=ALL_RUNNING)) == [])

    # ---- 显示 ----
    check("F16 显示：容器服务状态行的写法（与固件状态页原来的一致）",
          eng.nv_services_text({SVC_A: "4", SVC_B: "1", SVC_C: "", "X": "2"})
          == f"{SVC_A}=运行中；{SVC_B}=已停止；{SVC_C}=不存在；X=状态码 2")
    p = _P()
    try:
        p.set(eng, "device_power_state", lambda iid: "D3")
        out, _ = _capture(eng.print_mode_state,
                          _st(gcu_igpu_status=RB_ON, nv_services=a_stopped))
        check("F16 显示：半截的状态页列出容器服务，点明不完整在哪、怎么退回",
              "NVIDIA 服务: " in out and f"{SVC_A}=已停止" in out and f"{SVC_B}=运行中" in out
              and "! 混合模式不完整：省电账本记着开启、NVIDIA 容器服务停着" in out
              and "--hybrid" in out and "界面上点「混合模式」" in out, _flat(out, 400))
        out, _ = _capture(eng.print_mode_state, _st(gcu_igpu_status=RB_OFF, nv_services=ALL_RUNNING))
        check("F16 显示：完整的混合只多一行服务状态，不说不完整",
              "NVIDIA 服务: " in out and "不完整" not in out, _flat(out, 200))
        out, _ = _capture(eng.print_mode_state, _st(gcu_igpu_status=RB_ON))
        check("F16 显示：没查服务但账本记着开启 → 照样报，只报账本这一项",
              "NVIDIA 服务" not in out and "不完整：省电账本记着开启" in out
              and "容器服务停着" not in out, _flat(out, 200))
        out, _ = _capture(eng.print_mode_state, _st())
        check("F16 显示：什么都没查的普通状态页不多出任何一行",
              "NVIDIA 服务" not in out and "不完整" not in out)

        # --status：账本、容器服务都查；半截被点出来（护栏装着，跑通即只读）
        p.set(eng, "read_display_mode_state", lambda: _st())
        p.set(eng, "enrich_with_gcu_status",
              lambda s, listen_secs=4.0: (setattr(s, "gcu_igpu_status", RB_ON), "ok")[1])
        p.set(eng, "enrich_with_nvram", lambda s: None)
        p.set(eng, "_service_state", lambda name: INCIDENT_SVC.get(name, ""))
        p.set(eng, "fw_marker_read", lambda: None)
        out, rc = _capture(eng.cmd_status)
        check("F16 --status：事故形态 → 账本、容器服务都列出来，点明不完整，退出码 0",
              rc == 0 and f"{SVC_A}=已停止" in out and "GCU 意图回报" in out
              and RB_ON in out and "! 混合模式不完整：省电账本记着开启、NVIDIA 容器服务停着"
              in out, _flat(out, 400))

        # 读账本
        gcu = _FakeGcu(ledger=RB_ON)
        p.set(eng, "gcu_mqtt_command", gcu)
        got = eng._read_igpu_ledger()
        check("F16 读账本：通道通 → 账本原文，只发查询",
              got == ("ok", RB_ON) and gcu.queries == 1 and not gcu.sent, str(got))
        gcu.query_field = None
        got = eng._read_igpu_ledger()
        check("F16 读账本：控制中心不回报这个字段 → 原文为空",
              got == ("ok", ""), str(got))
        gcu = _FakeGcu()
        gcu.down = "broker 拒绝连接：三槽均被拒"
        p.set(eng, "gcu_mqtt_command", gcu)
        got = eng._read_igpu_ledger()
        check("F16 读账本：通道不可用 → 原因带回、原文为空",
              got == ("broker 拒绝连接：三槽均被拒", ""), str(got))
    finally:
        p.restore()

    # ---- cmd_eco_on：三个失败出口 ----
    # 事故形态重放：第 1 发就送达，独显 100 秒在线；账本翻了、两个容器服务停了
    svc = dict(SERVICES)
    out, rc, calls, gcu = _run_eco_on(svc=svc, gcu=_FakeGcu(on_eco_on=_incident_linkage(svc)))
    check("F16 收尾：事故形态 → 先拉回这次被停的服务、再归位账本、读回复核；退出码仍是 1",
          rc == 1 and svc == dict(SERVICES) and gcu.ledger == RB_OFF
          and calls.order == [("send", eng.GCU_ECO_ON_CMD), ("service", SVC_A), ("service", SVC_B),
                              ("send", eng.GCU_ECO_OFF_CMD)]
          and "控制中心留下的改动已撤回" in out and f"省电账本已归位（{RB_OFF}）" in out,
          f"rc={rc} svc={svc} order={calls.order}")
    check("F16 收尾：归位命令发完读了账本（不是发完就算）",
          gcu.queries >= 2 and calls.slept == [2.0, 0.5], f"queries={gcu.queries} slept={calls.slept}")

    # 控制中心没留下任何东西（账本没翻、服务没动）
    out, rc, calls, gcu = _run_eco_on(gcu=_FakeGcu(auto_ledger=False))
    check("F16 收尾：控制中心什么都没留下 → 不发归位命令、不动服务、如实说不需要撤回",
          rc == 1 and gcu.sent == [eng.GCU_ECO_ON_CMD] and not calls.set_service
          and "没留下改动，不需要撤回" in out and "归位" not in out, f"rc={rc} {gcu.sent}")

    # 判据码 1 三次：GCU 接到命令就联动停了组件，账本也翻了
    svc = dict(SERVICES)
    gcu = _FakeGcu(on_eco_on=_incident_linkage(svc), replies={eng.GCU_ECO_ON_CMD: ("ok", CODE1)})
    out, rc, calls, gcu = _run_eco_on(svc=svc, gcu=gcu)
    check("F16 收尾：三次被判据码 1 → 照样撤回联动留下的账本与服务",
          rc == 1 and gcu.sent == [eng.GCU_ECO_ON_CMD] * 3 + [eng.GCU_ECO_OFF_CMD]
          and svc == dict(SERVICES) and "三次命令均被判据码 1" in out
          and "控制中心留下的改动已撤回" in out and calls.slept == [2.0, 15.0, 15.0, 0.5],
          f"rc={rc} sent={len(gcu.sent)} svc={svc} slept={calls.slept}")
    out, rc, calls, gcu = _run_eco_on(
        gcu=_FakeGcu(auto_ledger=False, replies={eng.GCU_ECO_ON_CMD: ("ok", CODE1)}))
    check("F16 收尾：判据码 1 且控制中心没动手 → 无事可做",
          rc == 1 and gcu.sent == [eng.GCU_ECO_ON_CMD] * 3 and not calls.set_service
          and "没留下改动" in out, f"rc={rc}")

    # 第 2 发时通道挂了（第 1 发已送达并联动）：接着验证，没成照样撤回
    def first_then_down(g):
        _incident_linkage(svc)(g)
        g.down = "三槽均被拒"
        return ("ok", CODE1)
    svc = dict(SERVICES)
    out, rc, calls, gcu = _run_eco_on(
        svc=svc, gcu=_FakeGcu(replies={eng.GCU_ECO_ON_CMD: first_then_down}))
    check("F16 收尾：第 2 发通道不可用 → 不直接退出，接着验证；服务拉回，账本读不到如实说",
          rc == 1 and gcu.sent == [eng.GCU_ECO_ON_CMD] and svc == dict(SERVICES)
          and "前面的命令已经送达" in out and "省电账本读不到（三槽均被拒）" in out
          and "没能完全退回" in out, f"rc={rc} {gcu.sent} svc={svc}")

    gcu = _FakeGcu()
    gcu.down = "无法连接 127.0.0.1:13688（拒绝）"
    out, rc, calls, gcu = _run_eco_on(gcu=gcu)
    check("F16 收尾：一条都没发出去 → 不进收尾、提示检查控制中心后台",
          rc == 1 and gcu.sent == [] and not calls.set_service and "请确认机械革命控制中心后台" in out
          and "撤掉控制中心" not in out, f"rc={rc}")

    # 快照口径：发令前第二个服务是用户自己停的，联动只停了第一个 → 只拉回第一个
    svc = {SVC_A: "4", SVC_B: "1", SVC_C: "", SVC_D: ""}

    def stop_first_only(g):
        g.ledger = RB_ON
        svc[SVC_A] = "1"
    out, rc, calls, gcu = _run_eco_on(svc=svc, gcu=_FakeGcu(on_eco_on=stop_first_only))
    check("F16 收尾：只拉回发令前在跑、这次被停的；本来就没在跑的不动、如实点名",
          rc == 1 and calls.set_service == [(SVC_A, True)]
          and svc == {SVC_A: "4", SVC_B: "1", SVC_C: "", SVC_D: ""}
          and gcu.sent == [eng.GCU_ECO_ON_CMD, eng.GCU_ECO_OFF_CMD]
          and "另有容器服务本来就不在运行（" + SVC_B + "），这次没动它们" in out
          and "已撤回" in out, f"rc={rc} set={calls.set_service} svc={svc}")

    # 验证刚结束独显才离场：不撤回，按成功算
    out, rc, calls, gcu = _run_eco_on(after=_gone_st())
    check("F16 收尾：验证结束后独显才离场 → 按成功算，不撤回、退出码 0",
          rc == 0 and "切换在验证结束后才生效" in out and not calls.set_service
          and gcu.sent == [eng.GCU_ECO_ON_CMD] and "撤掉控制中心" not in out, f"rc={rc}")

    out, rc, calls, gcu = _run_eco_on(svc=INCIDENT_SVC, after=_gone_st())
    check("F16 收尾：独显离场了就不去拉服务（省电态下容器服务停着是正常的）",
          rc == 0 and not calls.set_service and calls.order == [("send", eng.GCU_ECO_ON_CMD)],
          f"rc={rc} order={calls.order}")

    # ---- 收尾函数本身的边角 ----
    out, ok, calls = _run_revert(_FakeGcu(), dict(SERVICES))
    check("F16 收尾：无事可做 → True、零动作",
          ok is True and not calls.order and "没留下改动，不需要撤回" in out)

    out, ok, calls = _run_revert(_FakeGcu(ledger=RB_ON), INCIDENT_SVC, admin=False)
    check("F16 收尾：非管理员 + 服务停着 → 不碰服务、不发归位命令、指明要管理员",
          ok is False and calls.order == [] and "需要管理员" in out and "--hybrid" in out,
          f"ok={ok} {calls.order}")

    out, ok, calls = _run_revert(_FakeGcu(ledger=RB_ON), dict(INCIDENT_SVC), fails=True)
    check("F16 收尾：服务拉不起来 → 点名；账本记着开启时此时不发归位命令",
          ok is False and calls.order == [("service", SVC_A), ("service", SVC_B)]
          and f"✗ 启动不了 {SVC_A}" in out and f"✗ 启动不了 {SVC_B}" in out
          and "还没拉回来" in out and "不发" in out and "手工复原" in out,
          f"ok={ok} {_flat(out, 300)}")

    gcu = _FakeGcu(ledger=RB_ON)
    gcu.down = "broker 拒绝连接：三槽均被拒"
    out, ok, calls = _run_revert(gcu, dict(INCIDENT_SVC))
    check("F16 收尾：账本读不到 → 服务照拉回、不发归位命令、如实说没法确认",
          ok is False and [c for c in calls.order if c[0] == "service"] == [("service", SVC_A), ("service", SVC_B)]
          and "省电账本读不到（broker 拒绝连接：三槽均被拒）" in out and "没法确认也没法归位" in out,
          f"ok={ok} {calls.order}")
    gcu = _FakeGcu(ledger=RB_ON)
    gcu.query_field = None
    out, ok, calls = _run_revert(gcu, dict(INCIDENT_SVC))
    check("F16 收尾：控制中心不回报账本字段 → 如实说读不到，服务照拉回",
          ok is False and "省电账本读不到（控制中心没有回报这个字段）" in out
          and [c for c in calls.order if c[0] == "service"] == [("service", SVC_A), ("service", SVC_B)],
          f"ok={ok} {calls.order}")

    out, ok, calls = _run_revert(_FakeGcu(ledger=RB_ON, auto_ledger=False), dict(INCIDENT_SVC))
    check("F16 收尾：归位命令发了但账本没翻 → 不算成功，读回复核抓得住",
          ok is False and [c for c in calls.order if c[0] == "send"] == [("send", eng.GCU_ECO_OFF_CMD)]
          and "账本没有翻回（当前: " + RB_ON + "）" in out and "没能完全退回" in out, f"ok={ok} {calls.order}")

    gcu = _FakeGcu(ledger=RB_ON, auto_ledger=False,
                   replies={eng.GCU_ECO_OFF_CMD: ("发送失败", [])})
    out, ok, calls = _run_revert(gcu, dict(INCIDENT_SVC))
    check("F16 收尾：归位命令发不出去 → 如实说",
          ok is False and "归位命令发不出去（发送失败）" in out, f"ok={ok}")

    out, ok, calls = _run_revert(_FakeGcu(ledger=RB_ON), dict(SERVICES))
    check("F16 收尾：只有账本翻了（服务都在）→ 只归位账本",
          ok is True and calls.order == [("send", eng.GCU_ECO_OFF_CMD)] and "没有需要拉回的" in out,
          f"ok={ok} {calls.order}")
    out, ok, calls = _run_revert(_FakeGcu(), dict(INCIDENT_SVC))
    check("F16 收尾：只有服务停了（账本没翻）→ 只拉回服务，不发命令",
          ok is True and [c for c in calls.order if c[0] == "send"] == []
          and calls.order == [("service", SVC_A), ("service", SVC_B)]
          and "省电账本没记着开启，不用动" in out, f"ok={ok} {calls.order}")
    out, ok, calls = _run_revert(_FakeGcu(ledger="IGPU_ONLY_CONNECT_RB_AUTO"), dict(INCIDENT_SVC))
    check("F16 收尾：账本是 AUTO → 不动账本，只拉服务",
          ok is True and [c for c in calls.order if c[0] == "send"] == []
          and "没记着开启，不用动" in out, f"ok={ok}")
    out, ok, calls = _run_revert(_FakeGcu(), dict(INCIDENT_SVC), names=[])
    check("F16 收尾：名单为空（发令前一个都没在跑）→ 不拉任何服务",
          ok is True and calls.order == [] and "没有需要拉回的" in out
          and f"另有容器服务本来就不在运行（{SVC_A}、{SVC_B}）" in out, f"ok={ok} {calls.order}")

    # 通道中途断开（查询时抛异常）
    gcu = _FakeGcu(ledger=RB_ON)
    gcu.query_raises = OSError("连接被重置")
    out, ok, calls = _run_revert(gcu, dict(INCIDENT_SVC))
    check("F16 收尾：通道中途抛异常 → 不崩，账本按读不到如实说",
          ok is False and "省电账本读不到（通道异常" in out and "连接被重置" in out, f"ok={ok}")

    # ---- cmd_hybrid：半截的出口 ----
    out, rc, calls, _ = _run_hybrid(_FakeGcu(), dict(SERVICES))
    check("F16 回混合：完整 → 照旧「无需切换」，零动作",
          rc == 0 and calls.order == [] and "已在混合模式" in out and "不完整" not in out, f"rc={rc}")
    out, rc, calls, gcu = _run_hybrid(_FakeGcu(ledger=RB_ON), dict(INCIDENT_SVC))
    check("F16 回混合：事故形态 → 先拉服务、再归位账本，退出码 0",
          rc == 0 and calls.order == [("service", SVC_A), ("service", SVC_B), ("send", eng.GCU_ECO_OFF_CMD)]
          and gcu.sent == [eng.GCU_ECO_OFF_CMD]
          and "混合模式不完整：省电账本记着开启、NVIDIA 容器服务停着" in out
          and "控制中心留下的改动已撤回" in out, f"rc={rc} {calls.order}")
    out, rc, calls, gcu = _run_hybrid(_FakeGcu(ledger=RB_ON), dict(SERVICES))
    check("F16 回混合：收尾做了一半（账本没归位、服务在跑）→ 只归位账本",
          rc == 0 and calls.order == [("send", eng.GCU_ECO_OFF_CMD)]
          and "撤掉上次切省电留下的部分" in out, f"rc={rc} {calls.order}")
    out, rc, calls, gcu = _run_hybrid(_FakeGcu(), dict(INCIDENT_SVC))
    check("F16 回混合：服务停了但账本没翻 → 只拉服务（谁停着启谁），不发命令",
          rc == 0 and calls.order == [("service", SVC_A), ("service", SVC_B)]
          and gcu.sent == [], f"rc={rc} {calls.order}")
    out, rc, calls, gcu = _run_hybrid(_FakeGcu(ledger=RB_ON), dict(SERVICES), admin=False)
    check("F16 回混合：非管理员 + 只有账本要归位 → 归位不需要管理员，照做",
          rc == 0 and gcu.sent == [eng.GCU_ECO_OFF_CMD], f"rc={rc}")
    out, rc, calls, gcu = _run_hybrid(_FakeGcu(), dict(INCIDENT_SVC), admin=False)
    check("F16 回混合：非管理员 + 服务停着 → 停在服务这一步，退出码 1、零动作",
          rc == 1 and calls.order == [] and gcu.sent == [] and "需要管理员" in out, f"rc={rc}")
    out, rc, calls, gcu = _run_hybrid(_FakeGcu(ledger=RB_ON, auto_ledger=False), dict(SERVICES))
    check("F16 回混合：归位没翻 → 退出码 1，不报成功",
          rc == 1 and "账本没有翻回" in out and "已撤回" not in out, f"rc={rc}")
    gcu = _FakeGcu()
    gcu.down = "三槽均被拒"
    out, rc, calls, gcu = _run_hybrid(gcu, dict(INCIDENT_SVC))
    check("F16 回混合：通道不通、服务停着 → 服务拉回；账本读不到不硬判，退出码 1",
          rc == 1 and calls.order == [("service", SVC_A), ("service", SVC_B)]
          and "省电账本读不到" in out, f"rc={rc} {calls.order}")
    out, rc, calls, off = _run_hybrid(_FakeGcu(ledger=RB_ON), INCIDENT_SVC, st=_gone_st())
    check("F16 回混合：省电态 → 仍走原来的省电→混合编排，不进收尾",
          rc == 0 and len(calls.eco_off.calls) == 1 and calls.order == [],
          f"rc={rc} {calls.eco_off.calls}")


# ------------------------------------------------------------------ F17 界面：半截的混合模式

def f17_gui_broken():
    """界面这头：半截时徽章换警示色、凭证行点出缘由；点「混合模式」进编排；服务状态缓存。"""
    try:
        import dgpu_gui as gui
    except Exception as e:  # noqa: BLE001 —— 缺界面库就如实报失败，不静默跳过
        check("F17 界面模块可导入", False, repr(e))
        return
    import queue

    class _W:
        def __init__(self):
            self.kw = {}

        def configure(self, **kw):
            self.kw.update(kw)

    def fake_app(st, *, igpu="", services=None, direct=DIRECT_OFF):
        app = types.SimpleNamespace(
            last_st=st, switch_running=False, _paused=False, gcu_info=None, _gcu_down="",
            _gcu_direct_cache=direct, _gcu_igpu_cache=igpu, _nv_svc_cache=services,
            nvram=None, mode_badge=_W(), evidence=_W(), log_q=queue.Queue())
        app._update_switch_buttons = lambda: None
        return app

    a_stopped = {**ALL_RUNNING, SVC_A: "1"}
    whole = (" 混合模式（独显在线） ", gui.MODE_COLORS["hybrid"])
    broken_color = gui.MODE_COLORS["hybrid_broken"]

    app = fake_app(_st(), igpu=RB_ON, services=ALL_RUNNING)
    gui.App._apply_status(app, app.last_st)
    check("F17 徽章：账本记着开启 → 警示色写「混合模式（不完整）」；凭证行点出账本",
          (app.mode_badge.kw["text"], (app.mode_badge.kw["text_color"], app.mode_badge.kw["fg_color"]))
          == (" 混合模式（不完整） ", broken_color) and "不完整：省电账本记着开启" in app.evidence.kw["text"],
          f"{app.mode_badge.kw} {app.evidence.kw['text'][-40:]}")
    check("F17 徽章：警示色不是正常混合的绿",
          broken_color != gui.MODE_COLORS["hybrid"] and broken_color[0] == gui.YELLOW)

    app = fake_app(_st(), igpu=RB_OFF, services=a_stopped)
    gui.App._apply_status(app, app.last_st)
    check("F17 徽章：容器服务停着 → 不完整；凭证行只留名目、不带服务名单",
          app.mode_badge.kw["text"] == " 混合模式（不完整） "
          and app.evidence.kw["text"].endswith("不完整：NVIDIA 容器服务停着")
          and SVC_A not in app.evidence.kw["text"], app.evidence.kw["text"][-60:])

    app = fake_app(_st(), igpu=RB_ON, services=a_stopped)
    gui.App._apply_status(app, app.last_st)
    check("F17 凭证行：两样都有都列出",
          app.evidence.kw["text"].endswith("不完整：省电账本记着开启；NVIDIA 容器服务停着"),
          app.evidence.kw["text"][-70:])

    app = fake_app(_st(), igpu=RB_OFF, services=ALL_RUNNING)
    gui.App._apply_status(app, app.last_st)
    check("F17 徽章：完整 → 原文案原配色，凭证行没有「不完整」",
          (app.mode_badge.kw["text"], (app.mode_badge.kw["text_color"], app.mode_badge.kw["fg_color"]))
          == whole and "不完整" not in app.evidence.kw["text"], str(app.mode_badge.kw))

    app = fake_app(_st(), igpu=RB_ON, services=None)
    gui.App._apply_status(app, app.last_st)
    check("F17 徽章：服务状态还没查到 → 凭账本也判得出不完整",
          app.mode_badge.kw["text"] == " 混合模式（不完整） "
          and app.evidence.kw["text"].endswith("不完整：省电账本记着开启"), str(app.mode_badge.kw))

    app = fake_app(_st(), igpu="", services=None)
    gui.App._apply_status(app, app.last_st)
    check("F17 徽章：账本和服务都没到 → 不凭空报",
          app.mode_badge.kw["text"] == whole[0] and "不完整" not in app.evidence.kw["text"])

    app = fake_app(_gone_st(gcu_igpu_status=RB_ON), services=a_stopped)
    gui.App._apply_status(app, app.last_st)
    check("F17 徽章：省电态下账本记着开启、服务停着是正常形态 → 原徽章原配色",
          app.mode_badge.kw["text"] == f" {eng.MODE_LABELS['igpu_only']} "
          and app.mode_badge.kw["fg_color"] == gui.MODE_COLORS["igpu_only"][1]
          and "不完整" not in app.evidence.kw["text"], str(app.mode_badge.kw))

    # 点「混合模式」
    started = []

    class _Thread:
        def __init__(self, target=None, args=(), daemon=None):
            self.rec = [target, args, False]
            started.append(self.rec)

        def start(self):
            self.rec[2] = True

    p = _P()
    try:
        p.set(gui, "threading", types.SimpleNamespace(Thread=_Thread))
        app = fake_app(_st(), igpu=RB_ON, services=a_stopped)
        app._update_switch_buttons = lambda: None
        app._switch_worker = lambda target: None
        gui.App._apply_status(app, app.last_st)            # 每秒快照那一步：缓存注进 last_st
        gui.App.run_switch(app, "hybrid")
        logs = app.log_q.get_nowait()
        check("F17 混合模式按钮：半截时不落「已是混合模式」，进编排去撤掉那半截",
              len(started) == 1 and started[0][2] and started[0][0] is app._switch_worker
              and started[0][1] == ("hybrid",) and "不完整" in logs and "无需切换" not in logs
              and app.switch_running is True and app._paused is True, f"{started} {logs!r}")

        started.clear()
        app = fake_app(_st(), igpu=RB_OFF, services=ALL_RUNNING)
        app._update_switch_buttons = lambda: None
        app._switch_worker = lambda target: None
        gui.App._apply_status(app, app.last_st)
        gui.App.run_switch(app, "hybrid")
        logs = app.log_q.get_nowait()
        check("F17 混合模式按钮：完整 → 照旧落一行「当前已是混合模式」，不起编排",
              started == [] and logs == "[模式] 当前已是混合模式，无需切换。\n"
              and app.switch_running is False, f"{started} {logs!r}")

        started.clear()
        app = fake_app(_gone_st(gcu_igpu_status=RB_ON), services=a_stopped)
        app._update_switch_buttons = lambda: None
        app._switch_worker = lambda target: None
        gui.App._apply_status(app, app.last_st)
        gui.App.run_switch(app, "on")
        logs = app.log_q.get_nowait()
        check("F17 其它按钮的当前态拦截不变（省电态点核显省电仍落一行）",
              started == [] and logs == "[模式] 当前已是核显省电，无需切换。\n", f"{started} {logs!r}")

        # 探测线程：意图回报、容器服务状态随 GcuInfo 一起传回
        p.set(eng, "probe_gcu", lambda listen_secs=4.0: _gcu(
            connected=True, note="在线", direct_status=DIRECT_OFF, igpu_status=RB_ON))
        p.set(eng, "_service_state", lambda name: INCIDENT_SVC.get(name, "4"))
        q = queue.Queue()
        gui.App._gcu_probe_once(types.SimpleNamespace(q=q, log_q=queue.Queue()))
        msgs = []
        for _ in range(3):          # 消息不够就记 None：判成这条失败，不让整组用例崩在这里
            try:
                msgs.append(q.get_nowait())
            except queue.Empty:
                msgs.append(None)
        check("F17 探测线程：GcuInfo 之后依次传回意图回报、容器服务状态（主线程不起子进程）",
              msgs[0] is not None and msgs[0][0] == "gcuinfo" and msgs[1] == ("gcu_intent", DIRECT_OFF, RB_ON)
              and msgs[2] == ("nv_services", INCIDENT_SVC), f"{[m[0] if m else None for m in msgs]} {msgs[1:]}")
        check("F17 探测线程：三条消息之后没有多余的了", q.empty())

        # 主线程轮询：收到服务状态 → 存缓存、立刻重画
        p.set(eng, "_service_state", lambda name: dict(SERVICES).get(name, ""))
        app = fake_app(_st(), igpu=RB_OFF, services=None)
        gui.App._apply_status(app, app.last_st)
        was = app.mode_badge.kw["text"]
        app.q = queue.Queue()
        app.POLL_MS = 200
        app.root = types.SimpleNamespace(after=lambda ms, fn: None)
        app._drain_log = lambda: None
        app._apply_status = lambda st: gui.App._apply_status(app, st)   # 同一个真实方法
        app._poll = lambda: gui.App._poll(app)
        app.q.put(("nv_services", a_stopped))
        gui.App._poll(app)
        check("F17 轮询：服务状态到了 → 存缓存并重画，徽章从完整变不完整",
              was == whole[0] and app._nv_svc_cache == a_stopped
              and app.mode_badge.kw["text"] == " 混合模式（不完整） ", f"{was} → {app.mode_badge.kw['text']}")
    finally:
        p.restore()


# ------------------------------------------------------------------ 主流程

def main() -> int:
    global MARKER_FILE
    tmp = tempfile.mkdtemp(prefix="fw_marker_test_")
    MARKER_FILE = os.path.join(tmp, "fw_switch.pending")
    eng.fw_marker_path = lambda: MARKER_FILE      # 测试全程不指向真实 ProgramData
    try:
        f1_decode()
        f2_read()
        f3_hint()
        f4_state_text()
        f5_decide()
        f6_probe()
        f7_marker()
        f8_fw_call()
        f9_run_console()
        f10_remove()
        f11_recover()
        f12_entries()
        f13_remove_real_fw_call()
        f14_route()
        f15_gui()
        f16_partial_eco()
        f17_gui_broken()
    finally:
        eng.fw_marker_clear()
        for name in os.listdir(tmp):               # 单文件删：只动自己刚建的临时目录里的文件
            os.remove(os.path.join(tmp, name))
        os.rmdir(tmp)                              # 空目录才删得掉，等于顺手断言没留垃圾
    print(f"\n{'=' * 40}\n{'全部通过' if all(results) else '存在失败'}："
          f"{sum(results)}/{len(results)}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    import testguard
    testguard.install()      # 没替掉的真实动作一调就炸；落盘位置全在临时目录
    try:
        sys.exit(main())
    finally:
        testguard.uninstall()
