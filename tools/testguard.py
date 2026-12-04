r"""测试护栏：测试跑在真机上，没被用例显式替掉的「真实动作」一律在这里拦下。

2026-12-04 事故：回归用例的控制中心探测是离线替身，新加的省电改道逻辑接手后走到
「非管理员 → 提权重来」，那一行是真实的 runas；本机静默提权，拉起了真的
--eco on --yes。同一轮里变异检验脚本没走 main()，把固件事务标记写进了真实的
ProgramData。两件事一个根因：隔离靠每个用例自己记得替，漏一个就是真机动作。

所以改成默认拒绝。install() 之后：

会改变机器状态的入口，一调就抛 AssertionError（用例没替掉它是用例的错，不是护栏的）：
  - 提权重来：引擎两处 relaunch 函数，连最底层 shell32.ShellExecuteW 的 runas 一起拦
  - 按映像名结束进程（kill_by_name）、启停服务（_set_service）
  - _run_console 里的写命令：taskkill、sc start|stop|config|create|delete、
    net start|stop、shutdown、pnputil 的增删启停重启、reg 写、bcdedit
  - 向控制中心发布控制命令（gcu_mqtt_command：目的仍是真实的 127.0.0.1:13688
    且不是 GETSTATUS 查询）
  - 真实固件入口（_load_wmi → wmi.dll）

只读的放行：sc query、tasklist、pnputil /enum-*、nvidia-smi -L、GETSTATUS 查询，
以及目的端口已被用例改成假 broker 的 MQTT 调用。

落盘位置指到临时目录，不碰真实文件：
  - app_base_dir（settings.json、logs/ 都挂在它下面）
  - fw_marker_path（固件事务标记，真实位置在 %ProgramData%\GpuModeSwitcher）
  - RunOnce 补账登记改写到测试专用的注册表键

用例仍然可以用 _P.set / 直接赋值把入口换成自己的替身——那是在用例存续期内的显式
覆盖。确实要碰真实入口的用例（如 kill_by_name 对不存在进程名的返回码）用
with allow("kill_by_name"): 临时放行。uninstall() 全部还原并清掉临时目录。

用法（各测试脚本入口）：
    import testguard
    testguard.install()
    sys.exit(main())

selfcheck() 是护栏自己的单测：拦的拦得住、放的放得行，全程不执行任何真实命令
（连「验证最底层提权入口被拦」都只比对对象身份，不调用——万一没拦住就真提权了）。
"""

import ctypes
import os
import sys
import tempfile
import winreg

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dgpu_detective as eng  # noqa: E402

REAL_MQTT_HOST, REAL_MQTT_PORT = "127.0.0.1", 13688
TEST_RUNONCE_KEY = r"Software\GpuModeSwitcherTestGuard\RunOnce"

# 控制台命令里会改变状态的：命令名 → 判定写参数。没列到的命令放行
#（tasklist、sc query、pnputil /enum-*、nvidia-smi 这类只读的很多，按名单拦）
_CONSOLE_WRITES = {
    "taskkill": lambda a: True,
    "sc": lambda a: any(x in a for x in ("start", "stop", "config", "create", "delete")),
    "net": lambda a: any(x in a for x in ("start", "stop")),
    "shutdown": lambda a: True,
    "bcdedit": lambda a: True,          # 本项目不碰引导配置，出现即拦
    "reg": lambda a: any(x in a for x in ("add", "delete", "import", "restore", "unload")),
    "pnputil": lambda a: any(x.startswith((
        "/remove", "/disable", "/enable", "/restart", "/add", "/delete",
        "/export", "/import", "/scan")) for x in a),
}

_GUARDED = ("relaunch_elevated_eco", "_relaunch_elevated", "kill_by_name", "_set_service",
            "_load_wmi", "_run_console", "gcu_mqtt_command", "app_base_dir",
            "fw_marker_path", "RUNONCE_KEY")
_state = {"installed": False, "dir": None, "saved": {}, "wrappers": {}}
_calls = []          # 被拦下的调用留痕 (入口名, 参数摘要)，排障用
# 落盘位置的三项不许放行：放行它们 = 把测试输出写回真实位置
_LOCATION = ("app_base_dir", "fw_marker_path", "RUNONCE_KEY")


class GuardBlocked(AssertionError):
    """护栏拦下了真实动作。继承 AssertionError：既是要炸的信号，用例也能单独识别。"""


def _boom(name):
    def hit(*args, **kwargs):
        _calls.append((name, repr(args)[:160]))
        raise GuardBlocked(
            f"测试护栏：用例没有替掉真实动作「{name}」，已拦下（没碰真机）。"
            f"给它换替身；确认要碰真机就用 with testguard.allow({name!r}):")
    return hit


def _console_gate(cmd, timeout=60.0):
    """_run_console 的护栏外壳：写命令拦下，其余交给原件。"""
    name = os.path.basename(str(cmd[0]) if cmd else "").lower()
    if name.endswith(".exe"):
        name = name[:-4]
    judge = _CONSOLE_WRITES.get(name)
    if judge and judge([str(x).lower() for x in cmd[1:]]):
        _calls.append(("_run_console", " ".join(map(str, cmd))[:160]))
        raise GuardBlocked(
            f"测试护栏：用例想跑会改变机器状态的命令「{' '.join(map(str, cmd))[:120]}」，"
            "已拦下（没碰真机）。")
    return _state["saved"]["_run_console"](cmd, timeout)


def _mqtt_gate(payload, listen_secs=8.0, stop_keys=()):
    """gcu_mqtt_command 的护栏外壳：GETSTATUS 查询、或目的已是假 broker 的放行。"""
    text = str(payload)
    real_target = (eng.GCU_MQTT_HOST == REAL_MQTT_HOST and eng.GCU_MQTT_PORT == REAL_MQTT_PORT)
    if not real_target or text.strip() == eng.GCU_GETSTATUS_CMD:
        return _state["saved"]["gcu_mqtt_command"](payload, listen_secs, stop_keys)
    _calls.append(("gcu_mqtt_command", text[:160]))
    raise GuardBlocked(
        f"测试护栏：用例没替掉向真实控制中心发布控制命令（{text[:80]}），已拦下（没碰真机）。")


def _shell_execute_gate(*args, **kwargs):
    """shell32.ShellExecuteW 的护栏外壳：runas 拦（提权拉起真实进程的唯一入口）。"""
    verb = args[1] if len(args) > 1 else kwargs.get("lpOperation")
    if str(verb).lower() == "runas":
        _calls.append(("ShellExecuteW(runas)", repr(args[2:4])[:160]))
        raise GuardBlocked(
            "测试护栏：用例想提权拉起真实进程（ShellExecuteW runas），已拦下（没碰真机）。")
    return _state["saved"]["ShellExecuteW"](*args, **kwargs)


def _shell_lib():
    return ctypes.windll.shell32


def install() -> str:
    """装上护栏，返回临时目录。重复调用无副作用。"""
    if _state["installed"]:
        return _state["dir"].name
    saved = _state["saved"]
    for name in _GUARDED:
        saved[name] = getattr(eng, name)
    wrappers = _state["wrappers"]
    wrappers.update({
        "relaunch_elevated_eco": _boom("relaunch_elevated_eco"),
        "_relaunch_elevated": _boom("_relaunch_elevated"),
        "kill_by_name": _boom("kill_by_name"),
        "_set_service": _boom("_set_service"),
        "_load_wmi": _boom("_load_wmi"),
        "_run_console": _console_gate,
        "gcu_mqtt_command": _mqtt_gate,
    })
    for name, wrapper in wrappers.items():
        setattr(eng, name, wrapper)
    _state["dir"] = d = tempfile.TemporaryDirectory(prefix="dgpu_testguard_")
    eng.app_base_dir = lambda: d.name
    eng.fw_marker_path = lambda: os.path.join(d.name, "fw_switch.pending")
    eng.RUNONCE_KEY = TEST_RUNONCE_KEY
    # 最底层提权入口。ctypes.windll.shell32 是缓存实例，函数指针存在实例 __dict__ 里，
    # 赋值即覆盖属性查找；卸载时写回原件
    lib = _shell_lib()
    if "ShellExecuteW" not in lib.__dict__:
        lib.ShellExecuteW          # 触发惰性取真实函数指针，存进实例 __dict__
    saved["ShellExecuteW"] = lib.__dict__["ShellExecuteW"]
    lib.__dict__["ShellExecuteW"] = _shell_execute_gate
    _state["installed"] = True
    return d.name


def uninstall() -> None:
    """全部还原；清掉临时目录与测试注册表键（都是护栏自己建的）。"""
    if not _state["installed"]:
        return
    saved = _state["saved"]
    for name in _GUARDED:
        setattr(eng, name, saved[name])
    _shell_lib().__dict__["ShellExecuteW"] = saved["ShellExecuteW"]
    for key in (TEST_RUNONCE_KEY, TEST_RUNONCE_KEY.rsplit("\\", 1)[0]):   # 子键删了才能删父键
        try:
            winreg.DeleteKeyEx(winreg.HKEY_CURRENT_USER, key)
        except FileNotFoundError:
            pass
        except OSError:
            pass                  # 父键下还有别的东西就不动它（只清护栏自己建的）
    _state["dir"].cleanup()
    _state.update(installed=False, dir=None, saved={}, wrappers={})


class allow:
    """临时放行若干「会动手」的入口：with allow("kill_by_name"): …
    放行期间调用真的会碰真机，只给确认无害的用例用。落盘位置的三项不放行。"""

    def __init__(self, *names):
        for n in names:
            if n in _LOCATION:
                raise KeyError(f"「{n}」是落盘位置，护栏不放行（测试输出不许写回真实位置）")
            if n not in _GUARDED:
                raise KeyError(f"护栏不管「{n}」，无可放行")
        self.names = names

    def __enter__(self):
        if not _state["installed"]:
            raise RuntimeError("护栏没装，无从放行")
        for n in self.names:
            setattr(eng, n, _state["saved"][n])
        return self

    def __exit__(self, *_exc):
        for n in self.names:
            setattr(eng, n, _state["wrappers"][n])
        return False


def calls() -> list:
    """被拦下的调用留痕。"""
    return list(_calls)


def reset_calls():
    _calls.clear()


def selfcheck() -> tuple[int, int]:
    """护栏自检：拦的拦得住、放的放得行。全程不执行真实命令。返回 (通过数, 总数)。"""
    results = []

    def check(name, ok, detail=""):
        results.append(bool(ok))
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))

    def blocked(fn, *a):
        try:
            fn(*a)
        except GuardBlocked as e:
            return True, str(e)[5:75]
        return False, "没拦住"

    if not _state["installed"]:
        print("FAIL  护栏自检要求先 install()")
        return 0, 1
    saved = _state["saved"]

    # 一调就炸的入口。调用前先比对身份：万一护栏没装上，不能拿真机去验
    for name, label, args in (
        ("relaunch_elevated_eco", "提权重来（省电路线）", (" --yes",)),
        ("_relaunch_elevated", "提权重来（固件 / 救回路线）", ("--fw remove",)),
        ("kill_by_name", "按映像名结束进程", ("notepad.exe",)),
        ("_set_service", "启停服务", ("NVDisplay.ContainerLocalSystem", False)),
        ("_load_wmi", "真实固件入口", ()),
        ("_run_console", "控制台命令外壳", (["taskkill", "/F", "/IM", "x.exe"],)),
        ("gcu_mqtt_command", "控制中心命令外壳", (eng.GCU_ECO_ON_CMD,)),
    ):
        if getattr(eng, name) is not _state["wrappers"].get(name):
            check(f"护栏拦：{label}", False, "入口上不是护栏外壳——没装上或被别处换掉了，不调用")
            continue
        ok, why = blocked(getattr(eng, name), *args)
        check(f"护栏拦：{label}", ok, why)

    # 最底层提权入口：只比对身份，不调用
    got = _shell_lib().ShellExecuteW
    check("护栏拦：最底层 ShellExecuteW 已是护栏外壳（按身份比对，不调用）",
          got is _shell_execute_gate and saved["ShellExecuteW"] is not _shell_execute_gate)
    # 外壳本身的分派：原件换记录器，验 runas 拦、其它动词放
    real = saved["ShellExecuteW"]
    seen = []
    saved["ShellExecuteW"] = lambda *a: (seen.append(a[1]), 42)[1]
    try:
        ok, why = blocked(_shell_execute_gate, None, "runas", "cmd.exe", "/c x", None, 1)
        check("外壳分派：runas 拦下、不触达原件", ok and not seen)
        rc = _shell_execute_gate(None, "open", "x.txt", None, None, 1)
        check("外壳分派：其它动词放行", rc == 42 and seen == ["open"])
    finally:
        saved["ShellExecuteW"] = real

    # _run_console：原件换记录器，各种命令的拦 / 放
    ran = []
    real_console = saved["_run_console"]
    saved["_run_console"] = lambda cmd, timeout=60.0: (ran.append(cmd), (0, ""))[1]
    try:
        for cmd, want_block in (
            (("taskkill", "/F", "/IM", "x.exe"), True),
            (("taskkill.exe", "/F", "/T", "/PID", "123"), True),
            (("sc", "stop", "NVContainerLocalSystem"), True),
            (("sc", "start", "NVContainerLocalSystem"), True),
            (("sc", "query", "GCUBridge"), False),
            (("tasklist", "/FO", "CSV", "/NH"), False),
            (("pnputil", "/enum-devices", "/connected"), False),
            (("pnputil", "/restart-device", "PCI\\VEN_10DE&DEV_1"), True),
            (("pnputil", "/scan-devices",), True),
            (("shutdown", "/r", "/t", "0"), True),
            (("C:\\Windows\\System32\\nvidia-smi.exe", "-L"), False),
        ):
            ran.clear()
            try:
                eng._run_console(list(cmd))
                got_block, why = False, ""
            except GuardBlocked as e:
                got_block, why = True, str(e)[5:60]
            check(f"控制台命令{'拦' if want_block else '放'}：{' '.join(cmd)[:60]}",
                  got_block == want_block and bool(ran) == (not want_block),
                  why + (" 真执行了" if ran else ""))
    finally:
        saved["_run_console"] = real_console

    # MQTT：原件换记录器（放行项也不真发）
    sent = []
    real_mqtt = saved["gcu_mqtt_command"]
    saved["gcu_mqtt_command"] = lambda payload, listen, stop: (sent.append(payload), ("ok", []))[1]
    host, port = eng.GCU_MQTT_HOST, eng.GCU_MQTT_PORT
    try:
        eng.GCU_MQTT_HOST, eng.GCU_MQTT_PORT = REAL_MQTT_HOST, REAL_MQTT_PORT
        for label, payload in (("省电命令", eng.GCU_ECO_ON_CMD),
                               ("重启命令", eng.GCU_DIRECT_RESTART_CMD),
                               ("直连命令", eng.GCU_DIRECT_IGPU_CMD)):
            ok, why = blocked(eng.gcu_mqtt_command, payload)
            check(f"护栏拦：向真实控制中心发布{label}", ok, why)
        sent.clear()
        eng.gcu_mqtt_command(eng.GCU_GETSTATUS_CMD)
        check("护栏放：GETSTATUS 只读查询", sent == [eng.GCU_GETSTATUS_CMD])
        eng.GCU_MQTT_PORT = 1               # 用例把目的改成假 broker
        sent.clear()
        eng.gcu_mqtt_command(eng.GCU_ECO_ON_CMD)
        check("护栏放：目的端口不是真实控制中心（假 broker）", sent == [eng.GCU_ECO_ON_CMD])
    finally:
        eng.GCU_MQTT_HOST, eng.GCU_MQTT_PORT = host, port
        saved["gcu_mqtt_command"] = real_mqtt

    # 落盘位置全在临时目录
    tmp = _state["dir"].name
    eng.fw_marker_write("start", dgpu_id="护栏自检", nv_running=[], nv_stopped=False,
                        acpi_on=False, quiet_until=0)
    marker = eng.fw_marker_read() or {}
    check("落盘隔离：固件事务标记写在临时目录",
          os.path.dirname(eng.fw_marker_path()) == tmp and marker.get("dgpu_id") == "护栏自检",
          eng.fw_marker_path())
    eng.fw_marker_clear()
    eng.save_setting("selfcheck", 1)
    check("落盘隔离：settings.json 写在临时目录",
          os.path.dirname(eng.settings_path()) == tmp
          and eng.load_settings().get("selfcheck") == 1, eng.settings_path())
    check("落盘隔离：切换留档目录在临时目录",
          os.path.dirname(eng.eco_log_path("selfcheck")) == os.path.join(tmp, "logs"))

    def runonce_names(key_path) -> frozenset:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as k:
                return frozenset(winreg.EnumValue(k, i)[0] for i in range(winreg.QueryInfoKey(k)[1]))
        except OSError:
            return frozenset()

    real_key = saved["RUNONCE_KEY"]
    before = runonce_names(real_key)
    ok = eng.runonce_set_reconcile()
    n_test = len(runonce_names(TEST_RUNONCE_KEY))
    after = runonce_names(real_key)
    check("落盘隔离：RunOnce 登记写进测试键、真实的自启项前后一致",
          ok is True and n_test == 1 and after == before,
          f"测试键值数={n_test} 真实键{'有变化' if after != before else '没动'}")
    eng.runonce_clear_reconcile()
    check("落盘隔离：清补账登记动的也是测试键",
          runonce_names(TEST_RUNONCE_KEY) == frozenset() and runonce_names(real_key) == before)

    # allow()：期间是原件，退出后护栏回来
    with allow("kill_by_name", "_run_console"):
        inside = (eng.kill_by_name is saved["kill_by_name"]
                  and eng._run_console is saved["_run_console"])
    ok1, _ = blocked(eng.kill_by_name, "x.exe")
    ok2, _ = blocked(eng._run_console, ["taskkill", "/F", "/IM", "x.exe"])
    check("allow()：期间放行、退出即恢复护栏", inside and ok1 and ok2)
    try:
        allow("没有这个入口")
        bad_key = False
    except KeyError:
        bad_key = True
    check("allow()：护栏不管的名字直接报错", bad_key)

    n_ok = sum(results)
    print(f"--- 护栏自检 {n_ok}/{len(results)} PASS ---")
    return n_ok, len(results)


if __name__ == "__main__":
    # 直接跑这个文件就是自检。卸在 finally 里：测试注册表键和临时目录是自检期间建的，
    # 不卸就留在机器上
    install()
    try:
        n_ok, n = selfcheck()
    finally:
        uninstall()
    sys.exit(0 if n_ok == n else 1)
