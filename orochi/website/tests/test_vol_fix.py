"""Tests for compose/local/vol_fix: volatility3 automagic/linux.py merged with AArch64 support (#1088).

The patched modules are loaded from the repository without touching the installed volatility3.
"""

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from volatility3.framework.layers import intel

VOL_FIX = Path(__file__).resolve().parents[3] / "compose" / "local" / "vol_fix"


def _load(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def vol_linux():
    import volatility3.framework.layers as layers_pkg

    saved = sys.modules.get("volatility3.framework.layers.arm")
    arm = _load("volatility3.framework.layers.arm", VOL_FIX / "arm.py")
    sys.modules["volatility3.framework.layers.arm"] = arm
    layers_pkg.arm = arm
    try:
        yield _load("orochi_vol_fix_linux", VOL_FIX / "linux.py")
    finally:
        if saved is None:
            sys.modules.pop("volatility3.framework.layers.arm", None)
            del layers_pkg.arm
        else:
            sys.modules["volatility3.framework.layers.arm"] = saved


class FakeSymbol:
    def __init__(self, address, count=None):
        self.address = address
        self.type = SimpleNamespace(count=count)


class FakeTable:
    def __init__(self, symbols):
        self.symbols = symbols

    def get_symbol(self, name):
        return self.symbols[name]


class FakeLayer:
    def __init__(self, context, config_path, name, metadata):
        self.config = {}
        self.destroyed = False

    def destroy(self):
        self.destroyed = True


def _run_intel_substacker(vol_linux, monkeypatch, symbols, kaslr_shift=0):
    built = {}

    class Parent:
        @staticmethod
        def find_aslr(*args, **kwargs):
            return kaslr_shift, 0

        @staticmethod
        def verify_translation_by_banner(**kwargs):
            return True

    for name in ("LinuxIntel", "LinuxIntelPAE", "LinuxIntel32e"):
        layer_cls = type(name, (FakeLayer,), {})
        monkeypatch.setattr(vol_linux.intel, name, layer_cls)

    context = SimpleNamespace(config={})
    symbols.setdefault("linux_banner", FakeSymbol(0xFFFFFFFF82000000))
    layer = vol_linux.LinuxIntelSubStacker(Parent).stack(
        context=context,
        layer_name="base",
        table=FakeTable(symbols),
        table_name="t",
        config_path="cfg",
        new_layer_name="new",
        banner=b"Linux version",
    )
    built["layer"] = layer
    built["dtb"] = context.config["cfg.page_map_offset"]
    return built


def test_stack_order_and_compat_alias(vol_linux):
    assert vol_linux.LinuxIntelVMCOREINFOStacker.stack_order < vol_linux.LinuxStacker.stack_order
    # Upstream name still importable by third party code
    assert vol_linux.LinuxIntelStacker is vol_linux.LinuxStacker


def test_x64_uses_linux_specific_intel_layer(vol_linux, monkeypatch):
    built = _run_intel_substacker(vol_linux, monkeypatch, {"init_top_pgt": FakeSymbol(0xFFFFFFFF8260A000)})
    assert type(built["layer"]).__name__ == "LinuxIntel32e"
    # No KASLR shift found: fall back to the __START_KERNEL_map translation
    assert built["dtb"] == 0x260A000


def test_x86_pae_detected_through_pkmap_count(vol_linux, monkeypatch):
    symbols = {"pkmap_count": FakeSymbol(0xC1000000, count=512), "swapper_pg_dir": FakeSymbol(0xC1A00000)}
    built = _run_intel_substacker(vol_linux, monkeypatch, symbols)
    assert type(built["layer"]).__name__ == "LinuxIntelPAE"
    assert built["dtb"] == 0x1A00000


def test_x86_without_pae(vol_linux, monkeypatch):
    built = _run_intel_substacker(vol_linux, monkeypatch, {"swapper_pg_dir": FakeSymbol(0xC1A00000)})
    assert type(built["layer"]).__name__ == "LinuxIntel"


def test_kaslr_shift_is_physical_minus_virtual(vol_linux, monkeypatch):
    virtual = 0xFFFFFFFF8260A000
    physical = 0x1E60A000
    built = _run_intel_substacker(
        vol_linux, monkeypatch, {"init_top_pgt": FakeSymbol(virtual)}, kaslr_shift=physical - virtual
    )
    assert built["dtb"] == physical


def test_virtual_to_physical_address(vol_linux):
    convert = vol_linux.LinuxIntelSubStacker.virtual_to_physical_address
    assert convert(0xFFFFFFFF81000000) == 0x1000000
    assert convert(0xC1000000) == 0x1000000
    assert vol_linux.LinuxStacker.virtual_to_physical_address(0xFFFFFFFF81000000) == 0x1000000


def test_vmcoreinfo_dtb_uses_intel_translation(vol_linux):
    vmcoreinfo = {"SYMBOL(swapper_pg_dir)": 0xFFFFFFFF8260A000}
    dtb = vol_linux.LinuxIntelVMCOREINFOStacker._vmcoreinfo_get_dtb(vmcoreinfo, 0x1000000, 0x5000000)
    assert dtb == 0x260A000 - 0x1000000 + 0x5000000


def test_never_stacks_on_translated_layers(vol_linux):
    context = SimpleNamespace(layers={"l": object.__new__(intel.Intel32e)})
    assert vol_linux.LinuxStacker.stack(context, "l") is None
    assert vol_linux.LinuxIntelVMCOREINFOStacker.stack(context, "l") is None


def test_arm_52bit_detection_and_va_range():
    """Verify arm.py 52-bit VA detection (_ttb_bitsize >= 52) and full VA range sizing."""
    import importlib.util
    from pathlib import Path

    arm_path = Path("compose/local/vol_fix/arm.py")
    spec = importlib.util.spec_from_file_location("orochi_vol_fix_arm", arm_path)
    arm_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(arm_mod)

    dummy = object.__new__(arm_mod.AArch64)
    dummy._virtual_addr_space = 1
    dummy._ttb_bitsize = 39
    assert dummy._get_virtual_addr_range() == (0xFFFFFF8000000000, 0xFFFFFFFFFFFFFFFF)

    dummy._ttb_bitsize = 48
    assert dummy._get_virtual_addr_range() == (0xFFFF000000000000, 0xFFFFFFFFFFFFFFFF)

    dummy._virtual_addr_space = 0
    dummy._ttb_bitsize = 39
    assert dummy._get_virtual_addr_range() == (0, 0x7FFFFFFFFF)

    # Ensure 52-bit detection expression is non-inverted
    src = arm_path.read_text()
    assert "self._is_52bits = self._ttb_bitsize >= 52" in src
    assert "ta_width = self._ta_51_x_bits[0] - self._ta_51_x_bits[1] + 1" in src


class FakeASLRPointer:
    def __init__(self, value):
        self.value = value
        self.vol = SimpleNamespace(size=8, data_format=SimpleNamespace(byteorder="little"))

    def cast(self, kind, **kwargs):
        if kind == "bytes":
            return self.value.to_bytes(8, "little")
        return self.value


class FakeASLRTask(SimpleNamespace):
    def has_member(self, name):
        return hasattr(self, name)


class FakeASLRContext:
    def __init__(self, candidates):
        self.candidates = candidates
        self.init_task = 0xFFFFFFC081200000
        self.init_files = self.init_task + 0x9000
        self.symbols = {
            "init_task": FakeSymbol(self.init_task),
            "init_files": FakeSymbol(self.init_files),
            "init_mm": FakeSymbol(self.init_task + 0x1000),
        }

        class SymbolSpace(dict):
            def get_symbol(space, name):
                return self.symbols[name.split("!")[-1]]

        self.symbol_space = SymbolSpace(t=SimpleNamespace(config={}))
        self.layers = {"base": SimpleNamespace(scan=lambda **kwargs: iter(candidates))}

    def module(self, *args):
        return SimpleNamespace(
            get_type=lambda _: SimpleNamespace(relative_child_offset=lambda _: 0),
            get_symbol=self.symbols.__getitem__,
            object=lambda **kwargs: self.candidates[kwargs["offset"]],
        )


def _aslr_task(pointer, files, parent=None, tgid=0):
    return FakeASLRTask(
        pid=0,
        tgid=tgid,
        active_mm=FakeASLRPointer(0),
        files=FakeASLRPointer(files),
        real_parent=FakeASLRPointer(pointer),
        parent=FakeASLRPointer(pointer if parent is None else parent),
        group_leader=FakeASLRPointer(pointer),
    )


@pytest.mark.parametrize("shift", [0, 0x200000])
def test_arm64_aslr_corroborates_self_pointers(vol_linux, shift):
    ctx = FakeASLRContext({})
    physical = 0x1200000
    ctx.candidates[physical] = _aslr_task(ctx.init_task + shift, ctx.init_files + 0x58040)
    find = vol_linux.LinuxStacker.find_aslr
    assert find(ctx, "t", "base", arm64=True) == (physical - ctx.init_task, shift)
    # Intel's historical fallback remains unchanged.
    assert find(ctx, "t", "base") == (0, 0)


@pytest.mark.parametrize("case", ["disagreement", "no_tgid", "nonzero_tgid", "unaligned", "ambiguous", "null"])
def test_arm64_aslr_rejects_uncorroborated_candidates(vol_linux, case):
    ctx = FakeASLRContext({})
    task = _aslr_task(ctx.init_task, ctx.init_files + 0x58040)
    if case == "disagreement":
        task.parent = FakeASLRPointer(ctx.init_task + 0x1000)
    elif case == "no_tgid":
        del task.tgid
    elif case == "nonzero_tgid":
        task.tgid = 1
    elif case == "unaligned":
        task = _aslr_task(ctx.init_task + 1, ctx.init_files + 0x58040)
    elif case == "null":
        task = _aslr_task(0, ctx.init_files + 0x58040)
    elif case == "ambiguous":
        ctx.candidates[0x1300000] = task
    ctx.candidates[0x1200000] = task
    assert vol_linux.LinuxStacker.find_aslr(ctx, "t", "base", arm64=True) is None


def test_arm64_aslr_preserves_existing_files_shift(vol_linux):
    ctx = FakeASLRContext({})
    ctx.candidates[0x1200000] = _aslr_task(ctx.init_task, ctx.init_files + 0x200000)
    expected = (0x1200000 - ctx.init_task, 0x200000)
    assert vol_linux.LinuxStacker.find_aslr(ctx, "t", "base") == expected
    assert vol_linux.LinuxStacker.find_aslr(ctx, "t", "base", arm64=True) == expected


@pytest.mark.parametrize("shifts", [None, (0, 0), (-0xFFFFFFC081300000, 0)])
def test_arm64_substacker_rejects_missing_or_invalid_dtb(vol_linux, shifts):
    class Parent:
        @staticmethod
        def find_aslr(*args, **kwargs):
            assert kwargs["arm64"]
            return shifts

    ctx = SimpleNamespace(config={}, layers={"base": SimpleNamespace(is_valid=lambda *_: False)})
    table = FakeTable({"swapper_pg_dir": FakeSymbol(0xFFFFFFC081200000)})
    result = vol_linux.LinuxAArch64SubStacker(Parent).stack(
        ctx, "base", table, "t", "cfg", "new", b"Linux version"
    )
    assert result is None
    assert ctx.config == {}
