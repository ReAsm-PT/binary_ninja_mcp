"""不启动插件和自动安装流程的 Luoshu 接口契约测试。"""

import importlib.util
import pathlib
import sys
import tempfile
import types
import unittest
import weakref
from unittest.mock import patch

sys.modules.setdefault("binaryninja", types.SimpleNamespace())
MODULE = pathlib.Path(__file__).resolve().parents[1] / "plugin/server/luoshu_api.py"
SPEC = importlib.util.spec_from_file_location("luoshu_api_under_test", MODULE)
api_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api_module)


class Raw:
    start = 0

    def __init__(self, data):
        self.data = data

    def __len__(self):
        return len(self.data)

    def read(self, offset, length):
        return self.data[offset:offset + length]


class View:
    start = 0x4000

    def __init__(self, path):
        self.file = types.SimpleNamespace(filename=path + ".bndb", original_filename=path, raw=Raw(b"abcdefgh"))
        self.segments = [types.SimpleNamespace(start=0x4000, end=0x4010, data_offset=0, data_length=8)]
        self.comments = {}

    def get_data_offset_for_address(self, address):
        return address - self.start if self.start <= address < self.start + 8 else None

    def get_functions_containing(self, address):
        return []

    def set_comment_at(self, address, text):
        self.comments[address] = text


class Operations:
    def __init__(self, views):
        self._views_by_id = {str(i): weakref.ref(v) for i, v in enumerate(views)}
        self.current_view = views[0]

    def list_open_binaries(self):
        return []


class LuoshuApiTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.directory.name) / "target.so"
        self.path.write_bytes(b"abcdefgh")
        self.view = View(str(self.path))
        self.ops = Operations([self.view])
        self.api = api_module.LuoshuApi(self.ops)

    def tearDown(self):
        self.directory.cleanup()

    def call(self, command, **args):
        return self.api.dispatch({"schema": "luoshu.bn.v1", "command": command, **args})

    def test_identity_and_point_mapping(self):
        snapshot = self.call("snapshot")
        self.assertEqual(snapshot["identity_status"], "verified_raw_and_file")
        self.assertEqual(len(snapshot["sha256"]), 64)
        point = self.call("resolve_point", address_type="file_offset", address="0x3", view_id=snapshot["view_id"])
        self.assertEqual(point["segments"][0]["start"], "0x4003")
        bss = self.call("resolve_point", address_type="bn_address", address="0x400a")
        self.assertEqual(bss["code"], "address_mapping_unavailable")
        self.view.file.raw.data = b"different"
        changed = self.call("snapshot")
        self.assertIsNone(changed["sha256"])
        self.assertNotEqual(changed["revision"], snapshot["revision"])

    def test_multiview_does_not_switch_current(self):
        other = View(str(self.path.parent / "other" / "target.so"))
        self.ops._views_by_id["second"] = weakref.ref(other)
        targets = self.call("list_binaries")["targets"]
        self.assertEqual(len(set(t["view_id"] for t in targets)), 2)
        self.assertEqual(self.call("snapshot")["code"], "target_required")
        selected = self.call("snapshot", view_id=targets[1]["view_id"])
        self.assertEqual(selected["database_file"], other.file.filename)
        self.assertIs(self.ops.current_view, self.view)

    def test_restart_close_and_replacement_invalidate_target(self):
        snapshot = self.call("snapshot")
        self.assertEqual(self.call("snapshot", session_id="old-service")["code"], "stale_session")
        replacement = View(str(self.path))
        self.ops._views_by_id["0"] = weakref.ref(replacement)
        self.assertEqual(self.call("snapshot", view_id=snapshot["view_id"])["code"], "target_required")
        del self.ops._views_by_id["0"]
        self.assertEqual(self.call("snapshot")["code"], "target_required")

    def test_overlap_and_revision_are_rejected(self):
        snapshot = self.call("snapshot")
        self.view.segments.append(types.SimpleNamespace(start=0x5000, end=0x5008, data_offset=0, data_length=8))
        self.view.get_data_offset_for_address = lambda ea: ea & 7
        self.assertEqual(self.call("resolve_point", address_type="file_offset", address="0x3")["code"], "address_mapping_unavailable")
        self.assertEqual(self.call("snapshot", revision=snapshot["revision"])["code"], "stale_view")

    def test_annotation_does_not_save_input(self):
        before = self.path.read_bytes()
        result = self.call("set_cmt", address="0x4000", text="observed")
        self.assertTrue(result["modified_database"])
        self.assertFalse(result["saved_to_original"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.view.comments[0x4000], "observed")

    def test_invalid_protocol_and_arguments(self):
        self.assertEqual(self.api.dispatch({})["code"], "protocol_error")
        self.assertEqual(self.call("disasm", address=0x4000)["code"], "invalid_argument")
        self.assertEqual(self.call("disasm", address="0x4000", limit=5000)["code"], "invalid_argument")
        self.assertEqual(api_module.number("18446744073709551615"), 2**64 - 1)
        with self.assertRaises(api_module.LuoshuError):
            api_module.number("18446744073709551616")

    def test_unreadable_input_remains_unknown(self):
        with patch("builtins.open", side_effect=PermissionError("locked")):
            snapshot = self.call("snapshot")
        self.assertTrue(snapshot["ok"])
        self.assertIsNone(snapshot["sha256"])
        self.assertEqual(snapshot["identity_status"], "unknown")

    def test_il_budget_and_ssa_do_not_silently_fallback(self):
        function = types.SimpleNamespace(name="large", start=0x4000, highest_address=0x14000)
        self.view.get_functions_containing = lambda address: [function]
        self.assertEqual(self.call("il", address="0x4000")["code"], "resource_limit")
        function.highest_address = 0x4007
        function.llil = types.SimpleNamespace(ssa_form=None, instructions=[], instruction_count=0)
        self.assertEqual(self.call("il", address="0x4000", level="invalid")["code"], "invalid_argument")
        self.assertEqual(self.call("il", address="0x4000", level="llil", ssa=True)["code"], "unsupported_capability")
        result = self.call("il", address="0x4000", level="llil")
        self.assertTrue(result["ok"])
        self.assertEqual(result["level"], "llil")
        self.assertFalse(result["ssa"])


if __name__ == "__main__":
    unittest.main()
