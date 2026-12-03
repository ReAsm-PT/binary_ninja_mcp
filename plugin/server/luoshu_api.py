"""Luoshu 的固定视图接口；不切换共享 current_view，不保存原始文件。"""

import hashlib
import json
import os
import re
import threading
import time
import uuid
import weakref

import binaryninja as bn


class LuoshuError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def number(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})", value):
        raise LuoshuError("invalid_argument", "地址必须是十六进制或十进制字符串")
    result = int(value, 16 if value.lower().startswith("0x") else 10)
    if not 0 <= result < 2**64:
        raise LuoshuError("invalid_argument", "地址超出 64 位范围")
    return result


class LuoshuApi:
    def __init__(self, operations):
        self.operations = operations
        self.session_id = str(uuid.uuid4())
        self.views = {}
        self.revisions = {}

    def targets(self):
        self.operations.list_open_binaries()
        live = {}
        result = []
        for internal_id, ref in list(self.operations._views_by_id.items()):
            view = ref()
            if view is None:
                continue
            previous = self.views.get(internal_id)
            token = previous[0] if previous and previous[1]() is view else str(uuid.uuid4())
            live[internal_id] = (token, weakref.ref(view))
            result.append({"view_id": token, "filename": str(view.file.filename),
                           "active": view is self.operations.current_view})
        self.views = live
        return result

    def view(self, request):
        targets = self.targets()
        token = request.get("view_id", "")
        if not token and len(targets) == 1:
            token = targets[0]["view_id"]
        for value, ref in self.views.values():
            if value == token and ref() is not None:
                return token, ref()
        raise LuoshuError("target_required", "请通过 bn_list_binaries 获取并指定有效的 view_id")

    def snapshot(self, token, view):
        arch = getattr(view, "arch", None)
        architecture = getattr(arch, "name", "unknown")
        byte_order = {"LittleEndian": "little", "BigEndian": "big"}.get(
            getattr(getattr(arch, "endianness", None), "name", "unknown"))
        segments = [{"start": hex(s.start), "end": hex(s.end),
                     "file_offset": hex(s.data_offset), "file_size": hex(s.data_length)}
                    for s in view.segments]
        layout = hashlib.sha256(json.dumps(segments, sort_keys=True).encode()).hexdigest()
        raw = view.file.raw
        digest = hashlib.sha256()
        deadline = time.monotonic() + 5
        # 使用当前 raw 视图和原始磁盘内容相互核验；数据库摘要不能替代输入摘要。
        original = str(view.file.original_filename or "")
        sha = None
        raw_sha = None
        if raw is not None and len(raw) <= 512 * 1024 * 1024:
            for offset in range(0, len(raw), 1024 * 1024):
                if time.monotonic() > deadline:
                    raise LuoshuError("timeout", "输入身份核验超时")
                chunk = raw.read(raw.start + offset, min(1024 * 1024, len(raw) - offset))
                if len(chunk) != min(1024 * 1024, len(raw) - offset):
                    raise LuoshuError("identity_unknown", "无法完整读取输入视图")
                digest.update(chunk)
            raw_sha = digest.hexdigest()
            if original and not original.lower().endswith(".bndb") and os.path.isfile(original):
                disk = hashlib.sha256()
                try:
                    with open(original, "rb") as source:
                        if os.fstat(source.fileno()).st_size == len(raw):
                            while True:
                                if time.monotonic() > deadline:
                                    raise LuoshuError("timeout", "输入身份核验超时")
                                chunk = source.read(1024 * 1024)
                                if not chunk:
                                    break
                                disk.update(chunk)
                            if disk.hexdigest() == raw_sha:
                                sha = raw_sha
                except OSError:
                    # 原始文件不可读时只保留视图信息，不能推定输入身份。
                    sha = None
        revision = hashlib.sha256((layout + str(raw_sha) + str(sha) + original + architecture + str(byte_order) + str(self.revisions.get(token, 0))).encode()).hexdigest()
        return {"ok": True, "provider": "binaryninja", "session_id": self.session_id,
                "view_id": token, "revision": revision, "input_file": original,
                "database_file": str(view.file.filename), "sha256": sha,
                "architecture": architecture,
                "byte_order": byte_order,
                "machine": {"aarch64": 183, "aarch64_be": 183, "armv7": 40, "thumb2": 40,
                            "x86": 3, "x86_64": 62}.get(architecture),
                "capabilities": ["snapshot", "resolve_point", "function", "disasm", "pseudocode",
                                 "xrefs", "il", "cfg", "navigate", "set_cmt", "set_name"],
                "identity_status": "verified_raw_and_file" if sha else "unknown",
                "imagebase": hex(view.start), "segment_layout_sha256": layout,
                "segments": [], "point_mapping_required": True}

    @staticmethod
    def point(view, kind, address):
        candidates = set()
        for segment in view.segments:
            if kind == "file_offset" and segment.data_offset <= address < segment.data_offset + segment.data_length:
                ea = segment.start + address - segment.data_offset
                if ea < segment.end and view.get_data_offset_for_address(ea) == address:
                    candidates.add((ea, address))
            elif kind == "bn_address" and segment.start <= address < min(segment.end, segment.start + segment.data_length):
                offset = segment.data_offset + address - segment.start
                if view.get_data_offset_for_address(address) == offset:
                    candidates.add((address, offset))
        if len(candidates) != 1:
            raise LuoshuError("address_mapping_unavailable", "该地址没有唯一的文件后备映射")
        ea, offset = next(iter(candidates))
        return {"start": hex(ea), "end": hex(ea + 1), "file_offset": hex(offset), "file_size": "0x1"}

    def dispatch(self, request):
        try:
            if not isinstance(request, dict) or request.get("schema") != "luoshu.bn.v1":
                raise LuoshuError("protocol_error", "不支持的 Luoshu 接口版本")
            if request.get("session_id") and request["session_id"] != self.session_id:
                raise LuoshuError("stale_session", "Binary Ninja 服务已重启，请重新连接")
            command = request.get("command")
            if command == "list_binaries":
                return {"ok": True, "schema": "luoshu.bn.v1", "session_id": self.session_id,
                        "targets": self.targets()}
            token, view = self.view(request)
            before = self.snapshot(token, view)
            if request.get("revision") and request["revision"] != before["revision"]:
                raise LuoshuError("stale_view", "目标内容或布局已变化，请刷新连接")
            if command == "snapshot":
                return {**before, "schema": "luoshu.bn.v1", "targets": self.targets()}
            address = number(request.get("address"))
            if command == "resolve_point":
                kind = request.get("address_type")
                if kind not in ("bn_address", "file_offset"):
                    raise LuoshuError("invalid_argument", "地址类型必须是 bn_address 或 file_offset")
                point = self.point(view, kind, address)
                after = self.snapshot(token, view)
                if before["revision"] != after["revision"]:
                    raise LuoshuError("stale_view", "逐点映射期间目标内容或布局发生变化")
                self.view({"view_id": token})
                return {**after, "schema": "luoshu.bn.v1", "segments": [point]}
            if request.get("expected_file_offset") is not None:
                point = self.point(view, "bn_address", address)
                if point["file_offset"] != hex(number(request["expected_file_offset"])):
                    raise LuoshuError("stale_view", "逐点文件映射已变化")
            result = self.query(view, token, address, command, request)
            after = self.snapshot(token, view)
            self.view({"view_id": token})
            if command not in ("set_cmt", "set_name") and before["revision"] != after["revision"]:
                raise LuoshuError("stale_view", "查询期间目标内容或布局发生变化")
            return {"ok": True, "schema": "luoshu.bn.v1", "provider": "binaryninja",
                    "snapshot": after, "address": hex(address), **result}
        except LuoshuError as error:
            return {"ok": False, "schema": "luoshu.bn.v1", "code": error.code, "error": str(error)}
        except (ValueError, TypeError, KeyError) as error:
            return {"ok": False, "schema": "luoshu.bn.v1", "code": "invalid_argument", "error": str(error)}
        except Exception as error:
            return {"ok": False, "schema": "luoshu.bn.v1", "code": "bn_query_failed", "error": str(error)}

    def query(self, view, token, address, command, request):
        limit = request.get("limit", 256)
        if type(limit) is not int or not 1 <= limit <= 4096:
            raise LuoshuError("invalid_argument", "limit 必须是 1..4096 的整数")
        functions = view.get_functions_containing(address)
        function = next((f for f in functions if f.start == address), None)
        if function is None and len(functions) == 1:
            function = functions[0]
        if command == "navigate":
            box = []
            finished = threading.Event()
            expired = threading.Event()

            def navigate():
                try:
                    if not expired.is_set():
                        box.append(view.navigate(view.view, address))
                finally:
                    finished.set()

            bn.execute_on_main_thread(navigate)
            if not finished.wait(5):
                expired.set()
                raise LuoshuError("timeout", "等待 Binary Ninja 界面定位超时")
            if not box or not box[0]:
                raise LuoshuError("navigation_failed", "Binary Ninja 未能定位到该地址")
            return {"navigated": True}
        if command in ("set_cmt", "set_name"):
            text = request.get("text")
            if not isinstance(text, str) or len(text) > 16384 or (command == "set_name" and not text.strip()):
                raise LuoshuError("invalid_argument", "请提供有效的 text，最多 16384 字符")
            if command == "set_cmt":
                view.set_comment_at(address, text)
            else:
                if function is None or function.start != address:
                    raise LuoshuError("not_found", "重命名需要唯一的函数入口地址")
                function.name = text
            self.revisions[token] = self.revisions.get(token, 0) + 1
            return {"saved_to_original": False, "modified_database": True}
        if command == "xrefs":
            rows = []
            for ref in view.get_code_refs(address):
                if len(rows) >= limit:
                    return {"xrefs": rows, "truncated": True}
                rows.append({"from": hex(ref.address), "to": hex(address), "kind": "code"})
            for ref in view.get_data_refs(address):
                if len(rows) >= limit:
                    return {"xrefs": rows, "truncated": True}
                rows.append({"from": hex(ref), "to": hex(address), "kind": "data"})
            return {"xrefs": rows, "truncated": False}
        if function is None:
            raise LuoshuError("not_found", "该地址没有唯一的分析函数，请先在 Binary Ninja 完成分析")
        meta = {"name": function.name, "start": hex(function.start), "end": hex(function.highest_address + 1)}
        if command == "function":
            return {"function": meta}
        if command == "cfg":
            blocks = []
            for block in function.basic_blocks:
                if len(blocks) >= limit:
                    return {"function": meta, "blocks": blocks, "truncated": True}
                blocks.append({"start": hex(block.start), "end": hex(block.end),
                               "successors": [hex(e.target.start) for e in block.outgoing_edges]})
            return {"function": meta, "blocks": blocks, "truncated": False}
        if command == "disasm":
            rows = []
            for tokens, ea in function.instructions:
                if len(rows) >= limit:
                    return {"function": meta, "instructions": rows, "truncated": True}
                rows.append({"address": hex(ea), "text": "".join(str(t) for t in tokens)[:4096]})
            return {"function": meta, "instructions": rows, "truncated": False}
        if command not in ("pseudocode", "il"):
            raise LuoshuError("unsupported_command", "不支持的查询")
        max_bytes = request.get("max_function_bytes", 32768)
        if type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024 * 1024:
            raise LuoshuError("invalid_argument", "max_function_bytes 必须是 1..16777216 的整数")
        if function.highest_address + 1 - function.start > max_bytes:
            raise LuoshuError("resource_limit", "函数超过 IL 分析预算，请显式提高 max_function_bytes")
        level = "hlil" if command == "pseudocode" else request.get("level", "hlil")
        if level not in ("llil", "mlil", "hlil") or type(request.get("ssa", False)) is not bool:
            raise LuoshuError("invalid_argument", "请选择 llil/mlil/hlil 和布尔类型的 ssa")
        il = getattr(function, level, None)
        if il is None:
            raise LuoshuError("analysis_pending", "所需 IL 暂不可用，请先完成目标分析")
        if request.get("ssa", False):
            il = il.ssa_form
            if il is None:
                raise LuoshuError("unsupported_capability", "该 IL 不提供 SSA")
        rows = []
        for instruction in il.instructions:
            if len(rows) >= limit:
                break
            rows.append({"index": instruction.instr_index, "expr_index": instruction.expr_index,
                         "address": hex(instruction.address), "operation": instruction.operation.name,
                         "size": instruction.size, "text": str(instruction)[:4096]})
        return {"function": meta, "level": level, "ssa": request.get("ssa", False),
                "instructions": rows, "truncated": len(rows) < il.instruction_count,
                "operand_semantics": "unknown", "evidence_grade": "static_analysis"}
