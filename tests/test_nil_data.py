# Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
# SPDX-License-Identifier: MIT
"""Check the guest's bounded NILData request ABI, including both reply slots."""

import ctypes as c
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


APPEND_OPS = ("append", "bounded_json:32505856:append")


class Span(c.Structure):
    _fields_ = [("p", c.c_void_p), ("n", c.c_uint32)]


class NilDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        src = Path(__file__).resolve().parents[1] / "native/nil_data.c"
        library = Path(tmp.name) / "data.so"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Os", "-ffreestanding",
                        "-fPIC", "-shared", src, "-o", library], check=True)
        cls.request = c.CDLL(str(library)).nil_data_request
        cls.request.argtypes = [Span, Span, Span, c.c_int64, c.c_void_p, c.c_uint32,
                                c.POINTER(c.c_uint32), c.POINTER(Span), c.c_uint32, c.POINTER(c.c_uint32), c.c_bool]
        cls.request.restype = c.c_int

    def reply(self, op, source="", argument="", index=0, capacity=4096, *, message_envelope=False):
        buffers = [c.create_string_buffer(text.encode() if isinstance(text, str) else text)
                   for text in (op, source, argument)]
        spans = [Span(c.addressof(buf), len(buf) - 1) for buf in buffers]
        out = c.create_string_buffer(capacity + 1)
        out[capacity] = b"!"
        items = (Span * 16)()
        used, count = c.c_uint32(), c.c_uint32()
        ok = self.request(*spans, index, out, capacity, c.byref(used), items, len(items),
                          c.byref(count), message_envelope)
        self.assertEqual(out[capacity], b"!")
        if not ok:
            return None
        self.assertLessEqual(used.value, capacity)
        self.assertTrue(2 <= count.value <= len(items))
        values = []
        for item in items[:count.value]:
            self.assertTrue(c.addressof(out) <= item.p <= item.p + item.n <= c.addressof(out) + used.value)
            values.append(c.string_at(item.p, item.n).decode())
        return values

    def test_message_envelopes_allow_one_extra_level(self):
        note = dict(id="note-1", role="user", content="Keep this note after restart.")
        patch = dict(revision=1, threads=[dict(id="desk-1", messages=[note])])
        for args in ([patch], [dict(patch, revision=2), "receipt"]):
            body = dict(channel="conversations:save", args=args)
            document = json.dumps(body, separators=(",", ":"))
            canonical = json.dumps(body, separators=(",", ":"), sort_keys=True)
            for op in ("from_json", "bounded_json:1024:from_json"):
                self.assertIsNone(self.reply(op, document))
                self.assertEqual(self.reply(op, document, message_envelope=True), ["", canonical])
                self.assertIsNone(self.reply(op, "[" + document + "]", message_envelope=True))
                self.assertIsNone(self.reply(op, document[:-1], message_envelope=True))
                self.assertIsNone(self.reply(op, document, capacity=20, message_envelope=True))
        self.assertIsNone(self.reply("from_json", "[" + "0," * 4095 + "0]", message_envelope=True))
        self.assertIsNone(self.reply("from_json", json.dumps(dict.fromkeys(range(17))), message_envelope=True))
        self.assertIsNone(self.reply("from_json", " " * 65535 + "{}", message_envelope=True))

    def test_flag_requires_the_exact_boolean_spelling(self):
        for flag in ("true", "false"):
            self.assertEqual(self.reply("flag", "", flag), ["", flag])
            self.assertEqual(self.reply("flag", "", flag + " "),
                             ["boolean constructor requires exactly true or false", ""])
        self.assertEqual(self.reply("flag", "", "null"), ["expected true or false", ""])
        self.assertIsNone(self.reply("flag", "false", "true"))

    def test_size_counts_only_direct_members(self):
        for source, count in (("[]", 0), ("{}", 0), ('[{},[0,1],true]', 3), ('{"b":[0,1],"a":{}}', 2)):
            self.assertEqual(self.reply("bounded_json:8388608:size", source), ["", str(count)])
        self.assertEqual(self.reply("size", '"item"'), ["expected array or object", ""])

    def test_key_returns_decoded_top_level_names_in_sdk_order(self):
        # Sort the decoded bytes, including control characters, quotes and the empty key.
        source = r'{"z":{"a":false},"\\":1,"\u0061":2,"\n":3,"":4,"a0":5,"\"":6,"\/":7,"\u000b":8}'
        names = ["", "\n", "\v", '"', "/", "\\", "a", "a0", "z"]
        for index, name in enumerate(names):
            with self.subTest(index=index):
                self.assertEqual(self.reply("key", source, index=index), ["", name])
        full = json.dumps({str(i): i for i in reversed(range(16))})
        for index, name in enumerate(sorted(json.loads(full))):
            self.assertEqual(self.reply("key", full, index=index), ["", name])

    def test_key_distinguishes_wrong_shape_and_out_of_range(self):
        for source in ("[]", "[{}]", "null", "false", "0", '"key"'):
            self.assertEqual(self.reply("key", source, index=-1), ["expected object", ""])
        for index in (-2**63, -1, 1, 2**32, 2**63-1):
            self.assertEqual(self.reply("key", '{"":1}', index=index), ["object key index out of range", ""])
        self.assertEqual(self.reply("key", "{}"), ["object key index out of range", ""])
        self.assertIsNone(self.reply("key", "{}", capacity=10))

    def test_key_checks_the_entire_object_and_keeps_the_existing_input_limits(self):
        for bad in (r'{"a":1,"\u0061":2}', '{"a":1,"b":}', '{"a":1}x', '{"a":1,}',
                    '{"a":0,"b":{"x":1,"x":2}}', r'{"a":1,"\u0000":0}', b'{"\xc0\xaf":1}',
                    '{"a":1,"b":' + '[' * 6 + '0' + ']' * 6 + '}', json.dumps(dict.fromkeys(range(17)))):
            with self.subTest(source=bad):
                self.assertIsNone(self.reply("key", bad))
        source = '{"x":"value"}'
        self.assertIsNone(self.reply("key", source, argument="x"))
        self.assertIsNone(self.reply("key", source, capacity=len(source)-1))
        self.assertEqual(self.reply("key", source, capacity=len(source)), ["", "x"])
        self.assertIsNone(self.reply("bounded_json:128:key", source))

    def test_optional_at_selects_one_encoded_item_and_checks_the_whole_array(self):
        body = '{"antimatter.lambda.views":"' + 'a' * 1800 + '"}'
        args = '[' + body + ',0]'
        for op in ("optional_at", "bounded_json:8388608:optional_at"):
            with self.subTest(op=op):
                self.assertEqual(self.reply(op, args), ["", body])
                self.assertEqual(self.reply(op, args, index=1), ["", "0"])
                self.assertEqual(self.reply(op, args, index=2), ["", ""])
                self.assertEqual(self.reply(op, "[]", index=2**63-1), ["", ""])
                self.assertEqual(self.reply(op, "[null]"), ["", "null"])
                self.assertEqual(self.reply(op, '["",false,{"b":0,"a":[1]}]', index=2),
                                 ["", '{"a":[1],"b":0}'])
                self.assertEqual(self.reply(op, '[1]', index=-1), ["array index out of range", ""])
                self.assertEqual(self.reply(op, '{}'), ["expected array", ""])
                self.assertEqual(self.reply(op, '[0,' + '1,' * 128 + '2]', index=129), ["", "2"])
                for bad in ('[1,]', '[1,{"x":1,"x":2}]', '[0]x', '[1,{}', '[1,01]'):
                    self.assertIsNone(self.reply(op, bad))
                self.assertIsNone(self.reply(op, args, capacity=100))
                self.assertIsNone(self.reply(op, args, argument="ignored"))
        self.assertEqual(self.reply("bounded_json:2:optional_at", "[0]"),
                         ["source exceeds the caller's JSON byte limit", ""])
        self.assertEqual(self.reply("bounded_json:6:optional_at", r'["\n"]'),
                         ["JSON output exceeds the caller's JSON byte limit", ""])

    def test_append_preserves_order_and_adds_one_canonical_value(self):
        # Match the six fields of an Antimatter message bookmark.
        bookmark = dict(id="pin-note-1", threadId="desk-1", messageId="note-1", snippet="Keep this note after restart.",
                        sourceName="Ada", createdAt=1700000000002)
        pin = json.dumps(bookmark)
        pinned = json.dumps([bookmark], separators=(",", ":"), sort_keys=True)
        for op in APPEND_OPS:
            with self.subTest(op=op):
                self.assertEqual(self.reply(op, " [ ] ", pin, capacity=len(pinned)), ["", pinned])
                self.assertIsNone(self.reply(op, "[]", pin, capacity=len(pinned)-1))
                self.assertEqual(self.reply(op, pinned, pin), ["", pinned[:-1] + "," + pinned[1:]])
                self.assertEqual(self.reply(op, ' [1, true, [] ] ', ' [false, null] '), ["", "[1,true,[],[false,null]]"])
                self.assertEqual(self.reply(op, r'[{"z":1,"\u0061":-0},{}]', r' {"z":"\/\n","a":{"y":1E-2,"x":0}} '),
                                 ["", r'[{"a":-0,"z":1},{},{"a":{"x":0,"y":1E-2},"z":"/\u000a"}]'])
                for value in ("null", "false", "true", "-0", "2.00e+3", '""', '"[]"', "[]", "{}"):
                    self.assertEqual(self.reply(op, "[0]", value), ["", "[0," + value + "]"])

    def test_append_checks_both_complete_inputs_and_requires_zero_index(self):
        for op in APPEND_OPS:
            with self.subTest(op=op):
                for source in ("{}", '{"child":[]}', "true", "null", "2", '"[]"'):
                    self.assertEqual(self.reply(op, source, "0"), ["expected array", ""])
                # The SDK checks the source shape before parsing the value.
                self.assertEqual(self.reply(op, "{}", "["), ["expected array", ""])
                for bad in ("", " ", "[", "[0,]", "[01]", "[1]x", "[] []", "{}x",
                            r'[{"a":0,"\u0061":1}]', '[{"x":1,"y":}]', b'["\x80"]', r'["\u0000"]'):
                    self.assertIsNone(self.reply(op, bad, "0"), bad)
                    self.assertIsNone(self.reply(op, "[0]", bad), bad)
                for bad in ("1 2", "null,", "true]", "01", '{"x":2} trailing', r'{"a":1,"\u0061":2}', r'"\uD800"'):
                    self.assertIsNone(self.reply(op, "[]", bad), bad)
                for index in (-2**63, -1, 1, 2**32, 2**63-1):
                    self.assertIsNone(self.reply(op, "[0]", "1", index=index))

    def test_append_shares_the_node_and_depth_limits_with_the_source(self):
        # The root array and 4,092 existing elements leave three nodes for the new item.
        source = "[" + "0," * 4091 + "0]"
        for op in APPEND_OPS:
            with self.subTest(op=op):
                self.assertEqual(self.reply(op, source, "[1,2]", capacity=16384), ["", source[:-1] + ",[1,2]]"])
                self.assertIsNone(self.reply(op, source, "[1,2,3]", capacity=16384))
                self.assertIsNone(self.reply(op, "[]", json.dumps(dict.fromkeys(range(17)))))
                for envelope in (False, True):
                    depth = 5 + int(envelope)
                    item = "[" * depth + "0" + "]" * depth
                    nested = "[" + item + "]"
                    self.assertEqual(self.reply(op, "[]", item, message_envelope=envelope), ["", nested])
                    self.assertEqual(self.reply(op, nested, "1", message_envelope=envelope), ["", nested[:-1] + ",1]"])
                    self.assertIsNone(self.reply(op, "[]", nested, message_envelope=envelope))
                    self.assertIsNone(self.reply(op, "[" + nested + "]", "1", message_envelope=envelope))

    def test_append_enforces_guest_input_and_arena_bounds_independently(self):
        for op in APPEND_OPS:
            with self.subTest(op=op):
                source, argument = " " * 65534 + "[]", "0" + " " * 65535
                self.assertEqual(self.reply(op, source, argument, capacity=3), ["", "[0]"])
                self.assertIsNone(self.reply(op, source + " ", "0"))
                self.assertIsNone(self.reply(op, "[]", argument + " "))
                for capacity in range(5):
                    self.assertIsNone(self.reply(op, "[0]", "1", capacity=capacity))
                self.assertEqual(self.reply(op, "[0]", "1", capacity=5), ["", "[0,1]"])
                self.assertIsNone(self.reply(op, "{}", "1", capacity=len("expected array")-1))

    def test_bounded_append_charges_input_bytes_then_the_canonical_output(self):
        why = " exceeds the caller's JSON byte limit"
        for limit, source, item, field in ((2, " []", "true", "source"), (3, "[]", "0   ", "argument"),
                                           (2, "[]", "1", "JSON output"), (4, "[0]", "1", "JSON output"),
                                           (9, "[]", r'"\n"', "JSON output")):
            op = f"bounded_json:{limit}:append"
            with self.subTest(op=op):
                self.assertEqual(self.reply(op, source, item), [field + why, ""])
                self.assertIsNone(self.reply(op, source, item, capacity=len(field + why)-1))
        self.assertEqual(self.reply("bounded_json:3:append", "[]", "1"), ["", "[1]"])
        self.assertEqual(self.reply("bounded_json:10:append", "[]", r'"\n"'), ["", r'["\u000a"]'])

    def test_array_items_returns_total_and_limited_prefix(self):
        op = "bounded_json:8388608:array_items"
        self.assertEqual(self.reply(op, "[]", "", 20), ["", "0"])
        self.assertEqual(self.reply(op, '[1,[],{}]', "", 1), ["", "3", "1"])
        self.assertEqual(self.reply("bounded_json:6:array_items", r'["\n"]', "", 1),
                         ["NILData array items exceed the caller's JSON byte limit", ""])

    def test_set_replaces_decoded_keys_and_sorts_canonical_members(self):
        self.assertEqual(self.reply("set", r'{"\u0062":2,"a":1}', '["b",false]'), ["", '{"a":1,"b":false}'])
        self.assertEqual(self.reply("set", '{"z":0}', '["a",{"z":1,"a":2}]'), ["", '{"a":{"a":2,"z":1},"z":0}'])
        self.assertIsNone(self.reply("set", r'{"a":1,"\u0061":2}', '["a",0]'))
        full = json.dumps({str(i): 0 for i in range(16)})
        self.assertIsNone(self.reply("set", full, '["extra",0]'))
        self.assertEqual(json.loads(self.reply("set", full, '["4",11]')[1])["4"], 11)
        self.assertIsNone(self.reply("set", "{}", '["abc",12]', capacity=9))
        self.assertEqual(self.reply("set", "{}", '["abc",12]', capacity=10), ["", '{"abc":12}'])

    def test_bounded_conversation_edits(self):
        prefix = "bounded_json:33554432:"
        source = {"version": 1, "revision": 0, "threads": [], "activeThreadId": None,
                  "pinned": [], "drafts": {"old": "stale"}}
        patch = {"threads": [{"id": "desk-1", "title": "New Conversation", "messages": []}],
                 "activeThreadId": "desk-1", "drafts": {}, "revision": 1}
        expected = json.dumps(source | patch, sort_keys=True, separators=(",", ":"))
        self.assertEqual(self.reply(prefix + "set_fields", json.dumps(source), json.dumps(patch)),
                         ["", expected])
        self.assertEqual(self.reply(prefix + "has", expected, "activeThreadId"), ["", "true"])
        self.assertEqual(self.reply(prefix + "has", expected, "remoteDeletionRevision"), ["", "false"])
        active = self.reply(prefix + "optional_get", expected, "activeThreadId")[1]
        self.assertEqual(self.reply(prefix + "text", active), ["", "desk-1"])
        self.assertEqual(self.reply(prefix + "text", "null"), ["expected text", ""])

    def test_set_fields_merges_once_per_decoded_name(self):
        for op in ("set_fields", "bounded_json:1024:set_fields"):
            source = r'{"d":[1,2],"b":false,"a":{},"z":0}'
            patch = r'{"c":null,"d":[],"\u0062":{"z":0,"a":1},"":true}'
            self.assertEqual(self.reply(op, source, patch),
                             ["", '{"":true,"a":{},"b":{"a":1,"z":0},"c":null,"d":[],"z":0}'])
            self.assertEqual(self.reply(op, '{"z":1,"a":2}', "{}"), ["", '{"a":2,"z":1}'])
            self.assertEqual(self.reply(op, "[]", "{}"), ["expected object", ""])
            self.assertEqual(self.reply(op, "{}", "null"), ["expected object of replacement fields", ""])
            for bad in (r'{"b":0,"\u0062":1}', '{"b":1,}', '{"b":0}x', '{"b":{"x":0,"x":1}}'):
                self.assertIsNone(self.reply(op, source, bad))
                self.assertIsNone(self.reply(op, bad, patch))
            self.assertIsNone(self.reply(op, source, patch, index=1))

    def test_erase_key_only_removes_the_top_level_member(self):
        source = r'{"z":1,"\u0061":2,"\n":{"a":0}}'
        for op in ("erase_key", "bounded_json:128:erase_key"):
            self.assertEqual(self.reply(op, source, "\n"), ["", '{"a":2,"z":1}'])
            self.assertEqual(self.reply(op, source, "a"), ["", r'{"\u000a":{"a":0},"z":1}'])
            self.assertEqual(self.reply(op, source, "z"), ["", r'{"\u000a":{"a":0},"a":2}'])
            self.assertEqual(self.reply(op, '{"":null}', ""), ["", "{}"])
            self.assertEqual(self.reply(op, '{"z":0,"a":1}', "missing"), ["", '{"a":1,"z":0}'])
            self.assertEqual(self.reply(op, "null", "a"), ["expected object", ""])
            self.assertIsNone(self.reply(op, '{"a":0,"b":}', "a"))
            self.assertIsNone(self.reply(op, '{"a":0,"a":1}', "a"))

    def test_assignment_limits_and_diagnostics(self):
        full = json.dumps(dict.fromkeys(range(16), 0))
        self.assertEqual(json.loads(self.reply("set_fields", full, '{"4":1,"5":2}')[1]),
                         json.loads(full) | {"4": 1, "5": 2})
        self.assertIsNone(self.reply("set_fields", full, '{"4":1,"extra":2}'))
        self.assertIsNone(self.reply("set_fields", "{}", '{"x":' + '[' * 6 + '0' + ']' * 6 + '}'))
        self.assertIsNone(self.reply("set_fields", '{"x":0}', '{"x":[0]}', capacity=9))
        # Each side consumes 2,048 nodes, including the object and its array.
        source = json.dumps({"x": [0] * 2046}, separators=(",", ":"))
        patch = json.dumps({"x": [1] * 2046}, separators=(",", ":"))
        self.assertEqual(self.reply("set_fields", source, patch, capacity=16384), ["", patch])
        self.assertIsNone(self.reply("set_fields", source, patch.replace("[", "[1,"), capacity=16384))
        self.assertEqual(self.reply("bounded_json:7:set_fields", '{"a":1}', '{"b":2}'),
                         ["JSON output exceeds the caller's JSON byte limit", ""])
        self.assertEqual(self.reply("bounded_json:2:has", "{}", "x"),
                         ["NILData result exceeds the caller's JSON byte limit", ""])
        for pair, why in (("{}", "expected [key, value] pair"), ("[]", "set requires [key, value]"),
                          ('["a",1,2]', "set requires [key, value]"), ("[0,1]", "expected text member name")):
            self.assertEqual(self.reply("set", "{}", pair), [why, ""])

    def test_graphics_preferences(self):
        self.assertEqual(self.reply("to_json", ' { "x":false,"a":42}'), ["", '{"a":42,"x":false}'])
        for op, literal in (("object", "{}"), ("array", "[]"), ("null", "null")):
            self.assertEqual(self.reply(op), ["", literal])
        for flag in ("true", "false"):
            doc = '{"version":1, "enabled":' + flag + '}'
            self.assertEqual(self.reply("has", doc, "version"), ["", "true"])
            self.assertEqual(self.reply("get", doc, "version"), ["", "1"])
            self.assertEqual(self.reply("number", "1"), ["", "1"])
            self.assertEqual(self.reply("optional_get", doc, "enabled"), ["", flag])
            self.assertEqual(self.reply("boolean", flag), ["", flag])

    def test_missing_null_and_text(self):
        doc = '{"z":null, "a":{"z":"nested","a":1}, "":""}'
        self.assertEqual(self.reply("has", doc, "z"), ["", "true"])
        self.assertEqual(self.reply("optional_get", doc, "z"), ["", "null"])
        self.assertEqual(self.reply("get", doc, "a"), ["", '{"a":1,"z":"nested"}'])
        self.assertEqual(self.reply("get", doc, ""), ["", '""'])
        self.assertEqual(self.reply("has", "{}", "x"), ["", "false"])
        self.assertEqual(self.reply("optional_get", doc, "x"), ["", ""])
        self.assertEqual(self.reply("get", doc, "x"), ['missing object member "x"', ""])
        self.assertEqual(self.reply("has", "null", "x"), ["expected object", ""])
        for kind in ("boolean", "text", "number"):
            self.assertEqual(self.reply(kind, "null"), ["expected " + kind, ""])
        text = 'a\t"b"\n'
        encoded = self.reply("string", "", text)[1]
        self.assertEqual(self.reply("text", encoded), ["", text])
        self.assertEqual(self.reply("array_items", '[{},[],null]', "", 2), ["", "3", "{}", "[]"])

    def test_empty_conversation_snapshot(self):
        prefix = "bounded_json:33554432:"
        source = '{"version":1,"revision":0,"threads":[],"activeThreadId":null,"pinned":[],"drafts":{}}'
        encoded = '{"activeThreadId":null,"drafts":{},"pinned":[],"revision":0,"threads":[],"version":1}'
        self.assertEqual(self.reply(prefix + "from_json", source), ["", encoded])
        self.assertEqual(self.reply("integer", "", "0"), ["", "0"])
        for key, value, kind in (("version", "1", "integer"), ("revision", "0", "integer"),
                                 ("threads", "[]", "array"), ("pinned", "[]", "array"),
                                 ("drafts", "{}", "object"), ("activeThreadId", "null", "null")):
            self.assertEqual(self.reply(prefix + "optional_get", encoded, key), ["", value])
            self.assertEqual(self.reply(prefix + "kind", value), ["", kind])
        self.assertEqual(self.reply(prefix + "optional_get", encoded, "remoteThreadReceipts"), ["", ""])
        self.assertEqual(self.reply("array_items", "[]", "", 416), ["", "0"])
        for value, kind in (("false", "boolean"), ('"e"', "text"), ("-0", "integer"),
                            ("1.0", "decimal"), ("1E-2", "decimal")):
            self.assertEqual(self.reply("kind", value), ["", kind])

    def test_caller_budget_never_expands_guest_limits(self):
        for limit in ("", "0", "+1", "-1", " 20", "1.0", "10x", "100663297", "9" * 80):
            self.assertIsNone(self.reply(f"bounded_json:{limit}:from_json", "{}"), limit)
        for action in ("", "number", "integer", "from_json:", "bounded_json:10:kind"):
            self.assertIsNone(self.reply("bounded_json:10:" + action, "1"), action)
        prefix = "bounded_json:100663296:"
        self.assertEqual(self.reply(prefix + "from_json", " {} "), ["", "{}"])
        self.assertIsNone(self.reply(prefix + "from_json", " " * 65535 + "{}"))
        self.assertIsNone(self.reply(prefix + "from_json", "[[[[[[[0]]]]]]]"))
        self.assertIsNone(self.reply(prefix + "from_json", "{}", capacity=1))
        self.assertEqual(self.reply("bounded_json:7:from_json", r'"\r"'),
                         ["JSON output exceeds the caller's JSON byte limit", ""])
        for value in ("", "01", "1e2", "1.0", "+1", "-0 ", "null"):
            self.assertIsNone(self.reply("integer", "", value))
        for name, op, source, arg in (("source", "from_json", " [0]", ""),
                                      ("argument", "optional_get", "{}", "long"),
                                      ("NILData result", "kind", "1", "")):
            self.assertEqual(self.reply("bounded_json:3:" + op, source, arg),
                             [name + " exceeds the caller's JSON byte limit", ""])

    def test_utf8_text_round_trip_and_byte_limits(self):
        text = "Café 東京 📝\nSave \"cafe\u0301\" in C:\\notes"
        encoded = json.dumps(text, ensure_ascii=False).replace(r"\n", r"\u000a", 1)
        size = len(encoded.encode())
        self.assertEqual(self.reply("string", "", text, capacity=size), ["", encoded])
        self.assertIsNone(self.reply("string", "", text, capacity=size - 1))
        self.assertEqual(self.reply("text", encoded), ["", text])
        self.assertEqual(self.reply("from_json", json.dumps(text, ensure_ascii=False)), ["", encoded])
        self.assertEqual(self.reply("append", "[]", encoded), ["", "[" + encoded + "]"])
        self.assertEqual(self.reply(f"bounded_json:{size}:from_json", encoded), ["", encoded])
        self.assertEqual(self.reply(f"bounded_json:{size-1}:from_json", encoded),
                         ["source exceeds the caller's JSON byte limit", ""])
        self.assertEqual(self.reply("bounded_json:3:optional_get", "{}", "📝"),
                         ["argument exceeds the caller's JSON byte limit", ""])
        for cp in (127, 128, 0x7ff, 0x800, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff):
            raw = chr(cp)
            self.assertEqual(self.reply("text", '"' + raw + '"'), ["", raw])
            self.assertEqual(self.reply("string", "", raw), ["", '"' + raw + '"'])

    def test_utf8_keys_compare_decoded_bytes_without_normalization(self):
        source = '{"📝":"東京","é":1,"e\u0301":0,"a":{"é":3}}'
        expected = '{"a":{"é":3},"e\u0301":0,"é":1,"📝":"東京"}'
        self.assertEqual(self.reply("from_json", source), ["", expected])
        for i, (key, value) in enumerate(json.loads(expected).items()):
            self.assertEqual(self.reply("key", source, index=i), ["", key])
            self.assertEqual(self.reply("get", source, key),
                             ["", json.dumps(value, ensure_ascii=False, separators=(",", ":"))])
        self.assertEqual(self.reply("set_fields", source, '{"é":2}'), ["", expected.replace(":1", ":2")])
        self.assertEqual(self.reply("get", source, '東京"\n'), [r'missing object member "東京\"\u000a"', ""])
        self.assertIsNone(self.reply("get", source, "é" * 257))
        self.assertIsNone(self.reply("from_json", '{"é":1,"é":2}'))

    def test_invalid_utf8_is_refused_even_outside_the_requested_value(self):
        for bad in (b"\0", b"\x80", b"\xbf", b"\xc0\x80", b"\xc1\xbf", b"\xc2", b"\xc2!",
                    b"\xe0\x9f\xbf", b"\xe1\x80", b"\xed\xa0\x80", b"\xed\xbf\xbf",
                    b"\xf0\x8f\xbf\xbf", b"\xf1\x80\x80", b"\xf1\x80\x80!",
                    b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xff"):
            with self.subTest(bad=bad):
                self.assertIsNone(self.reply("string", "", bad))
                self.assertIsNone(self.reply("get", "{}", bad))
                self.assertIsNone(self.reply("get", b'{"ok":1,"other":"' + bad + b'"}', "ok"))
                self.assertIsNone(self.reply("set_fields", "{}", b'{"' + bad + b'":1}'))

    def test_unicode_escapes_decode_to_the_same_nonzero_scalars_as_raw_utf8(self):
        for cp in (1, 9, 31, 32, 34, 47, 92, 127, 128, 255, 0x7ff, 0x800, 0xd7ff, 0xe000,
                   0xffff, 0x10000, 0x103ff, 0x10400, 0x1f4dd, 0x10fc00, 0x10ffff):
            with self.subTest(cp=cp):
                text = chr(cp)
                escape = (f'"\\u{cp:04X}"' if cp < 0x10000 else json.dumps(text))
                expected = self.reply("string", "", text)
                self.assertEqual(self.reply("text", escape), ["", text])
                self.assertEqual(self.reply("from_json", escape), expected)
                self.assertEqual(self.reply("append", "[]", escape), ["", "[" + expected[1] + "]"])
        mixed = r'"\u00E9東\u4eAC\uD83d\uDcDd\n\"e\u0301\" C:\\notes"'
        self.assertEqual(self.reply("text", mixed), ["", 'é東京📝\n"e\u0301" C:\\notes'])
        self.assertEqual(self.reply("text", r'"\u00c3\u00a9"'), ["", "\u00c3\u00a9"])
        self.assertEqual(self.reply("text", r'"\\ud83d\\udcdd"'), ["", r"\ud83d\udcdd"])

    def test_unicode_key_lookup_sort_and_edit_use_decoded_bytes(self):
        source = r'{"\ud83d\udcdd":0,"é":1,"e\u0301":2,"\ue000":3}'
        self.assertEqual(self.reply("from_json", source), ["", '{"e\u0301":2,"é":1,"\ue000":3,"📝":0}'])
        self.assertEqual(self.reply("key", source, index=3), ["", "📝"])
        self.assertEqual(self.reply("get", source, "📝"), ["", "0"])
        self.assertEqual(self.reply("set_fields", r'{"\u00e9":0}', '{"é":"📝"}'), ["", '{"é":"📝"}'])
        self.assertEqual(self.reply("set", '{"📝":0}', r'["\ud83d\udcdd","\u00e9"]'), ["", '{"📝":"é"}'])
        self.assertEqual(self.reply("erase_key", r'{"\u00e9":0}', "é"), ["", "{}"])
        for dup in (r'{"é":1,"\u00e9":2}', r'{"\ud83d\uDCDD":1,"📝":2}', r'{"\u00e9":1,"\u00E9":2}'):
            self.assertIsNone(self.reply("from_json", dup))
            self.assertIsNone(self.reply("set_fields", "{}", dup))

    def test_unicode_escapes_respect_encoded_input_and_decoded_output_budgets(self):
        escape = r'"\uD83D\uDCDD"'
        self.assertEqual(self.reply("bounded_json:13:from_json", escape),
                         ["source exceeds the caller's JSON byte limit", ""])
        self.assertEqual(self.reply("bounded_json:13:append", "[]", escape),
                         ["argument exceeds the caller's JSON byte limit", ""])
        self.assertEqual(self.reply("bounded_json:14:from_json", escape, capacity=6), ["", '"📝"'])
        self.assertEqual(self.reply("text", escape, capacity=4), ["", "📝"])
        for op, size in (("text", 4), ("from_json", 6)):
            for capacity in range(size):
                self.assertIsNone(self.reply(op, escape, capacity=capacity))
        # Surrogates are four-byte scalars. Splitting an escape at an input
        # boundary cannot borrow bytes from the next reply or argument.
        for i in range(1, len(escape)):
            self.assertIsNone(self.reply("from_json", escape[:i]))

    def test_bad_surrogates_and_hex_digits_refuse_the_whole_request(self):
        for bad in (r"\u0000", r"\uDBFF", r"\udc00", r"\uDfff", r"\uDC00\uD800",
                    r"\uD800\uD800", r"\uDBFF\uE000", r"\ud83d\u0000", r"\ud800\uDBff",
                    r"\ud83d\udcdg", r"\ud83d\udcd", r"\ud83d\\udcdd", r"\uD800\n\uDC00",
                    r"\ud83d \udcdd", r"\ud83d📝", r"\u000G", r"\u0x80", r"\u4e京", r"\u+041"):
            with self.subTest(bad=bad):
                self.assertIsNone(self.reply("text", '"' + bad + '"'))
                self.assertIsNone(self.reply("optional_at", '[0,"' + bad + '"]'))
                self.assertIsNone(self.reply("get", '{"ok":1,"' + bad + '":0}', "ok"))
                self.assertIsNone(self.reply("append", "[]", '"' + bad + '"'))
                self.assertIsNone(self.reply("set_fields", "{}", '{"x":"' + bad + '"}'))

    def test_refusals(self):
        for source in ('{"x":1,"x":2}', '{"x":1,"z":}', '{"x":1} trailing',
                       '{"x":01}', b'{"x":"\xff"}', '{"x":' + '[' * 7 + '0' + ']' * 7 + '}'):
            self.assertIsNone(self.reply("optional_get", source, "x"), source)
        for source in ('"trailing" extra', r'"\u0000"', r'"\uD800"', r'"\u00ZZ"', '"broken'):
            self.assertIsNone(self.reply("text", source), source)
        self.assertIsNone(self.reply("object", index=1))
        self.assertIsNone(self.reply("boolean", "null", capacity=15))
        self.assertIsNone(self.reply("get", "{}", "x" * 513))
        self.assertIsNone(self.reply("unsupported"))


if __name__ == "__main__":
    unittest.main()
