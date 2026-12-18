# -*- coding: utf-8 -*-
"""
MongoDB 인증 없음 점검 — 인가된 내부 점검 전용

인증 없이 listDatabases 명령(읽기 전용)이 받아들여지는지 한 번 확인한다.
데이터는 읽지 않고(nameOnly), 어떤 쓰기도 하지 않는다. 명령이 수행되면 무인증,
"requires authentication" 등으로 거부되면 인증이 걸린 것으로 판정한다.
"""
import struct

from scanscope.checks import Check, Result

OP_MSG = 2013


def _bson(doc_bytes: bytes) -> bytes:
    return struct.pack("<i", len(doc_bytes) + 5) + doc_bytes + b"\x00"


def _e_int32(name: str, val: int) -> bytes:
    return b"\x10" + name.encode() + b"\x00" + struct.pack("<i", val)


def _e_bool(name: str, val: bool) -> bytes:
    return b"\x08" + name.encode() + b"\x00" + (b"\x01" if val else b"\x00")


def _e_str(name: str, val: str) -> bytes:
    v = val.encode() + b"\x00"
    return b"\x02" + name.encode() + b"\x00" + struct.pack("<i", len(v)) + v


def _op_msg(doc: bytes) -> bytes:
    body = struct.pack("<I", 0) + b"\x00" + doc  # flagBits=0, section kind 0
    length = 16 + len(body)
    header = struct.pack("<iiii", length, 1, 0, OP_MSG)
    return header + body


class MongoNoAuth(Check):
    id = "mongodb-no-auth"
    name = "MongoDB 인증 없음"
    description = "인증 없이 listDatabases(읽기 전용)가 수행되는지 확인 (데이터 미열람)"
    severity = "high"
    order = 335
    detected = ["mongodb"]

    def run(self, target):
        doc = _bson(
            _e_int32("listDatabases", 1)
            + _e_bool("nameOnly", True)
            + _e_str("$db", "admin")
        )
        try:
            with self.connect(target.ip, target.port) as sock:
                sock.sendall(_op_msg(doc))
                data = self.recv(sock)
        except OSError as e:
            return Result.unknown(f"MongoDB 점검 중단: {self.error_text(e)}")
        if not data:
            return Result.unknown("MongoDB 무응답 (수동 확인)")
        low = data.lower()
        if b"requires authentication" in low or b"not authorized" in low \
                or b"unauthorized" in low or b"authenticationfailed" in low:
            return Result.safe("MongoDB 인증 요구 (무인증 명령 거부)")
        if b"databases" in low or b"totalsize" in low or b"ismaster" in low:
            return Result.vulnerable("MongoDB 무인증 노출 (인증 없이 데이터베이스 목록 조회 가능)")
        return Result.unknown("MongoDB 응답 불명확 (수동 확인)")
