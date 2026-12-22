"""대용량 pcap을 2단계로 보는 로컬 뷰어 (침해사고 분석용).

1단계: 파일을 한 번 훑어 연결 목록과 HTTP 요청 목록을 만든다(색인은 pcap 옆에 저장해 다음부터 바로 연다).
2단계: 목록에서 고른 연결의 패킷만 꺼내 요청·응답 헤더와 본문을 보여준다.
요청·응답 JSON의 키를 목록의 열로 추가해 값으로 거르고, 그 결과를 CSV(분할 저장 가능)로 내보낸다.
전송된 파일을 목록으로 보고 골라서 추출한다.

사용 예:
    python pcap_viewer.py big.pcap
    python pcap_viewer.py big.pcap --port 9000 --keylog sslkeys.log
    python pcap_viewer.py cap_001.pcap cap_002.pcap cap_003.pcap   (나뉜 파일을 이어서)
"""

import sys

# 옛 파이썬은 아래 모듈을 읽다가 알아보기 힘든 문법 오류로 멈추므로, 먼저 버전을 보고 이유를 알린다.
if sys.version_info < (3, 11):
    sys.exit("파이썬 3.11 이상이 필요합니다(지금 %s). https://www.python.org/downloads/ 에서 받아 설치하세요."
             % sys.version.split()[0])

import argparse
import array
import base64
import binascii
import bisect
import contextlib
import csv
import errno
import functools
import hashlib
import importlib.util
import io
import ipaddress
import json
import math
import mimetypes
import multiprocessing
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import webbrowser
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, quote, unquote, unquote_plus, unquote_to_bytes, urlsplit

if os.name == "nt":
    import msvcrt
else:
    import fcntl

import pcap_detect as pd
import pcap_extract as px
import pcap_http as ph
import pcap_index as pi
import pcap_query as pq

HERE = Path(__file__).resolve().parent
PROFILES = Path.home() / ".pcap-viewer" / "profiles.json"
LOCKS = PROFILES.parent / "locks"  # 뷰어 여럿이 같은 파일(색인, 설정)을 한쪽씩만 고치게 하는 잠금 파일
RECENT_MAX = 10          # 빈 화면에 보여줄 최근에 연 pcap 수
PARTS_MAX = 1000         # 한 번에 이어서 열 수 있는 pcap 수
PATH_SEP = "|"           # 이어 연 파일들의 경로를 한 글로 적을 때의 구분 글자(윈도우 파일 이름에 쓸 수 없는 글자)
DEFAULT_PORT = 8765      # 쓰고 있으면 다음 번호를 차례로 시도한다(뷰어를 여러 개 띄울 수 있게)
DETAIL_MAX = 300 << 20   # 상세 보기에서 한 연결을 해석할 최대 크기
BIG_FLOW = 20 << 20      # 이보다 큰 연결: 상세 보기는 헤더만, 본문 키 분석은 제외, 파일 추출은 디스크를 거쳐서
BIG_HEAD_PACKETS = 3000  # 큰 연결의 상세 보기에서 읽을 앞쪽 패킷 수
JSON_MAX = 2 << 20       # 이보다 큰 본문은 키 분석에서 뺀다
JSON_DEPTH = 1000        # SQLite가 읽는 JSON의 겹침 한도(3.42부터 1000겹, 그 전은 2000겹)
PREVIEW_PACKETS = 5000   # 원시 데이터 미리보기에 읽을 패킷 수
PREVIEW_BYTES = 100_000
BODY_TEXT_MAX = 200_000  # 화면에 보낼 본문 글자 수
PARALLEL_MIN = 3000      # 읽을 연결이 이보다 많으면 본문 읽기를 여러 프로세스로 나눈다
BATCH_FLOWS = 400        # 본문 읽기에서 한 번에 묶어 읽는 연결 수
BATCH_BYTES = 16 << 20   # 묶음 하나의 최대 크기(연결 크기의 합)
DB_MMAP = 0x7FFF0000     # 색인을 메모리에 비추는 최대 크기(SQLite 한도, 약 2GB). 실제 메모리는 읽은 만큼만 쓴다
DB_CACHE_KB = 65536      # 그보다 큰 색인을 위한 연결별 캐시(64MB)
BIG_SMALL_BODY = 1 << 20  # 큰 연결에서도 이 크기 이하의 응답 본문은 읽는다
STREAM_BODY = 64 << 10   # 스트림 보기에서 본문을 보여줄 기본 최대 크기
STREAM_BODY_MAX = 4 << 20
STREAM_TOTAL = 4 << 20   # 스트림 보기 한 번에 보낼 전체 글자 수
KEYWORD_MAX = 50_000     # 본문 검색에서 모을 최대 패킷 수(너무 흔한 글자 방지)
REGEX_SECONDS = 15       # 정규식 조건을 처음 쓸 때 시험 삼아 돌려 보는 시간 한도(줄 수에 따라 더 준다)
KEY_SAMPLE = 3000       # 어떤 키가 있는지 알아볼 때 살펴볼 요청 수
KEYS_MAX = 2000          # 키 목록으로 보내는 키 수. 키가 수만 개인 본문이 있으면 화면이 목록을 그리지 못한다
ARRAYS_MAX = 200         # '배열을 행으로 풀기'에 보여줄 배열 수(방향별)
HEAD_VALUE_MAX = 2000    # 헤더 저장소에 넣는 헤더 값 하나의 길이(긴 쿠키·토큰은 앞부분만)
# 헤더를 아직 읽지 않았을 때 '열 추가'에 보여 줄 흔한 헤더
COMMON_HEADERS = {"req": ["user-agent", "referer", "cookie", "x-forwarded-for", "authorization", "content-type", "origin",
                          "x-real-ip", "accept-language", "x-requested-with"],
                  "resp": ["server", "set-cookie", "location", "content-type", "content-encoding", "x-powered-by",
                           "content-disposition", "www-authenticate"]}
EXPORT_COLUMNS = ["time", "client_ip", "client_port", "server_ip", "server_port", "method", "host", "url",
                  "status", "resp_type", "resp_len"]
FLOW_SORT = {"first", "last", "pkts", "bytes", "cip", "cport", "sip", "sport", "app", "http", "c2s", "s2c", "info"}
HOST_SORT = {"ip", "flows", "pkts", "bytes", "peers", "ports", "http", "first", "last"}
HTTP_SORT = {"ts", "method", "host", "uri", "status", "resp_type", "req_type", "req_len", "resp_len", "fname",
             "cip", "cport", "sip", "sport", "alert", "took"}
TOOK = "CAST(ROUND((h.resp_ts - h.ts) * 1000) AS INTEGER)"  # 응답 시간(ms): 요청을 보낸 때부터 응답이 오기 시작한 때까지
# 열 필터(엑셀식)에서 고를 수 있는 열 -> SQL
FLOW_COLS = {k: "f." + k for k in ("cip", "cport", "sip", "sport", "app", "pkts", "bytes", "c2s", "s2c", "http", "info")}
HTTP_COLS = {"cip": "f.cip", "cport": "f.cport", "sip": "f.sip", "sport": "f.sport", "method": "h.method",
             "host": "h.host", "uri": "h.uri", "status": "h.status", "resp_type": "h.resp_type",
             "req_len": "h.req_len", "resp_len": "h.resp_len", "fname": "h.fname", "req_type": "h.req_type", "took": TOOK}
# 시간 그래프 막대 하나의 너비(초): 사람이 읽기 쉬운 단위로
TIME_STEPS = (0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800,
              3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 2592000)
ALERT_SORT = {"sev": "a.sev", "n": "a.n", "rule": "a.rule", "ts": "h.ts", "cip": "f.cip", "sip": "f.sip", "sport": "f.sport",
              "method": "h.method", "host": "h.host", "uri": "h.uri", "status": "h.status", "resp_len": "h.resp_len"}
VALUES_MAX = 500         # 열 필터에 보여줄 값 종류 수
STATS_MAX = 1000         # 값 통계 창에 보여줄 값 종류 수
URI_PATH = "CASE WHEN instr(h.uri, '?') THEN substr(h.uri, 1, instr(h.uri, '?') - 1) ELSE h.uri END"  # 주소에서 ? 앞까지
# 파일 탭에서 '웹페이지·API·글자 응답 제외'를 켰을 때 빼는 형식(text/plain·빈 형식도 뺀다, 파일 이름이 있으면 남김)
WEB_TYPES = ("json", "html", "javascript", "css", "xml")
# 색인 파일이 없어졌거나 깨졌을 때 SQLite가 하는 말(검색식 탓이 아니다)
INDEX_TROUBLE = ("unable to open database file", "database disk image is malformed", "file is not a database",
                 "no such table", "disk i/o error")
LINK_OK = {0, 1, 12, 101, 108, 113, 228, 229, 276}  # 색인기가 IP를 꺼낼 수 있는 링크 종류(pcap_index.dissect)
LINK_NAMES = {9: "PPP", 105: "802.11 무선랜", 119: "802.11 무선랜", 127: "802.11 무선랜(radiotap)", 163: "802.11 무선랜",
              189: "USB", 220: "USB", 249: "USB", 195: "IEEE 802.15.4", 201: "블루투스", 251: "블루투스 LE"}
LONE_SURROGATE = re.compile("[\ud800-\udfff]")  # JSON 본문에 \\ud800처럼 짝 없이 적힌 대리 문자(저장소에 넣을 수 없다)


@functools.lru_cache(maxsize=64)
def _network(value):
    return ipaddress.ip_network(value, strict=False)


@functools.lru_cache(maxsize=64)
def _regex(pattern):
    return re.compile(pattern, re.I)


def regexp(pattern, value):
    return value is not None and _regex(pattern).search(str(value)) is not None


def in_net(ip, net):
    try:
        return ipaddress.ip_address(ip) in _network(net)
    except ValueError:
        return False


def uparam(uri, name):
    """주소의 ?이름=값 에서 그 이름의 값(같은 이름이 여럿이면 첫 값). 없으면 None. 목록의 param.이름 열과 조건이 쓴다."""
    if not uri or "?" not in uri:
        return None
    for part in uri.split("?", 1)[1].split("#", 1)[0].split("&"):
        key, _, value = part.partition("=")
        if key == name or (("%" in key or "+" in key) and unquote_plus(key) == name):
            return unquote_plus(value)
    return None


def finite(obj):
    """JSON으로 보낼 값에서 무한대·NaN을 글자로 바꾼다. 본문에 1e999 같은 수가 있으면 생기는데,
    브라우저는 Infinity·NaN이 든 JSON을 읽지 못해 그 쪽의 목록 전체가 안 뜬다."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else "NaN" if obj != obj else "Infinity" if obj > 0 else "-Infinity"
    if isinstance(obj, dict):
        return {key: finite(value) for key, value in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [finite(value) for value in obj]
    return obj


def die_with_parent():
    """따로 띄운 프로세스(본문 읽기 일꾼, 정규식 시험)에서 부른다: 뷰어가 죽으면 따라 죽는다.
    그러지 않으면 뷰어를 작업 관리자에서 끝냈을 때 pcap을 잡은 채 계속 남는다."""
    parent = getattr(multiprocessing, "parent_process", lambda: None)()
    if parent is not None:
        def watch():
            parent.join()
            os._exit(1)
        threading.Thread(target=watch, daemon=True).start()


def open_index(db, body_db, results=()):
    """색인과 본문 저장소를 읽기 전용으로 연다. results: 본문 검색 결과들(kwhit 함수가 쓴다)."""
    con = pi.connect_ro(db)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout = 60000")
        con.execute("ATTACH DATABASE ? AS bd", (Path(body_db).resolve().as_uri() + "?mode=ro",))
        # 색인이 수백 MB가 되면 기본 캐시(2MB)로는 조회마다 디스크를 다시 읽는다. 파일을 메모리에 비춰 OS 캐시를 쓴다.
        for name in ("main", "bd"):
            con.execute(f"PRAGMA {name}.mmap_size = {DB_MMAP}")
            con.execute(f"PRAGMA {name}.cache_size = {-DB_CACHE_KB}")
        con.create_function("in_net", 2, in_net, deterministic=True)
        con.create_function("regexp", 2, regexp, deterministic=True)
        con.create_function("uparam", 2, uparam, deterministic=True)
        con.create_function("wide", 2, pq.wide_text, deterministic=True)
        con.create_function("kwhit", 3, lambda sid, level, key: key in results[sid][0][level][results[sid][1]])
    except BaseException:  # 깨진 색인: 닫지 않으면 파일을 잡고 있어, 색인을 새로 만들어도 바꿔 넣지 못한다
        con.close()
        raise
    return con


def regex_helper(conn):
    """정규식이 든 조건의 건수를 대신 세어 주는 프로세스(RegexHelper가 띄운다).
    뷰어가 시간을 재다가 안 끝나면 이 프로세스를 끝낸다."""
    die_with_parent()
    with contextlib.suppress(KeyboardInterrupt):  # 검은 창에서 Ctrl+C: 조용히 끝낸다
        while True:
            try:
                db, body_db, sql, params, results = conn.recv()
            except (EOFError, OSError):
                return
            try:
                con = open_index(db, body_db, results)
                try:
                    answer = con.execute(sql, params).fetchone()[0]
                finally:
                    con.close()
            except Exception:  # 조회 자체가 안 된다: 뷰어가 직접 돌려서 그 오류를 보여 준다
                answer = None
            conn.send(answer)


class RegexHelper:
    """정규식 도우미 프로세스 하나를 맡는다. 띄우는 데 0.5초쯤 걸려서 처음 쓸 때 띄우고 계속 쓴다.
    색인은 물어볼 때마다 열고 닫으므로 다른 pcap을 열어도 그대로 쓴다."""

    def __init__(self):
        self.lock = threading.Lock()  # 한 번에 하나씩 물어본다(부르는 쪽이 잡는다)
        self.proc = self.conn = None

    def stop(self):
        proc, conn, self.proc, self.conn = self.proc, self.conn, None, None
        with contextlib.suppress(Exception):
            if proc is not None:
                proc.terminate()
                proc.join(5)
        with contextlib.suppress(Exception):
            if conn is not None:
                conn.close()

    def count(self, db, body_db, sql, params, results, limit):
        """조건에 맞는 줄 수. limit초 안에 못 끝내면 도우미를 끝내고 TimeoutError.
        도우미를 띄울 수 없거나 조회가 안 되면 None(부른 쪽이 전처럼 직접 돌린다)."""
        try:
            if self.proc is None or not self.proc.is_alive():
                self.stop()
                ctx = multiprocessing.get_context("spawn")
                self.conn, child = ctx.Pipe()
                self.proc = ctx.Process(target=regex_helper, args=(child,), daemon=True)
                self.proc.start()
                child.close()
            self.conn.send((str(db), str(body_db), sql, list(params), list(results)))
            if self.conn.poll(limit):
                return self.conn.recv()
        except Exception:
            self.stop()
            return None
        self.stop()
        raise TimeoutError


REGEX = RegexHelper()


def mark_downloaded(path):
    """추출한 파일에 '인터넷에서 받은 파일' 표시(Zone.Identifier)를 붙인다. pcap에서 꺼낸 파일은 누가 보낸 것인지 모르므로,
    브라우저로 받은 파일처럼 실행 파일은 윈도우가 한 번 묻고 오피스 문서는 제한된 보기로 열리게 한다.
    파일 내용과 해시는 바뀌지 않는다. NTFS가 아니면(USB의 exFAT 등) 붙지 않는다."""
    if os.name == "nt":
        try:
            with open(f"{path}:Zone.Identifier", "w", encoding="ascii") as f:
                f.write("[ZoneTransfer]\nZoneId=3\n")
        except OSError:
            pass


def needles_for(text):
    """찾을 글자가 패킷 안에서 나타날 수 있는 모양들(소문자 bytes).
    한글은 UTF-8, CP949, JSON의 \\uXXXX, URL 인코딩 네 가지로 찾는다."""
    low = text.lower()
    out = {low.encode("utf-8")}
    try:
        out.add(low.encode("cp949"))
    except UnicodeEncodeError:
        pass
    if not text.isascii():
        out.add(json.dumps(text)[1:-1].lower().encode("ascii"))
        out.add(quote(text).lower().encode("ascii"))
    return sorted(out)


class JobCancelled(Exception):
    """사용자가 작업을 중지했다."""


# ---------------------------------------------------------------- 본문 JSON 다루기

def body_json(message):
    """요청이나 응답의 본문이 JSON(또는 폼)이면 JSON 글자로 돌려준다. 아니면 None."""
    body = message["body"] if message else None
    if not body or len(body) > JSON_MAX:
        return None
    obj = None
    if body.lstrip()[:1] in (b"{", b"["):
        try:
            obj = json.loads(body.decode("utf-8-sig", "replace"))
        except ValueError:
            return None
    elif "x-www-form-urlencoded" in message["hmap"].get("content-type", "").lower():
        obj = dict(parse_qsl(px.decode_text(body), keep_blank_values=True))
    if not isinstance(obj, (dict, list)) or not obj:
        return None
    try:
        text = json.dumps(obj, ensure_ascii=False, allow_nan=False)
    except ValueError:
        # NaN·Infinity·1e999: 표준 JSON이 아니다. 그대로 넣으면 SQLite 3.42 전 판은 그 본문에서 오류를 내 본문 키 열
        # 조회 전체가 안 되고, 새 판도 무한대 값을 돌려줘 목록 응답이 깨진다. 글자로 바꿔 둔다.
        text = json.dumps(finite(obj), ensure_ascii=False)
    if text.count("{") + text.count("[") > JSON_DEPTH and not sqlite_reads(text):
        return None  # 1000겹 넘게 겹친 본문: SQLite가 못 읽어, 하나만 있어도 본문 키 열 조회 전체가 오류가 된다
    return LONE_SURROGATE.sub("\ufffd", text)


def sqlite_reads(text):
    """SQLite가 이 JSON을 읽을 수 있는지."""
    con = sqlite3.connect(":memory:")
    try:
        return bool(con.execute("SELECT json_valid(?)", (text,)).fetchone()[0])
    except sqlite3.Error:
        return False
    finally:
        con.close()


def analyze_batch(pcap, meta, batch):
    """연결 묶음의 요청·응답 JSON 본문을 뽑는다(다른 프로세스에서도 돌린다).
    batch: [(cip, cport, 패킷 위치 bytes, [(요청 번호, method, uri)])] → [(요청 번호, 요청 JSON, 응답 JSON)]"""
    flows = []
    for cip, cport, offs, _ in batch:
        offsets = array.array("Q")
        offsets.frombytes(bytes(offs))
        flows.append((cip, cport, offsets))
    records = []
    for (_, _, _, rows), pairs in zip(batch, ph.read_flows(pcap, meta, flows)):
        try:
            mapped = Viewer.map_pairs(rows, pairs) if pairs else {}
        except Exception:
            mapped = {}
        for hid, _, _ in rows:
            req, resp = mapped.get(hid, (None, None))
            try:
                records.append((hid, body_json(req), body_json(resp)))
            except Exception:  # 본문 하나가 이상해도 '읽음'으로 남겨 다시 시도하지 않게 한다
                records.append((hid, None, None))
    return records


def head_json(message):
    """요청이나 응답의 헤더를 {소문자 이름: 값} JSON 글자로. 같은 이름이 여럿이면 ', '로 잇는다. 없으면 None."""
    if not message:
        return None
    out = {}
    for line in message["headers"]:
        name, colon, value = line.partition(":")
        name = name.strip().lower()
        if not colon or not name or len(name) > 80:
            continue
        value = value.strip()[:HEAD_VALUE_MAX]
        out[name] = f"{out[name]}, {value}"[:HEAD_VALUE_MAX] if name in out else value
    return LONE_SURROGATE.sub("\ufffd", json.dumps(out, ensure_ascii=False)) if out else None


def head_batch(pcap, meta, batch):
    """연결 묶음의 요청·응답 헤더를 뽑는다(다른 프로세스에서도 돌린다).
    batch는 analyze_batch와 같다 → [(요청 번호, 요청 헤더 JSON, 응답 헤더 JSON)]"""
    flows = []
    for cip, cport, offs, _ in batch:
        offsets = array.array("Q")
        offsets.frombytes(bytes(offs))
        flows.append((cip, cport, offsets))
    records = []
    for (_, _, _, rows), pairs in zip(batch, ph.read_flows(pcap, meta, flows)):
        try:
            mapped = Viewer.map_pairs(rows, pairs) if pairs else {}
        except Exception:
            mapped = {}
        for hid, _, _ in rows:
            req, resp = mapped.get(hid, (None, None))
            try:
                records.append((hid, head_json(req), head_json(resp)))
            except Exception:  # 헤더 하나가 이상해도 '읽음'으로 남긴다
                records.append((hid, None, None))
    return records


def detect_batch(pcap, meta, batch):
    """연결 묶음의 요청 헤더·본문과 응답 본문에서 의심스러운 것을 찾는다(다른 프로세스에서도 돌린다).
    batch는 analyze_batch와 같다 → [(요청 번호, 규칙 이름, 위험도, 근거, None)]"""
    flows = []
    for cip, cport, offs, _ in batch:
        offsets = array.array("Q")
        offsets.frombytes(bytes(offs))
        flows.append((cip, cport, offsets))
    found = []
    for (_, _, _, rows), pairs in zip(batch, ph.read_flows(pcap, meta, flows)):
        try:
            mapped = Viewer.map_pairs(rows, pairs) if pairs else {}
        except Exception:
            mapped = {}
        for hid, (req, resp) in mapped.items():
            try:
                found += [(hid, name, sev, text, None) for name, sev, text in pd.scan_messages(req, resp)]
            except Exception:  # 요청 하나가 이상해도 나머지는 계속 본다
                pass
    return found


def flatten(obj, prefix, out):
    """중첩 객체를 {'resp.a.b': 값}으로 편다. 배열은 JSON 글자로 한 칸에 넣는다."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            flatten(value, f"{prefix}.{key}", out)
    elif isinstance(obj, list):
        out[prefix] = json.dumps(obj, ensure_ascii=False)
    else:
        out[prefix] = "" if obj is None else obj
    return out


def array_paths(obj, prefix=""):
    """행으로 풀 수 있는 배열(객체가 든 배열)의 경로들. 맨 바깥이 배열이면 ''."""
    if isinstance(obj, list):
        if not prefix and any(isinstance(v, dict) for v in obj):
            yield ""
    elif isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, list) and any(isinstance(v, dict) for v in value):
                yield path
            else:
                yield from array_paths(value, path)


def body_rows(obj, side, path):
    """본문 하나를 펼친 행들로. path가 None이 아니면 그 경로의 배열을 원소마다 한 행으로 푼다."""
    if path == "" and isinstance(obj, list):
        return [flatten(item, side, {}) for item in obj]
    if path and isinstance(obj, dict):
        parent, keys = obj, path.split(".")
        for key in keys[:-1]:
            parent = parent.get(key) if isinstance(parent, dict) else None
        items = parent.get(keys[-1]) if isinstance(parent, dict) else None
        if isinstance(items, list) and items:
            rows = []
            for item in items:
                parent[keys[-1]] = item
                rows.append(flatten(obj, side, {}))
            parent[keys[-1]] = items
            return rows
    return [flatten(obj, side, {})]


# ---- URL 인코딩(%EA%B0%80)·base64 풀기. 화면(pcap_viewer.html의 decodeText)과 규칙이 같아야 한다
PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
PERCENTS = re.compile(r"(?:%[0-9a-fA-F]{2})+")
FORM_LIKE = re.compile(r"[A-Za-z0-9_.*%+\-]+")  # 통째로 URL 인코딩한 값: 여기서만 +를 빈칸으로 본다
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
B64_CORE = re.compile(r"[A-Za-z0-9+/]+|[A-Za-z0-9_\-]+")
B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_\-])(?:[A-Za-z0-9+/_\-]{16,}={0,2}|[A-Za-z0-9+/_\-]{6,}={1,2})(?![A-Za-z0-9+/_=\-])")
HEX = re.compile(r"[0-9a-fA-F]+")
DATA_URI = re.compile(r"data:[\w.+/\-]*(?:;[\w=.\-]+)*;base64,", re.I | re.A)
SHORT_TEXT = re.compile(r"""\{"[\x20-\x7e]*|[A-Za-z0-9 ._@:/\-=&\u3131-\u318e\uac00-\ud7a3]+""")
LONG_TEXT = re.compile("[\\t\\r\\n\\x20-\\x7e\\u00a0-\\u024f\\u0400-\\u04ff\\u2010-\\u2027\\u2030-\\u205e\\u20a9\\u20ac\\u2100-\\u27bf"
                       "\\u3000-\\u30ff\\u3130-\\u318f\\u3400-\\u9fff\\uac00-\\ud7a3\\uff00-\\uffef\\U0001f300-\\U0001faff]+")
HANGUL_BYTES = re.compile(rb"(?:[\t\r\n\x20-\x7e]|[\xb0-\xc8][\xa1-\xfe])+")  # EUC-KR 한글과 영문만
JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.S)


def url_text(s):
    """%XX를 글자로. UTF-8이 아니면 EUC-KR로 본다. 바뀐 것이 없으면 None."""
    if not PERCENT.search(s):
        return None
    if FORM_LIKE.fullmatch(s):
        s = s.replace("+", " ")
    odd = False

    def run(match, last=False):
        nonlocal odd
        data = unquote_to_bytes(match[0])
        for enc in ("utf-8", "cp949"):
            try:
                return data.decode(enc)
            except UnicodeDecodeError:
                odd = True
        return match[0]
    out = PERCENTS.sub(run, s)
    if odd and s.isascii():  # EUC-KR은 글자의 뒤 바이트가 그냥 영문자일 수 있어 통째로도 풀어 본다
        try:
            out = unquote_to_bytes(s).decode("cp949")
        except UnicodeDecodeError:
            pass
    out = CONTROL.sub(lambda m: f"%{ord(m[0]):02X}", out)  # 안 보이는 글자는 %00처럼 적힌 채로 둔다
    return None if out == s else out


def b64_text(s, least):
    """base64를 풀어 읽을 수 있는 글자가 나오면 그 글자를, 아니면 None. least: 이보다 짧으면 보지 않는다."""
    uri = DATA_URI.match(s)
    if uri:
        s, least = s[uri.end():], 4
    s = s.strip(" \t\r\n").replace("\r", "").replace("\n", "")
    core = s[:-2] if s.endswith("==") else s[:-1] if s.endswith("=") else s
    pad = len(s) - len(core)
    if len(s) < least or len(core) % 4 == 1 or (pad and len(s) % 4) or (not pad and len(s) % 4 and len(s) < 16):
        return None
    if not B64_CORE.fullmatch(core) or HEX.fullmatch(core):  # 숫자·해시는 base64로 보지 않는다
        return None
    core = core.replace("-", "+").replace("_", "/")
    try:
        data = base64.b64decode(core + "=" * (-len(core) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(data).decode().rstrip("=") != core:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp949", "replace") if len(core) >= 16 and HANGUL_BYTES.fullmatch(data) else None
    return text if (SHORT_TEXT if len(data) < 12 else LONG_TEXT).fullmatch(text) else None


def decode_text(s, url=True, b64=True):
    """URL 인코딩과 base64를 푼 글자. 겹쳐 있으면 다섯 겹까지 푼다. 풀 것이 없으면 그대로."""
    if s.lstrip()[:1] in ("{", "["):  # JSON이면 글자 값마다 따로 푼다
        try:
            json.loads(s)
        except (ValueError, RecursionError):
            pass
        else:
            def each(match):
                old = json.loads(match[0], strict=False)
                new = decode_text(old, url, b64)
                return match[0] if new == old else json.dumps(new, ensure_ascii=False)
            return JSON_STRING.sub(each, s)
    for _ in range(5):
        new = url_text(s) if url else None
        if new is None and b64:
            new = b64_text(s, 8)
        if new is None:
            break
        s = new
    if b64:  # 글 가운데 섞인 것(토큰, Authorization 헤더, 쿠키)
        def token(match):
            new = b64_text(match[0], 8)
            return match[0] if new is None else (url_text(new) if url else None) or new
        s = B64_TOKEN.sub(token, s)
    return s


def csv_cell(value):
    """엑셀이 수식으로 실행하지 않도록, 수식처럼 시작하는 글자 앞에 작은따옴표를 붙인다."""
    if isinstance(value, str) and value[:1] in ("=", "@", "+", "-", "\t", "\r"):
        try:
            float(value)
        except ValueError:
            return "'" + value
    return "" if value is None else value


MIME = mimetypes.MimeTypes()  # 윈도우 레지스트리를 읽지 않는 기본 표: PC마다 확장자가 달라지지 않게
RE_ABSOLUTE = re.compile(r"^[a-z][a-z0-9+.-]*://[^/?#]*", re.I)  # 프록시에 보낸 요청의 'http://호스트' 부분


def body_name(flow_id, n, side, tx):
    """상세 화면에서 본문을 저장할 이름. 응답은 받은 파일 이름(Content-Disposition) → 주소의 마지막 조각 순으로 쓰고,
    확장자가 없으면 형식(Content-Type)에 맞는 확장자를 붙인다. 앞에 연결 번호를 붙여 어디서 온 것인지 알게 한다."""
    headers = tx.get("resp_headers", []) if side == "resp" else tx.get("req_headers", [])

    def header(name):
        return next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith(name + ":")), "")

    name = ""
    if side == "resp":
        name = pi.disposition_name(header("content-disposition"))
        path = RE_ABSOLUTE.sub("", tx.get("uri", "")).split("?", 1)[0].split("#", 1)[0]
        name = name or unquote(path.rsplit("/", 1)[-1]).strip()
    name = name or ("response" if side == "resp" else "request")
    if not Path(name).suffix:
        ctype = header("content-type").split(";", 1)[0].strip().lower()
        ext = MIME.guess_extension(ctype) if ctype else None
        if not ext:  # 표에 없는 형식: 글자로 된 것은 열어 보기 쉽게
            ext = (".json" if ctype.endswith("+json") else ".xml" if ctype.endswith("+xml") else
                   ".txt" if ctype.startswith("text/") or ctype == "application/x-www-form-urlencoded" else ".bin")
        name += ext
    return px.safe_name(f"flow{flow_id}_{n}_{name}")


def _try_lock(f):
    if os.name == "nt":
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)  # 잠겨 있으면 OSError
    else:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(f):
    if os.name == "nt":
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(f, fcntl.LOCK_UN)


@contextlib.contextmanager
def file_lock(name, waiting=None):
    """뷰어 여러 개(다른 프로세스, 또는 같은 프로세스의 다른 스레드)가 같은 파일을 한쪽씩만 고치게 한다.
    먼저 잡은 쪽이 끝날 때까지 waiting()을 부르며 기다린다(waiting이 예외를 내면 기다리기를 그만둔다).
    잠금은 잡은 프로세스가 죽어도 저절로 풀린다. 잠금 파일(빈 파일)은 지우지 않는다: 지우는 사이에 다른 쪽이
    같은 이름으로 새로 잡으면 잠금이 둘이 된다."""
    try:
        LOCKS.mkdir(parents=True, exist_ok=True)
        f = open(LOCKS / name, "a+b")
    except OSError:  # 잠금 파일을 둘 수 없다(홈 폴더에 쓸 수 없음): 잠그지 않고 한다
        f = None
    if f is None:
        yield
        return
    with f:
        while True:
            try:
                _try_lock(f)
                break
            except OSError:
                if waiting:
                    waiting()
                time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(f)


TMP_LOCKS = []  # 이 프로세스가 쓰는 임시 폴더의 잠금 파일(잡고 있는 동안에는 다른 뷰어가 그 폴더를 치우지 않는다)


def new_tmp():
    """뷰어가 쓸 임시 폴더를 만든다."""
    folder = Path(tempfile.mkdtemp(prefix="pcapviewer_"))
    try:
        f = open(folder / "alive.lock", "a+b")
        _try_lock(f)
        TMP_LOCKS.append(f)
    except OSError:
        pass
    return folder


def clean_old_tmp():
    """죽은 뷰어가 남긴 임시 폴더를 치운다. 검은 창을 닫아 끄면 치울 틈이 없어 실행할 때마다 하나씩 쌓이고,
    큰 연결을 추출하던 중이었으면 그 연결을 이어 붙인 큰 파일도 남는다."""
    try:
        folders = list(Path(tempfile.gettempdir()).glob("pcapviewer_*"))
    except OSError:
        return
    for folder in folders:
        try:
            lock = folder / "alive.lock"
            if lock.exists():
                with open(lock, "a+b") as f:
                    _try_lock(f)  # 주인이 살아 있으면 여기서 OSError
                    _unlock(f)
            elif time.time() - folder.stat().st_mtime < 86400:  # 잠금 파일이 없는 것(만드는 중이거나 옛 판): 하루 지난 것만
                continue
            shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            pass


def index_lock_name(db):
    """색인 파일 하나에 하나씩인 잠금 이름(같은 파일을 가리키는 경로는 같은 이름)."""
    key = os.path.normcase(str(Path(db).resolve()))
    return "index-" + hashlib.sha1(key.encode("utf-8", "surrogatepass")).hexdigest()[:20] + ".lock"


def _read_profiles():
    """(설정, 읽었는지). 파일이 없으면 빈 설정을 읽은 것으로 친다."""
    for attempt in range(10):
        try:
            profiles = json.loads(PROFILES.read_text(encoding="utf-8"))
            break
        except FileNotFoundError:
            return {}, True
        except PermissionError:  # 다른 뷰어가 새 파일로 바꿔 넣는 그 순간: 조금 뒤에 다시 읽는다
            if attempt == 9:
                return {}, False
            time.sleep(0.02)
        except (OSError, ValueError):
            return {}, False
    return (profiles, True) if isinstance(profiles, dict) else ({}, False)


def load_profiles():
    """저장해 둔 설정(본문 키 열 설정, 최근에 연 pcap). 없거나 읽지 못하면 빈 설정.
    잠그지 않고 읽는다: 고치는 쪽이 새 파일을 다 쓴 뒤 바꿔 넣으므로 쓰다 만 파일을 읽는 일은 없다."""
    return _read_profiles()[0]


def update_profiles(change):
    """설정 파일을 읽어 change(설정)로 고친 뒤 다시 쓰고, change가 돌려준 것을 돌려준다.
    뷰어 여럿이 동시에 고쳐도 서로 고친 것을 지우지 않게 잠그고, 쓰다 만 파일을 남기지 않게 새 파일을 다 쓴 뒤
    바꿔 넣는다. 파일이 깨져 읽을 수 없으면 덮어쓰지 않는다(그 안의 설정을 잃지 않게)."""
    with file_lock("profiles.lock"):
        profiles, ok = _read_profiles()
        if not ok:
            raise ValueError(f"설정 파일을 읽지 못해 저장하지 않았습니다. 파일을 고치거나 다른 곳으로 옮기세요: {PROFILES}")
        result = change(profiles)
        PROFILES.parent.mkdir(parents=True, exist_ok=True)
        part = PROFILES.with_name(PROFILES.name + ".part")
        part.write_text(json.dumps(profiles, ensure_ascii=False, indent=1), encoding="utf-8")
        for attempt in range(20):  # 다른 뷰어가 읽는 중이거나 백신이 잠깐 열고 있으면 바꿔 넣지 못한다
            try:
                os.replace(part, PROFILES)
                break
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.05)
        return result


def join_paths(files):
    """이어 연 파일들의 경로를 한 글로(화면과 주고받고 최근 목록에 적는 모양). check_pcaps가 다시 나눈다."""
    return PATH_SEP.join(map(str, files))


def remember_recent(pcap):
    """연 pcap(이어 열었으면 join_paths의 글)을 최근 목록 맨 앞에 둔다. 빈 화면에서 다시 고를 수 있게 한다."""
    def change(profiles):
        recent = [p for p in profiles.get("recent", []) if p != str(pcap)]
        profiles["recent"] = [str(pcap)] + recent[:RECENT_MAX - 1]
    try:
        update_profiles(change)
    except (OSError, ValueError):  # 기억하지 못해도 여는 데는 지장이 없다
        pass


def recent_files():
    return [p for p in load_profiles().get("recent", [])
            if isinstance(p, str) and all(os.path.isfile(part) for part in p.split(PATH_SEP))]


def recent_folders():
    """최근에 연 파일들이 있는 폴더(최근 것부터)."""
    return [Path(p.split(PATH_SEP)[0]).parent for p in recent_files()]


def explain_os(e, where=True):
    """파일 오류를 사람이 읽을 글로. 윈도우가 영어나 번호로만 알려 주는 것을 풀어 쓴다. where: 어느 파일인지 붙인다."""
    code = getattr(e, "winerror", None)
    if isinstance(e, FileNotFoundError):
        text = "파일이나 폴더를 찾을 수 없습니다"
    elif isinstance(e, PermissionError):
        text = "다른 프로그램이 쓰고 있거나 권한이 없어 열 수 없습니다"
    elif isinstance(e, (FileExistsError, NotADirectoryError)):
        text = "그 자리에 같은 이름의 파일이 있습니다"
    elif e.errno == errno.ENOSPC or code in (39, 112):
        text = "디스크에 남은 공간이 없습니다"
    elif code in (123, 161, 267) or e.errno == errno.EINVAL:
        text = "폴더나 파일 이름이 올바르지 않습니다"
    else:
        text = str(e.strerror or e)
    name = e.filename if isinstance(e.filename, str) else ""
    return f"{text}: {name}" if where and name else text


# 압축된 채로는 읽지 못하는 파일의 첫 바이트. pcap을 압축해 주고받는 일이 흔해 따로 알려 준다
PACKED = ((b"\x1f\x8b", "gzip(.gz)"), (b"PK\x03\x04", "zip"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\xfd7zXZ\x00", "xz"),
          (b"BZh", "bzip2"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"Rar!", "rar"))


def check_pcap(text):
    """열 pcap 경로를 확인해 돌려준다. 탐색기의 '경로로 복사'가 붙이는 따옴표는 뗀다."""
    text = str(text or "").strip().strip('"').strip("'").strip()
    if not text:
        raise ValueError("파일 경로를 넣으세요.")
    if text.lower().startswith("file:"):  # 브라우저 주소창에서 복사한 file:///C:/... 모양
        text = unquote(urlsplit(text).path)
        if re.match(r"/[A-Za-z]:", text):
            text = text[1:]
    path = Path(os.path.expandvars(text)).expanduser()
    if path.is_dir():
        raise ValueError(f"폴더입니다. 그 안의 pcap 파일을 고르세요: {path}")
    if not path.is_file():
        raise ValueError(f"파일이 없습니다: {path}")
    path = path.resolve()
    try:
        if not path.stat().st_size:
            raise ValueError(f"빈 파일입니다(0바이트): {path.name}")
        with path.open("rb") as f:
            head = f.read(8)
            for magic, kind in PACKED:
                if head.startswith(magic):
                    raise ValueError(f"{kind} 압축 파일입니다. 압축을 푼 뒤 그 안의 pcap 파일을 여세요.")
            f.seek(0)
            pi.read_header(f)  # pcap·pcapng가 아니면 여기서 알린다
    except OSError as e:
        raise ValueError(f"파일을 열 수 없습니다. {explain_os(e, where=False)}: {path}")
    return path


def check_pcaps(given):
    """열 pcap들의 경로를 확인해 목록으로 돌려준다. given은 경로 하나, 경로 목록, 또는 여러 경로를 적은 글(join_paths의 글,
    탐색기에서 여럿을 골라 '경로로 복사'한 것). 둘 이상이면 첫 패킷의 시각 순서로 세운다(같은 파일은 한 번만)."""
    if isinstance(given, (list, tuple)):
        texts = [str(p) for p in given]
    else:
        given = str(given or "")
        quoted = re.findall(r'"([^"]+)"', given)
        texts = quoted if len(quoted) > 1 else re.split(r"[|\r\n]+", given.strip().strip("|"))
    if len(texts) > PARTS_MAX:
        raise ValueError(f"한 번에 {PARTS_MAX:,}개까지 이어서 열 수 있습니다(고른 파일 {len(texts):,}개).")
    files, seen = [], set()
    for text in texts:
        try:
            path = check_pcap(text)
        except ValueError as e:
            name = re.split(r"[\\/]", text.strip().strip('"'))[-1]
            raise ValueError(f"{e}  ({name})" if len(texts) > 1 and name not in str(e) else str(e))
        key = os.path.normcase(str(path))
        if key not in seen:
            seen.add(key)
            files.append(path)
    if len(files) > 1:
        def when(path):
            try:
                ts = pi.first_time(path)
            except (OSError, ValueError):
                ts = None
            return ts is None, ts or 0, path.name.lower()  # 패킷이 없는 파일은 맨 뒤
        files.sort(key=when)
    return files


DROP_SECONDS = 3.0   # 끌어다 놓은 파일의 원래 자리를 찾는 데 쓰는 시간
DROP_DEPTH = 8       # 그때 내려가 보는 폴더 깊이
DROP_SPARE = 200 << 20  # 복사본을 만든 뒤에도 남겨 둘 디스크 공간
DROP_SKIP = {"windows", "program files", "program files (x86)", "programdata", "appdata", "system volume information",
             "node_modules", "__pycache__", "site-packages", "proc", "sys", "dev"}


def drop_folder():
    """끌어다 놓은 pcap의 원래 자리를 찾지 못했을 때 복사본을 두는 폴더."""
    return Path.home() / "pcap-viewer-drop"


def same_head(path, head):
    """파일의 앞부분이 head(bytes)와 같은가."""
    try:
        with open(path, "rb") as f:
            return f.read(len(head)) == head
    except OSError:
        return False


def find_dropped(name, size, mtime, near=(), head=b"", seconds=None):
    """브라우저 창에 끌어다 놓은 파일의 원래 자리를 찾는다. 브라우저는 파일의 위치를 알려 주지 않고 이름·크기·고친
    시각만 알려 주므로, 셋이 모두 같고 앞부분(head)도 같은 파일을 찾는다. near(지금·최근에 연 pcap의 폴더), 복사본 폴더,
    바탕 화면·다운로드·문서, 드라이브 순으로 얕은 폴더부터 seconds초(기본 DROP_SECONDS)만 본다. 못 찾으면 None."""
    want = name.lower()
    home = Path.home()
    roots = [str(p) for p in near] + [str(drop_folder())]
    roots += [str(home / d) for d in ("Desktop", "Downloads", "Documents", "OneDrive")] + [str(home)]
    if os.name == "nt":
        roots += [f"{c}:\\" for c in "CDEFGHIJKLMNOPQRSTUVWXYZAB" if os.path.exists(f"{c}:\\")]
    else:
        roots += ["/mnt", "/media", "/tmp", "/"]
    deadline, seen, queue = time.monotonic() + (DROP_SECONDS if seconds is None else seconds), set(), deque((r, 0) for r in roots)
    while queue and time.monotonic() < deadline:
        folder, depth = queue.popleft()
        key = os.path.normcase(os.path.abspath(folder))
        if key in seen:
            continue
        seen.add(key)
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            low = entry.name.lower()
                            if depth < DROP_DEPTH and low not in DROP_SKIP and not low.startswith((".", "$")):
                                queue.append((entry.path, depth + 1))
                        elif entry.name.lower() == want:
                            st = entry.stat()
                            if st.st_size == size and (not mtime or abs(st.st_mtime - mtime) < 2.5) and same_head(entry.path, head):
                                return entry.path
                    except OSError:
                        continue
        except OSError:
            continue
    return None


def check_head(head):
    """끌어다 놓은 파일의 앞부분(bytes)만 보고 pcap인지 확인한다. 아니면 ValueError."""
    for magic, kind in PACKED:
        if head.startswith(magic):
            raise ValueError(f"{kind} 압축 파일입니다. 압축을 푼 뒤 그 안의 pcap 파일을 여세요.")
    try:
        pi.read_header(io.BytesIO(head))
    except ValueError:
        raise
    except Exception:  # 머리말보다 짧은 파일
        raise ValueError("pcap 또는 pcapng 파일이 아닙니다.")


def can_write(folder):
    """폴더에 파일을 만들 수 있는지 실제로 만들어 본다(윈도우의 os.access는 폴더의 권한 설정을 보지 않는다).
    tempfile은 쓰지 않는다: 윈도우에서 권한이 없으면 이름이 겹친 줄 알고 끝없이 다시 시도한다."""
    probe = Path(folder) / f".pcapviewer-{os.getpid()}-{time.time_ns()}.tmp"
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_TEMPORARY", 0))
    except OSError:
        return False
    os.close(fd)  # 윈도우에서는 닫으면 지워진다(O_TEMPORARY)
    if not hasattr(os, "O_TEMPORARY"):
        pi._discard(probe)
    return True


# 파일 열기 창. tkinter는 한 스레드에서만 써야 해서, 서버 안이 아니라 따로 띄운 파이썬이 창을 그린다.
PICK_SCRIPT = """
import json, sys, tkinter
from tkinter import filedialog
root = tkinter.Tk()
root.withdraw()
root.attributes("-topmost", True)  # 브라우저 창 뒤에 숨지 않게
paths = filedialog.askopenfilenames(parent=root, title="pcap 열기 (나뉜 파일은 여러 개를 함께 고르세요)", initialdir=sys.argv[1] or None,
                                    filetypes=[("캡처 파일", "*.pcap *.pcapng *.cap"), ("모든 파일", "*.*")])
print(json.dumps([paths] if isinstance(paths, str) and paths else list(paths or [])))
"""
PICK_LOCK = threading.Lock()


@functools.lru_cache(maxsize=None)
def picker_available():
    """이 파이썬에 tkinter가 있는지. python.org 설치판에는 있고, 임베디드(포터블) 판에는 없다."""
    return bool(importlib.util.find_spec("tkinter") and importlib.util.find_spec("_tkinter"))


def pick_file(initial):
    """파일 열기 창을 띄워 고른 경로를 돌려준다(여럿이면 join_paths의 글). 취소하면 ""."""
    if not picker_available():
        raise ValueError("이 파이썬에는 파일 열기 창(tkinter)이 없습니다. 경로를 칸에 붙여 넣어 여세요.")
    if not PICK_LOCK.acquire(blocking=False):
        raise ValueError("파일 열기 창이 이미 떠 있습니다. 작업 표시줄에서 찾아 보세요.")
    try:
        done = subprocess.run([sys.executable, "-c", PICK_SCRIPT, initial or ""], capture_output=True,
                              encoding="utf-8", errors="replace",
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    finally:
        PICK_LOCK.release()
    lines = done.stdout.strip().splitlines()
    if done.returncode or not lines:
        reason = (done.stderr.strip().splitlines() or ["알 수 없는 이유"])[-1]
        raise ValueError(f"파일 열기 창을 띄우지 못했습니다: {reason}")
    return join_paths(json.loads(lines[-1]))


def utc_offset(ts):
    """그 시각에 이 PC의 시간대가 UTC보다 몇 초 빠른지."""
    try:
        offset = datetime.fromtimestamp(ts or 0).astimezone().utcoffset()
    except (OSError, OverflowError, ValueError):  # 1970년 근처나 터무니없는 시각은 윈도우가 바꾸지 못한다
        offset = datetime.now().astimezone().utcoffset()
    return offset.total_seconds()


def tz_label(ts):
    """이 PC의 시간대를 'UTC+09:00' 모양으로. 화면과 CSV의 시각은 모두 이 시간대다."""
    minutes = int(utc_offset(ts) // 60)
    return f"UTC{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


def time_range(q, ctx):
    """기간 조건(tfrom, tto: 유닉스 초). 연결은 그 기간에 걸친 것, HTTP 요청은 요청 시각이 그 안인 것."""
    conds, params = [], []
    start, end = ("f.last", "f.first") if ctx == "flows" else ("h.ts", "h.ts")
    for key, col, op in (("tfrom", start, ">="), ("tto", end, "<=")):
        if q.get(key) not in (None, ""):
            conds.append(f"{col} {op} ?")
            params.append(float(q[key]))
    return " AND ".join(conds), params


def page(q):
    """목록 한 쪽의 (건수, 시작 위치). 터무니없는 값은 범위 안으로 맞춘다."""
    try:
        return max(1, min(int(q.get("limit", 200)), 1000)), max(0, min(int(q.get("offset", 0)), 1 << 62))
    except (TypeError, ValueError):
        raise ValueError("limit와 offset에는 숫자를 넣어야 합니다.")


def local_time(ts):
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")
    except (OSError, OverflowError, ValueError):  # 시각이 깨진 패킷: 숫자 그대로 적는다
        return str(ts)


class CsvParts:
    """CSV를 쓰다가 행 수나 용량 한도를 넘으면 다음 파일로 넘어간다. 파일마다 제목 줄을 넣는다."""

    def __init__(self, folder, stem, header, max_rows=0, max_bytes=0):
        self.folder, self.stem, self.header = folder, stem, header
        self.max_rows, self.max_bytes = max_rows, max_bytes
        self.files, self.file, self.size = [], None, 0
        self.writer = csv.writer(self)

    def write(self, text):  # csv.writer가 부른다
        data = text.encode("utf-8")
        self.size += len(data)
        self.file.write(data)

    def _open(self):
        split = self.max_rows or self.max_bytes
        name = f"{self.stem}_{len(self.files) + 1:03d}.csv" if split else f"{self.stem}.csv"
        self.file = (self.folder / name).open("wb")
        self.file.write(b"\xef\xbb\xbf")  # 엑셀이 한글을 알아보게
        self.size = 3
        self.files.append({"name": name, "rows": 0, "size": 0})
        self.writer.writerow(self.header)

    def add(self, row):
        current = self.files[-1] if self.file else None
        if current is None or (self.max_rows and current["rows"] >= self.max_rows) \
                or (self.max_bytes and current["rows"] and self.size >= self.max_bytes):
            self.close()
            self._open()
            current = self.files[-1]
        self.writer.writerow([csv_cell(v) for v in row])
        current["rows"] += 1

    def close(self):
        if self.file:
            self.file.close()
            self.files[-1]["size"] = self.size
            self.file = None


# ---------------------------------------------------------------- 뷰어 본체

class Viewer:
    def __init__(self, files, db, tshark, keylog):
        self.files, self.pcap = files, files[0]  # 이어 연 파일들(보통 하나)과 그 첫 파일(폴더·이름의 기준)
        self.source = files if len(files) > 1 else files[0]  # 색인기와 패킷 읽기에 넘기는 모양
        self.more = len(files) - 1
        self.path = join_paths(files)
        self.name = self.pcap.name + (f" 외 {self.more:,}개" if self.more else "")
        self.stem = self.pcap.stem + (f"+{self.more}" if self.more else "")  # 저장하는 파일·폴더 이름의 앞부분
        self.db, self.tshark, self.keylog = db, tshark, keylog
        self.body_db = Path(str(db) + ".body")  # 읽어 둔 요청·응답 JSON 본문
        self.status = {"state": "indexing", "read": 0, "size": sum(p.stat().st_size for p in files), "packets": 0,
                       "error": ""}
        self.meta = None
        self.lock = threading.Lock()   # tshark는 한 번에 하나만 돌린다
        self.cache = (None, None)      # (연결 번호, 그 연결의 HTTP 거래 목록)
        self.search_lock = threading.Lock()
        self.searches = {}             # 찾은 글자 -> 본문 검색 결과
        self.job_lock = threading.Lock()
        self.job = None                # 진행 중이거나 방금 끝난 작업(본문 읽기, CSV 저장, 파일 추출)
        self.folders = set()           # 이 뷰어가 결과를 저장한 폴더(폴더 열기 허용 대상)
        self.counts = None             # (연결 수, HTTP 줄 수, 요청 수): 색인은 바뀌지 않으므로 한 번만 센다
        self.body_count = 0            # 본문을 읽어 둔 요청 수
        self.rev = 0                   # 본문 저장소가 바뀔 때마다 오른다(조회 결과 캐시를 버리는 기준)
        self.host_cache = {}           # 조건 → IP별 통계·시간 그래프 결과
        self.span = None               # 연결 전체의 (처음, 마지막) 시각. 시간 그래프의 가로 범위
        self.totals = {}               # 조건 → 건수. 같은 조건으로 다음 쪽을 볼 때 다시 세지 않는다
        self.workers = max(1, min(6, (os.cpu_count() or 2) // 2))
        self.eager_bodies = True       # 색인할 때 본문도 같이 읽는다(러스트 색인기만)
        self.head_done = False         # 헤더 저장소를 다 채웠는지(헤더 열·조건을 처음 쓸 때 채운다)
        self.closed = False            # 화면에서 다른 pcap을 열어 이 뷰어는 더 쓰지 않는다
        self.broken = False            # 색인 파일이 없어졌거나 깨진 것을 봤다: 이 pcap을 다시 열면 색인을 새로 만든다
        self.beside = can_write(self.pcap.parent)  # pcap 옆에 쓸 수 있는지(못 쓰면 색인·결과를 다른 곳에 둔다)
        self.regex_ok = set()          # 이 pcap의 데이터에서 시간 안에 끝난다고 확인한 정규식 조건
        self.regex_bad = {}            # 시간 안에 안 끝난 조건 → 안내 글(같은 것을 다시 넣으면 바로 알린다)
        self.tmp = new_tmp()

    def explain(self, e):
        """오류를 화면에 보여줄 글로 바꾼다. 따로 풀어 쓸 것이 없으면 None."""
        if isinstance(e, OSError):
            gone = next((p for p in self.files if not p.is_file()), None)
            if gone:
                return ("pcap 파일을 찾을 수 없습니다. 옮기거나 지우지 않았는지, 드라이브(USB·네트워크)가 빠지지 않았는지 "
                        f"확인하세요: {gone}")
            return explain_os(e)
        if isinstance(e, sqlite3.Error):
            text = str(e).lower()
            if any(part in text for part in INDEX_TROUBLE):
                self.broken = True
                return ("색인 파일이 없어졌거나 깨졌습니다. 위쪽 'pcap 열기…'에서 이 파일을 다시 열면 "
                        "색인을 새로 만듭니다.")
            if "disk is full" in text:
                return "디스크에 남은 공간이 없습니다."
            if "malformed json" in text:  # 옛 판이 읽어 둔 본문(지금은 그런 본문을 저장하지 않는다)
                return ("읽어 둔 본문 중에 SQLite가 읽지 못하는 JSON이 있습니다(옛 판이 저장한 것). 뷰어를 닫고 "
                        f"{self.body_db} 파일을 지운 뒤 다시 열면 본문을 새로 읽습니다.")
            if "too many sql variables" in text or "expression tree is too large" in text:
                return "검색 조건이 너무 깁니다. 조건을 줄여 주세요."
        return None

    def close(self):
        """다른 pcap을 열 때 부른다. 색인 중이면 멈추고(만들던 색인은 지운다), 진행 중인 작업도 멈춘다."""
        self.closed = True
        self.cancel_job()

    def check_open(self, *args):
        """색인·본문 읽기의 진행 알림 자리에 넣는다. 뷰어가 닫혔으면 멈추게 한다."""
        if self.closed:
            raise JobCancelled()

    def index(self, force):
        def waiting():
            self.check_open()
            self.status["wait"] = ("다른 뷰어 창(또는 방금 멈춘 색인 작업)이 이 pcap의 색인 파일을 쓰고 있어 끝나기를 기다립니다. "
                                   "다 만들어지면 그 색인을 같이 씁니다.")

        try:
            built = {}
            # 같은 pcap을 뷰어 둘이 동시에 열면(같은 파일을 두 번 끌어다 놓기 등) 만들던 색인 파일을 같이 써서 둘 다
            # 깨진다. 한쪽이 다 만들 때까지 다른 쪽은 기다렸다가, 그 색인이 맞으면 다시 만들지 않고 쓴다.
            with file_lock(index_lock_name(self.db), waiting):
                self.status.pop("wait", None)
                if force or not pi.is_current(self.db, self.source):
                    def progress(read, size, packets):
                        self.check_open()
                        self.status.update(read=read, size=size, packets=packets)
                    began = time.time()
                    engine = pi.build_index(self.source, self.db, progress, bodies=self.eager_bodies, info=built)
                    # 어느 색인기로 얼마나 걸렸는지 남긴다(러스트 색인기와 파이썬 색인기를 견줘 볼 수 있게)
                    took = time.time() - began
                    self.status.update(indexer=engine, index_seconds=round(took, 1), index_bodies=bool(built.get("bodies")))
                    print(f"색인 완료: {took:.1f}초 ({'러스트' if engine == 'native' else '파이썬'} 색인기"
                          f"{', 본문 읽기 포함' if built.get('bodies') else ''})", flush=True)
            self.meta = pi.load_meta(self.db)
            self.init_body()
            if built.get("deferred"):  # 러스트 색인기가 파이썬에게 넘긴 드문 연결의 본문을 마저 읽는다
                self.analyze({}, self.check_open)
            self.status["state"] = "ready"
        except JobCancelled:  # 다른 pcap을 열었다
            self.status["state"] = "closed"
        except Exception as e:  # 화면에 이유를 보여준다
            self.status.update(state="error", error=(explain_os(e) if isinstance(e, OSError) else None) or str(e))

    def open_body(self, signature):
        con = sqlite3.connect(self.body_db, timeout=60)
        try:
            con.execute("CREATE TABLE IF NOT EXISTS info(key TEXT PRIMARY KEY, value TEXT)")
            row = con.execute("SELECT value FROM info WHERE key = 'signature'").fetchone()
            if not row or row[0] != signature:
                con.execute("DROP TABLE IF EXISTS body")
                con.execute("DROP TABLE IF EXISTS finding")
                con.execute("DROP TABLE IF EXISTS head")
                con.execute("DELETE FROM info WHERE key IN ('detect', 'head')")
                con.execute("INSERT OR REPLACE INTO info VALUES('signature', ?)", (signature,))
            con.execute("CREATE TABLE IF NOT EXISTS body(id INTEGER PRIMARY KEY, req TEXT, resp TEXT)")
            # 요청·응답 헤더({소문자 이름: 값} JSON). 헤더를 열이나 조건으로 쓸 때 pcap을 한 번 다시 읽어 채운다
            con.execute("CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY, req TEXT, resp TEXT)")
            self.head_done = bool(con.execute("SELECT 1 FROM info WHERE key = 'head'").fetchone())
            # 의심 트래픽 찾기의 결과: 요청 번호, 규칙 이름, 위험도(3 높음 ~ 1 낮음), 근거, 관련 요청을 고르는 검색식
            con.execute("CREATE TABLE IF NOT EXISTS finding(hid INT, rule TEXT, sev INT, evidence TEXT, query TEXT)")
            con.execute("CREATE INDEX IF NOT EXISTS finding_hid ON finding(hid)")
            con.commit()
            self.body_count = con.execute("SELECT COUNT(*) FROM body").fetchone()[0]
        finally:
            con.close()

    def init_body(self):
        """본문 저장소를 준비한다. 다른 pcap이나 옛 색인의 것이면 비운다."""
        signature = pi.body_signature(self.meta)
        try:
            self.open_body(signature)
        except sqlite3.DatabaseError as e:
            # 본문 저장소가 깨졌다(쓰다가 꺼졌거나 다른 파일이 그 이름으로 있음). pcap에서 다시 읽으면 되는 것이라
            # 버리고 새로 만든다. 그러지 않으면 이 pcap을 영영 열 수 없다.
            print(f"본문 저장소를 읽을 수 없어 새로 만듭니다({e}): {self.body_db}", flush=True)
            for suffix in ("", "-journal", "-wal", "-shm"):
                pi._discard(Path(str(self.body_db) + suffix))
            self.open_body(signature)
        con = self.connect()
        try:
            self.counts = con.execute("SELECT (SELECT COUNT(*) FROM flows), (SELECT COUNT(*) FROM http), "
                                      "(SELECT COUNT(*) FROM http WHERE method != '')").fetchone()[:]
        finally:
            con.close()

    def total(self, con, sql, params, results=(), body=False):
        """건수를 센다. 같은 조건의 건수는 기억해 둔다(다음 쪽 보기, 정렬 바꾸기)."""
        key = (sql, tuple(params), tuple((r["keyword"], side) for r, side in results), self.rev if body else -1)
        value = self.totals.get(key)
        if value is None:
            value = con.execute(sql, params).fetchone()[0]
            with self.job_lock:
                if len(self.totals) >= 64:
                    self.totals.clear()
                self.totals[key] = value
        return value

    def connect(self, results=()):
        return open_index(self.db, self.body_db, results)

    def check_regex(self, sql, params, results):
        """정규식이 든 조건을 이 pcap에 처음 쓸 때, 그 건수를 도우미 프로세스에게 먼저 세게 한다. sql: 건수를 세는 SQL.
        (a+)+ 처럼 반복이 겹친 정규식은 데이터에 따라 끝없이 오래 걸리는데, 파이썬의 정규식은 도는 동안 다른 스레드를
        모두 세워서 뷰어 전체가 멈춘다. 주소 같은 값은 pcap을 만든 쪽이 정하므로 일부러 그렇게 만들 수도 있다.
        시간 안에 끝나면 그 뒤로는 바로 돌리고(센 건수는 목록이 그대로 쓴다), 안 끝나면 도우미만 끝내고 알린다."""
        if " REGEXP ?" not in sql:
            return
        key = (sql, tuple(params), tuple((r["keyword"], side) for r, side in results), self.rev)
        with REGEX.lock:  # 같은 조건이 한꺼번에 여러 번 와도 한 번만 돌려 본다
            if key in self.regex_bad:
                raise pq.QueryError(self.regex_bad[key])
            if key in self.regex_ok:
                return
            limit = REGEX_SECONDS + sum((self.counts or (0, 0))[:2]) / 50000
            try:
                count = REGEX.count(self.db, self.body_db, sql, params, results, limit)
            except TimeoutError:
                text = (f"정규식이 너무 오래 걸려 멈췄습니다({limit:.0f}초 넘음). (a+)+ 나 (a|aa)+ 처럼 반복 안에 반복이 든 꼴이면 "
                        "풀어 쓰거나, contains 로 먼저 좁혀서 쓰세요.")
                if len(self.regex_bad) >= 64:
                    self.regex_bad.clear()
                self.regex_bad[key] = text
                raise pq.QueryError(text) from None
            if count is None:  # 도우미를 쓸 수 없거나 조회가 안 된다: 기억하지 않고 전처럼 직접 돌린다
                return
            if len(self.regex_ok) >= 256:
                self.regex_ok.clear()
            self.regex_ok.add(key)
        with self.job_lock:  # total()이 같은 SQL을 다시 세지 않게 한다
            if len(self.totals) >= 64:
                self.totals.clear()
            self.totals[key] = count

    # ---- 검색 조건

    def keyword_search(self, text):
        """패킷 본문에서 글자를 찾아, 그 글자가 나온 연결과 HTTP 요청의 번호를 방향별로 모은다.
        파일 전체를 한 번 읽으므로 큰 파일에서는 시간이 걸린다. 결과는 기억해 둔다."""
        key = text.lower()
        with self.search_lock:
            if key in self.searches:
                return self.searches[key]
            if len(key.encode("utf-8")) < 2:
                raise pq.QueryError("본문 검색은 두 글자 이상으로 하세요.")
            con = self.connect()
            try:
                def progress(read, size):
                    self.status["search"] = {"read": read, "size": size, "keyword": text}
                progress(0, self.meta["size"])
                hits, truncated = pi.keyword_scan(self.source, self.meta, con, needles_for(text), KEYWORD_MAX, progress)
                clients, https = {}, {}
                flow_ids = sorted({h[0] for h in hits})
                for i in range(0, len(flow_ids), 500):
                    part = flow_ids[i:i + 500]
                    marks = ",".join("?" * len(part))
                    for fid, cip, cport in con.execute(f"SELECT id, cip, cport FROM flows WHERE id IN ({marks})", part):
                        clients[fid] = (cip, cport)
                    for hid, fid, ts in con.execute(
                            f"SELECT id, flow, ts FROM http WHERE flow IN ({marks}) ORDER BY flow, ts", part):
                        times, ids = https.setdefault(fid, ([], []))
                        times.append(ts or 0)
                        ids.append(hid)
            finally:
                con.close()
                self.status.pop("search", None)
            result = {"f": {"any": set(), "req": set(), "resp": set()}, "h": {"any": set(), "req": set(), "resp": set()},
                      "keyword": text, "packets": len(hits), "truncated": truncated}
            for fid, ts, src, sport in hits:
                client = clients.get(fid)
                # 출발지가 보낸 패킷이면 요청, 목적지가 보낸 패킷이면 응답으로 본다
                side = "req" if client and pi.ip_text(src) == client[0] and sport == client[1] else "resp"
                result["f"]["any"].add(fid)
                result["f"][side].add(fid)
                if fid in https:  # 그 시각 바로 앞의 요청에 딸린 것으로 본다
                    times, ids = https[fid]
                    hid = ids[max(bisect.bisect_right(times, ts) - 1, 0)]
                    result["h"]["any"].add(hid)
                    result["h"][side].add(hid)
            if len(self.searches) >= 8:
                self.searches.pop(next(iter(self.searches)))
            self.searches[key] = result
            return result

    def _finish(self, sql, params, searches, q, ctx):
        """본문 검색 칸을 조건에 더하고, 본문 검색을 실행해 안내 글을 만든다."""
        if q.get("kw"):
            searches.append((q["kw"], q.get("kwside") if q.get("kwside") in ("req", "resp") else "any"))
            atom = f"kwhit({len(searches) - 1}, 'h', h.id)" if ctx == "http" else f"kwhit({len(searches) - 1}, 'f', f.id)"
            sql = f"({sql} AND {atom})" if sql else atom
        results = [(self.keyword_search(text), side) for text, side in searches]
        notes = []
        for result, _ in results:
            note = f"본문 검색 '{result['keyword']}': 패킷 {result['packets']:,}개에서 찾음"
            if result["truncated"]:
                note += f" (너무 많아 앞쪽 {KEYWORD_MAX:,}개에서 멈췄습니다. 결과가 일부일 수 있습니다)"
            notes.append(note)
        if notes:  # 받은 그대로의 패킷만 훑는다: 없다고 나와도 압축·암호화된 본문에는 있을 수 있다
            notes[-1] += " · 압축(gzip)·암호화된 본문은 찾지 못합니다"
        return sql, params, results, notes

    @staticmethod
    def column_filters(q, ctx, explode=None, neutral=False, skip=None):
        """열 필터(고른 값만 values / 뺀 값 except, 포함하는 글자, 최소·최대)를 SQL로. (조건, 값들, 본문 키를 쓰는지)
        skip: 이 열의 필터는 뺀다(그 열의 값 목록을 뽑을 때)."""
        filters = q.get("filters") or []
        if isinstance(filters, str):
            filters = json.loads(filters)
        table = FLOW_COLS if ctx == "flows" else HTTP_COLS
        conds, params, uses = [], [], set()
        when, more = time_range(q, ctx)
        if when:
            conds.append(when)
            params += more
        for item in filters[:40]:
            col = str(item["col"])
            if col == skip:
                continue
            if col in table:
                expr = table[col]
            elif ctx == "http" and pq.value_kind(col):
                kind = pq.value_kind(col)
                uses.add(kind)
                if neutral and kind == "body":  # 본문을 아직 안 읽은 줄은 '모름'으로 둔다
                    conds.append("NULL")
                    continue
                expr = pq.body_expr(col, explode)
            else:
                raise ValueError(f"필터를 걸 수 없는 열입니다: {col}")
            parts = []
            values = item.get("values")
            if isinstance(values, list):
                plain = [v for v in values if v is not None and v != ""][:VALUES_MAX]
                picks = []
                if plain:
                    picks.append(f"{expr} IN ({','.join('?' * len(plain))})")
                    params += plain
                if len(plain) < len(values):
                    picks.append(f"({expr} IS NULL OR {expr} = '')")
                parts.append("(" + " OR ".join(picks) + ")" if picks else "0")
            skipped = item.get("except")  # 체크를 푼 값만 뺀다(목록에 다 못 보여 준 값은 남는다)
            if isinstance(skipped, list):
                plain = [v for v in skipped if v is not None and v != ""][:VALUES_MAX]
                if plain:
                    parts.append(f"({expr} IS NULL OR {expr} NOT IN ({','.join('?' * len(plain))}))")
                    params += plain
                if len(plain) < len(skipped):
                    parts.append(f"({expr} IS NOT NULL AND {expr} != '')")
            if item.get("contains"):
                parts.append(f"instr(lower(CAST({expr} AS TEXT)), lower(?)) > 0")
                params.append(str(item["contains"]))
            for key, op in (("min", ">="), ("max", "<=")):
                if item.get(key) not in (None, ""):
                    parts.append(f"{expr} {op} ?")
                    params.append(float(item[key]))
            if parts:
                conds.append("(" + " AND ".join(parts) + ")")
        return " AND ".join(conds), params, uses

    def where(self, q, skip=None):
        """연결 목록·IP별 통계용 조건. (WHERE 절, 값들, 본문 검색 결과들, 안내 글)"""
        sql, params, searches, _ = pq.compile_query(q.get("query", ""), "flows")
        sql, params, results, notes = self._finish(sql, params, searches, q, "flows")
        extra, more, _ = self.column_filters(q, "flows", skip=skip)
        if extra:
            sql, params = (f"({sql}) AND {extra}" if sql else extra), params + more
        if sql:
            self.check_regex(f"SELECT COUNT(*) FROM flows f WHERE {sql}", params, results)
        return (" WHERE " + sql if sql else ""), params, results, notes

    @staticmethod
    def key_columns(q):
        """목록에 추가한 열(본문 키·헤더·주소의 값) 이름들과, 행으로 풀 배열 (방향, 경로)."""
        cols = q.get("cols") or []
        if isinstance(cols, str):
            cols = json.loads(cols)
        cols = [pq.value_name(str(c)) for c in cols][:60]
        for name in cols:
            pq.body_expr(name)  # 이름 확인
        explode = None
        if q.get("explode"):
            side, _, path = str(q["explode"]).partition(":")
            if side in ("req", "resp"):
                explode = (side, path)
        return cols, explode

    def http_parts(self, q, files=False, neutral=False, skip=None):
        """HTTP 요청 목록(과 파일 목록)의 SQL 조각을 만든다.
        neutral=True면 본문 키 조건을 '아직 모름'으로 두어, 본문을 읽으면 맞을 수도 있는 줄까지 고른다."""
        cols, explode = self.key_columns(q)
        sql, params, searches, uses = pq.compile_query(q.get("query", ""), "http", explode, neutral)
        sql, params, results, notes = self._finish(sql, params, searches, q, "http")
        extra, more, filter_uses = self.column_filters(q, "http", explode, neutral, skip)
        if extra:
            sql, params = (f"({sql}) AND {extra}" if sql else extra), params + more
        kinds = {pq.value_kind(name) for name in cols}
        uses_body = "body" in uses or "body" in filter_uses
        need_head = bool({"head"} & (set(uses) | filter_uses | kinds))
        if files:
            cond = "(h.status BETWEEN 200 AND 299 AND (h.resp_len IS NULL OR h.resp_len > 0))"
            if q.get("webskip") in ("1", True, 1):
                web = " OR ".join(f"h.resp_type LIKE '%{t}%'" for t in WEB_TYPES)
                cond += f" AND (h.fname != '' OR NOT ({web} OR h.resp_type = 'text/plain' OR h.resp_type = ''))"
            sql = f"({sql} AND {cond})" if sql else cond
        need_body = "body" in kinds or uses_body
        base = "FROM http h JOIN flows f ON f.id = h.flow"
        if need_body or neutral:
            base += " LEFT JOIN bd.body b ON b.id = h.id"
        if need_head:
            base += " LEFT JOIN bd.head hd ON hd.id = h.id"
        if explode and need_body and not neutral:
            base += f" LEFT JOIN json_each(b.{explode[0]}, {pq.json_path(explode[1])}) e ON 1"
        exprs = [pq.body_expr(name, explode) for name in cols]
        if sql:
            self.check_regex(f"SELECT COUNT(*) {base} WHERE {sql}", params, results)
        return {"base": base, "sql": sql, "params": params, "results": results, "notes": notes,
                "cols": cols, "exprs": exprs, "need_body": need_body, "need_head": need_head}

    # ---- 1단계: 목록

    def summary(self):
        flows, http = self.counts[:2]
        m = self.meta
        warnings = []
        for name, part in zip([p.name for p in self.files], m["parts"]) if "parts" in m else [("", m)]:
            who = f"{name}: " if name else ""
            if part.get("breaks"):
                warnings.append(f"{who}파일 중간이 {part['breaks']:,}곳 깨져 있어 {part['skipped']:,}바이트를 건너뛰고 읽었습니다.")
            if part.get("read_to", part["size"]) < part["size"]:
                warnings.append(f"{who}파일 끝 {part['size'] - part['read_to']:,}바이트는 읽지 못했습니다(잘렸거나 깨진 파일). "
                                "그 앞까지의 내용만 보입니다.")
        warnings += self.part_warnings()
        if not m["packets"]:
            warnings.append("패킷이 하나도 없는 파일입니다.")
        elif not flows:  # 목록이 왜 비었는지 알려 준다
            link = m.get("linktype")
            if link is not None and link not in LINK_OK:
                name = LINK_NAMES.get(link)
                warnings.append(f"이 캡처의 링크 종류({link}{': ' + name if name else ''})는 읽지 못해 목록이 비어 있습니다. "
                                "이더넷·Linux cooked·raw IP로 캡처한 파일에서만 연결을 뽑아냅니다.")
            else:
                warnings.append(f"패킷 {m['packets']:,}개 가운데 IP 패킷이 없어 목록이 비어 있습니다"
                                "(ARP처럼 IP가 아닌 패킷만 있는 파일).")
        if not self.beside:
            warnings.append(f"pcap이 있는 폴더에 쓸 수 없어 색인은 {self.db.parent} 에, "
                            f"CSV·추출 파일은 {self.default_folder()} 에 둡니다.")
        parts = [{"name": path.name, "first": part["first"], "last": part["last"]}
                 for path, part in zip(self.files, m.get("parts", []))]
        return {"file": self.name, "parts": parts, "size": m["size"], "packets": m["packets"], "other": m["other"],
                "first": m["first"], "last": m["last"], "flows": flows, "http": http,
                "tshark": bool(self.tshark), "keylog": bool(self.keylog), "tz": tz_label(m["first"]),
                "warnings": warnings,
                "export_folder": str(self.default_folder())}

    def part_warnings(self):
        """이어 연 파일들에서 결과를 잘못 읽을 수 있는 것을 알린다."""
        out, end, late, blind = [], None, [], []
        for path, part in zip(self.files, self.meta.get("parts", [])):
            if not part["packets"]:
                continue
            if end is not None and part["first"] < end - 1:  # 1초쯤은 파일을 바꾸는 사이에 순서가 섞일 수 있다
                late.append(path.name)
            end = max(end or part["last"], part["last"])
            if part["linktype"] not in LINK_OK:
                blind.append(path.name)

        def names(items):
            return ", ".join(items[:3]) + (f" 외 {len(items) - 3:,}개" if len(items) > 3 else "")

        if late:
            out.append(f"앞 파일과 시간이 겹치는 파일이 있습니다({names(late)}). 같은 통신을 두 번 잡은 파일이면 패킷 수와 요청 건수가 "
                       "부풀고, 요청과 응답이 다른 파일에 나뉘어 있으면 짝이 어긋날 수 있습니다.")
        if blind and self.counts[0]:
            out.append(f"링크 종류를 읽지 못해 내용이 빠진 파일이 있습니다({names(blind)}).")
        return out

    def host_rows(self, q):
        """IP별 요약: 연결 수, 크기, 상대 IP 수, 상대 포트 수. side=s면 목적지 기준."""
        cond, params, results, notes = self.where(q)
        me, peer = ("f.sip", "f.cip") if q.get("side") == "s" else ("f.cip", "f.sip")
        sort = q.get("sort") if q.get("sort") in HOST_SORT else "flows"
        direction = "ASC" if q.get("dir") == "asc" else "DESC"
        limit, offset = page(q)
        con = self.connect(results)
        try:
            total = self.total(con, f"SELECT COUNT(DISTINCT {me}) FROM flows f{cond}", params, results, True)
            # 연결 전체를 묶어 세는 무거운 조회라, 같은 조건의 결과는 기억해 둔다
            sql = (f"SELECT {me} AS ip, {me} AS id, COUNT(*) AS flows, SUM(f.pkts) AS pkts, SUM(f.bytes) AS bytes, "
                   f"COUNT(DISTINCT {peer}) AS peers, COUNT(DISTINCT f.sport) AS ports, SUM(f.http) AS http, "
                   f"MIN(f.first) AS first, MAX(f.last) AS last FROM flows f{cond} GROUP BY {me} "
                   f"ORDER BY {sort} {direction}, 1 LIMIT ? OFFSET ?")
            key = (sql, tuple(params), limit, offset, tuple((r["keyword"], side) for r, side in results), self.rev)
            rows = self.host_cache.get(key)
            if rows is None:
                rows = [dict(r) for r in con.execute(sql, params + [limit, offset])]
                with self.job_lock:
                    if len(self.host_cache) >= 16:
                        self.host_cache.clear()
                    self.host_cache[key] = rows
        finally:
            con.close()
        return {"total": total, "rows": rows, "notes": notes}

    def flow_rows(self, q):
        cond, params, results, notes = self.where(q)
        sort = q.get("sort") if q.get("sort") in FLOW_SORT else "first"
        direction = "DESC" if q.get("dir") == "desc" else "ASC"
        limit, offset = page(q)
        con = self.connect(results)
        try:
            total = self.total(con, f"SELECT COUNT(*) FROM flows f{cond}", params, results, True)
            rows = con.execute(f"SELECT f.* FROM flows f{cond} ORDER BY f.{sort} {direction}, 1 LIMIT ? OFFSET ?",
                               params + [limit, offset]).fetchall()
        finally:
            con.close()
        return {"total": total, "rows": [dict(r) for r in rows], "notes": notes}

    def pending(self, q, files=False):
        """본문을 아직 읽지 않아 조건에 맞는지 알 수 없는 요청 수."""
        if self.body_count >= self.counts[2]:  # 모든 요청의 본문을 이미 읽었다
            return 0
        p = self.http_parts(q, files, neutral=True)
        cond = f" AND (({p['sql']}) IS NOT FALSE)" if p["sql"] else ""
        con = self.connect(p["results"])
        try:
            return self.total(con, f"SELECT COUNT(*) {p['base']} WHERE b.id IS NULL AND h.method != ''{cond}",
                              p["params"], p["results"], True)
        finally:
            con.close()

    def http_rows(self, q, files=False):
        p = self.http_parts(q, files)
        cond = " WHERE " + p["sql"] if p["sql"] else ""
        sort = q.get("sort", "")
        if re.fullmatch(r"c\d+", sort) and int(sort[1:]) < len(p["cols"]):
            order = f"({sort} IS NULL), {sort}"  # 추가한 열: 값이 없는 줄은 어느 방향으로 정렬해도 뒤로
        else:
            sort = sort if sort in HTTP_SORT else "ts"
            order = (f"f.{sort}" if sort in ("cip", "cport", "sip", "sport") else
                     "IFNULL(alert, 0)" if sort == "alert" else "took" if sort == "took" else f"h.{sort}")
        direction = "DESC" if q.get("dir") == "desc" else "ASC"
        limit, offset = page(q)
        select = (f"h.*, f.cip, f.cport, f.sip, f.sport, f.bytes AS flow_bytes, {TOOK} AS took, "
                  "(SELECT MAX(x.sev) FROM bd.finding x WHERE x.hid = h.id) AS alert"
                  + "".join(f", {e} AS c{i}" for i, e in enumerate(p["exprs"])))
        con = self.connect(p["results"])
        hidden = 0
        try:
            total = self.total(con, f"SELECT COUNT(*) {p['base']}{cond}", p["params"], p["results"], True)
            rows = con.execute(f"SELECT {select} {p['base']}{cond} ORDER BY {order} {direction}, h.id LIMIT ? OFFSET ?",
                               p["params"] + [limit, offset]).fetchall()
            if files and q.get("webskip") in ("1", True, 1) and not offset:  # 웹페이지·글자 응답 제외로 숨은 수
                every = self.http_parts(dict(q, webskip=""), files)
                where = " WHERE " + every["sql"] if every["sql"] else ""
                hidden = self.total(con, f"SELECT COUNT(*) {every['base']}{where}", every["params"],
                                    every["results"], True) - total
        finally:
            con.close()
        out = []
        for r in rows:
            row = dict(r)
            row["c"] = [row.pop(f"c{i}") for i in range(len(p["cols"]))]
            out.append(row)
        return {"total": total, "rows": out, "notes": p["notes"], "webhidden": hidden,
                "pending": self.pending(q, files) if p["need_body"] else 0,
                "need_head": p["need_head"] and not self.head_done}  # 헤더 열·조건을 쓰는데 헤더를 아직 안 읽었다

    def values(self, q):
        """열 필터용: 지금 조건(이 열의 필터만 빼고)에서 그 열에 어떤 값이 몇 건씩 있는지."""
        col, tab = q["col"], q.get("tab")
        if tab == "flows":
            cond, params, results, _ = self.where(q, skip=col)
            base, expr = "FROM flows f", FLOW_COLS[col]
        else:
            if col not in HTTP_COLS:  # 본문 키 열: 본문 저장소를 붙이도록 열 목록에 넣는다
                cols, _ = self.key_columns(q)
                q = dict(q, cols=cols + [col])
            p = self.http_parts(q, files=tab == "files", skip=col)
            _, explode = self.key_columns(q)
            base, params, results = p["base"], p["params"], p["results"]
            cond = " WHERE " + p["sql"] if p["sql"] else ""
            expr = HTTP_COLS.get(col) or pq.body_expr(col, explode)
        con = self.connect(results)
        try:
            rows = con.execute(f"SELECT {expr} AS v, COUNT(*) AS n {base}{cond} GROUP BY v ORDER BY n DESC, v "
                               f"LIMIT {VALUES_MAX + 1}", params).fetchall()
        finally:
            con.close()
        return {"values": [[r["v"], r["n"]] for r in rows[:VALUES_MAX]], "more": len(rows) > VALUES_MAX}

    def stats(self, q):
        """값 통계 창용: 지금 목록(이 열의 필터까지 적용한 것)에서 한 열의 값마다 건수·출발지 IP 수·처음·마지막과, 전체 요약."""
        col, tab = q["col"], q.get("tab")
        need = {"pending": 0, "need_head": False}
        if tab == "flows":
            cond, params, results, _ = self.where(q)
            base, expr, ts = "FROM flows f", FLOW_COLS[col], "f.first"
        else:
            cols, explode = self.key_columns(q)
            plain = col in HTTP_COLS
            # 배열을 행으로 푼 목록이면 목록과 같은 줄 수로 세도록 열을 그대로 두고, 아니면 이 열에 필요한 것만 붙인다
            q = dict(q, cols=(cols if explode else []) + ([] if plain else [col]))
            p = self.http_parts(q, files=tab == "files")
            base, params, results, ts = p["base"], p["params"], p["results"], "h.ts"
            cond = " WHERE " + p["sql"] if p["sql"] else ""
            expr = HTTP_COLS[col] if plain else pq.body_expr(col, explode)
            if col == "uri" and q.get("path") in ("1", True, 1):
                expr = URI_PATH
            need = {"pending": self.pending(q, tab == "files") if p["need_body"] else 0,
                    "need_head": p["need_head"] and not self.head_done}
        find, having, look = str(q.get("find") or ""), "", []
        if find:  # 값이 STATS_MAX보다 많을 때의 찾기. 주소에는 한글이 %EA…로 적혀 있으므로 그 꼴로도 찾는다
            having = " HAVING instr(lower(CAST(v AS TEXT)), lower(?)) OR instr(lower(CAST(v AS TEXT)), lower(?))"
            look = [find, quote(find)]
        number = "CASE WHEN typeof(v) IN ('integer', 'real') THEN v END"
        con = self.connect(results)
        try:
            rows = con.execute(f"SELECT {expr} AS v, COUNT(*) AS n, COUNT(DISTINCT f.cip) AS ips, MIN({ts}) AS a, MAX({ts}) AS z "
                               f"{base}{cond} GROUP BY v{having} ORDER BY n DESC, v LIMIT {STATS_MAX + 1}", params + look).fetchall()
            s = con.execute(f"SELECT COUNT(*) AS total, COUNT(NULLIF(v, '')) AS filled, COUNT(DISTINCT NULLIF(v, '')) AS kinds, "
                            f"COUNT({number}) AS numbers, MIN({number}) AS low, MAX({number}) AS high, AVG({number}) AS mean, "
                            f"TOTAL({number}) AS sum FROM (SELECT {expr} AS v {base}{cond})", params).fetchone()
        finally:
            con.close()
        return dict(need, summary=dict(s), rows=[list(r) for r in rows[:STATS_MAX]], more=len(rows) > STATS_MAX)

    def timeline(self, q):
        """시간 그래프용: 지금 목록에 있는 것을 시각별 칸으로 나눠 센다. 연결은 시작 시각, 요청은 요청 시각의 칸에 넣는다.
        rows는 [칸 번호, 종류, 건수, 크기]. early는 기간 전에 시작해 그래프에 넣을 자리가 없는 연결의 수."""
        tab = q.get("tab")
        kind = ("CASE WHEN EXISTS(SELECT 1 FROM bd.finding x WHERE x.hid = h.id) THEN 'alert' WHEN h.status >= 400 THEN 'err' "
                "WHEN h.status IS NULL THEN 'none' ELSE 'ok' END")
        explode = None
        if tab in ("flows", "hosts"):
            cond, params, results, _ = self.where(q)
            base, ts, size = "FROM flows f", "f.first", "f.bytes"
            kind = "CASE WHEN f.app IN ('HTTP', 'TLS', 'DNS') THEN f.app ELSE 'etc' END"
        else:
            ts, size = "h.ts", "h.resp_len"
            cols, explode = self.key_columns(q)
            q = dict(q, cols=cols if explode else [])  # 배열을 행으로 풀었으면 목록과 같은 줄 수로, 아니면 열은 필요 없다
            if tab == "alerts":
                p, base, cond, params = self.alert_parts(q)
                kind = "a.sev"
            else:
                p = self.http_parts(q, files=tab == "files")
                base, params, cond = p["base"], p["params"], " WHERE " + p["sql"] if p["sql"] else ""
            results = p["results"]
        con = self.connect(results)
        try:
            if self.span is None:
                self.span = tuple(con.execute("SELECT MIN(first), MAX(last) FROM flows").fetchone())
            lo, hi = self.span
            if lo is None:
                return {"n": 0, "rows": []}
            if q.get("tfrom") not in (None, ""):
                lo = max(lo, float(q["tfrom"]))
            if q.get("tto") not in (None, ""):
                hi = min(hi, float(q["tto"]))
            if hi < lo:  # pcap에 없는 기간
                return {"n": 0, "rows": []}
            try:
                bins = max(10, min(int(q.get("bins") or 120), 400))
            except (TypeError, ValueError):
                raise ValueError("bins에는 숫자를 넣어야 합니다.")
            step = next((s for s in TIME_STEPS if (hi - lo) / s <= bins), None) if hi > lo else 1
            if step is None:  # 시각이 깨져 수십 년에 걸친 파일
                step = math.ceil((hi - lo) / bins / 86400) * 86400
            zone = utc_offset(lo)  # 칸의 경계를 이 PC 시간대의 정각에 맞춘다
            t0 = math.floor((lo + zone) / step) * step - zone
            sql = (f"SELECT MAX(-1, CAST(({ts} - ?) / ? AS INT) - ({ts} < ?)) AS k, {kind} AS s, COUNT(*), "
                   f"{'NULL' if explode else f'TOTAL({size})'} {base}{cond} GROUP BY 1, 2")
            params = [t0, step, t0] + params
            key = (sql, tuple(params), tuple((r["keyword"], side) for r, side in results), self.rev)
            found = self.host_cache.get(key)
            if found is None:
                found = [list(r) for r in con.execute(sql, params)]
                with self.job_lock:
                    if len(self.host_cache) >= 16:
                        self.host_cache.clear()
                    self.host_cache[key] = found
        finally:
            con.close()
        n = int((hi - t0) / step) + 1
        early = sum(r[2] for r in found if r[0] < 0)
        return {"t0": t0, "step": step, "n": n, "early": early, "rows": [[min(r[0], n - 1), *r[1:]] for r in found if r[0] >= 0]}

    def keys(self, q):
        """현재 조건에 맞는 요청들의 본문에 어떤 키가 있는지(앞쪽 일부를 살펴서) 알려준다."""
        p = self.http_parts(q)
        _, explode = self.key_columns(q)
        base = p["base"] if "bd.body" in p["base"] else p["base"] + " LEFT JOIN bd.body b ON b.id = h.id"
        cond = f" AND ({p['sql']})" if p["sql"] else ""
        con = self.connect(p["results"])
        try:
            rows = con.execute(f"SELECT b.req, b.resp {base} WHERE (b.req IS NOT NULL OR b.resp IS NOT NULL){cond} "
                               f"GROUP BY h.id LIMIT {KEY_SAMPLE}", p["params"]).fetchall()
        finally:
            con.close()
        keys, arrays = {}, {"req": {}, "resp": {}}
        for row in rows:
            for side in ("req", "resp"):
                if row[side] is None:
                    continue
                try:
                    obj = json.loads(row[side])
                    paths = list(array_paths(obj))
                    flats = body_rows(obj, side, explode[1] if explode and explode[0] == side else None)
                except RecursionError:  # 수백 겹으로 겹친 본문 하나 때문에 키 목록 전체가 안 뜨면 안 된다: 건너뛴다
                    continue
                for path in paths:
                    if len(arrays[side]) < ARRAYS_MAX:
                        arrays[side].setdefault(path)
                seen = set()
                for flat in flats:
                    for key, value in flat.items():
                        info = keys.setdefault(key, {"key": key, "count": 0, "sample": ""})
                        if key not in seen:
                            seen.add(key)
                            info["count"] += 1
                        if info["sample"] == "" and value != "":
                            info["sample"] = str(value)[:80]
        found = list(keys.values())
        if len(found) > KEYS_MAX:  # 많이 나온 키부터 남긴다(순서는 처음 나온 차례 그대로)
            keep = {k["key"] for k in sorted(found, key=lambda k: -k["count"])[:KEYS_MAX]}
            found = [k for k in found if k["key"] in keep]
        params, headers = self.other_keys(p)
        return {"keys": found, "more": len(keys) - len(found), "arrays": {side: list(arrays[side]) for side in arrays},
                "sampled": len(rows), "pending": self.pending(q),
                "params": params, "headers": headers, "head_done": self.head_done}

    def other_keys(self, p):
        """'열 추가'에 보여 줄, 본문 키 말고 열로 쓸 수 있는 것: 주소의 ?이름=값 이름들과 헤더 이름들.
        지금 조건에 맞는 요청의 앞쪽 일부를 살핀다. 헤더를 아직 안 읽었으면 흔한 헤더 이름만 준다."""
        cond = f" AND ({p['sql']})" if p["sql"] else ""
        base = p["base"]
        con = self.connect(p["results"])
        try:
            uris = [r[0] for r in con.execute(f"SELECT h.uri {base} WHERE instr(h.uri, '?') > 0{cond} "
                                              f"GROUP BY h.id LIMIT {KEY_SAMPLE}", p["params"])]
            heads = []
            if self.head_done:
                if "bd.head" not in base:
                    base += " LEFT JOIN bd.head hd ON hd.id = h.id"
                heads = con.execute(f"SELECT hd.req, hd.resp {base} WHERE (hd.req IS NOT NULL OR hd.resp IS NOT NULL)"
                                    f"{cond} GROUP BY h.id LIMIT {KEY_SAMPLE}", p["params"]).fetchall()
        finally:
            con.close()

        def note(found, key, value):
            info = found.setdefault(key, {"key": key, "count": 0, "sample": ""})
            info["count"] += 1
            if info["sample"] == "" and value != "":
                info["sample"] = str(value)[:80]

        params = {}
        for uri in uris:
            seen = set()
            for part in uri.split("?", 1)[1].split("#", 1)[0].split("&"):
                name, _, value = part.partition("=")
                name = unquote_plus(name)
                if name and len(name) <= 80 and name not in seen:
                    seen.add(name)
                    note(params, "param." + name, unquote_plus(value))
        headers = {"req": {}, "resp": {}}
        for row in heads:
            for side in ("req", "resp"):
                try:
                    obj = json.loads(row[side]) if row[side] else {}
                except ValueError:
                    continue
                for name, value in obj.items():
                    note(headers[side], f"{side}header.{name}", value)
        if not self.head_done:
            headers = {side: {f"{side}header.{n}": {"key": f"{side}header.{n}", "count": "", "sample": ""}
                              for n in COMMON_HEADERS[side]} for side in headers}
        top = lambda found: sorted(found.values(), key=lambda k: -(k["count"] or 0))[:300]  # noqa: E731
        return top(params), {side: top(headers[side]) for side in headers}

    # ---- 작업(본문 읽기, CSV 저장, 파일 추출): 오래 걸릴 수 있어 따로 돌리고 진행률을 알린다

    def start_job(self, kind, func, opts):
        with self.job_lock:
            if self.job and self.job["state"] == "running":
                raise ValueError("다른 작업이 진행 중입니다. 끝난 뒤 다시 하세요.")
            job = self.job = {"kind": kind, "state": "running", "text": "준비 중…", "done": 0, "total": 0,
                              "result": None, "error": "", "cancel": False}

        def progress(text, done=0, total=0):
            if job["cancel"]:
                raise JobCancelled()
            job.update(text=text, done=done, total=total)

        def run():
            try:
                job["result"] = func(opts, progress)
                job["state"] = "done"
            except JobCancelled as e:
                job.update(state="cancelled", text=str(e) or ("중지했습니다. 그때까지 읽은 본문은 남아 있습니다."
                                                              if kind == "analyze" else
                                                              "중지했습니다. 다시 하면 남은 헤더만 읽습니다."
                                                              if kind == "headers" else "중지했습니다."))
            except Exception as e:
                job.update(state="error", error=self.explain(e) or str(e))
            finally:
                self.rev += 1

        threading.Thread(target=run, daemon=True).start()
        return {"started": kind}

    def cancel_job(self):
        with self.job_lock:
            if self.job and self.job["state"] == "running":
                self.job["cancel"] = True
                return {"cancelling": True}
        return {"cancelling": False}

    def default_folder(self):
        """CSV·추출 파일을 둘 폴더. pcap 옆에 쓸 수 없으면(읽기 전용 폴더·매체) 사용자 폴더 아래에 둔다."""
        parent = self.pcap.parent if self.beside else Path.home() / "pcap-viewer-export"
        return parent / f"{self.stem}_export"

    def out_folder(self, opts, sub=""):
        text = str(opts.get("folder") or "").strip().strip('"').strip()
        folder = Path(os.path.expandvars(text)).expanduser() if text else self.default_folder()
        if not folder.is_absolute():  # 폴더 이름만 쓰면 pcap이 있는 폴더 아래에 만든다(뷰어 프로그램 폴더가 아니라)
            folder = self.pcap.parent / folder
        if sub:
            folder = folder / sub
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise ValueError(f"저장할 폴더를 만들 수 없습니다({explain_os(e, where=False)}). 폴더 경로를 확인하세요: {folder}")
        self.folders.add(str(folder))
        return folder

    @staticmethod
    def map_pairs(rows, pairs):
        """다시 읽어낸 (요청, 응답) 쌍을 색인의 요청 줄(id, method, uri)과 순서대로 맞춘다. {요청 번호: 쌍}"""
        if len(rows) == len(pairs):
            return {row[0]: pair for row, pair in zip(rows, pairs)}
        mapped, j = {}, 0
        for pair in pairs:
            method, uri = pair[0]["parts"][0], pair[0]["parts"][1]
            for k in range(j, len(rows)):
                if rows[k][1] == method and (rows[k][2] or "")[:200] == uri[:200]:
                    mapped[rows[k][0]] = pair
                    j = k + 1
                    break
        return mapped

    @staticmethod
    def request_rows(con, flow_id):
        return con.execute("SELECT id, method, uri FROM http WHERE flow = ? AND method != '' ORDER BY n, id",
                           (flow_id,)).fetchall()

    def analyze(self, q, progress):
        """조건에 맞을 수 있는 요청 중 아직 안 읽은 것들의 JSON 본문을 읽어 저장한다.
        연결을 번호 순(= 파일 순)으로 묶어 묶음마다 파일을 한 번만 지나가고, 양이 많으면 여러 프로세스로 나눈다."""
        p = self.http_parts(q, neutral=True)
        cond = f" AND (({p['sql']}) IS NOT FALSE)" if p["sql"] else ""
        con = self.connect(p["results"])
        out = sqlite3.connect(self.body_db, timeout=60)
        try:
            flows = con.execute(f"SELECT h.flow, f.cip, f.cport, f.bytes, COUNT(*) {p['base']} "
                                f"WHERE b.id IS NULL AND h.method != ''{cond} GROUP BY h.flow ORDER BY h.flow",
                                p["params"]).fetchall()
            total, done, saved = sum(r[4] for r in flows), 0, 0
            progress(f"본문 읽는 중… 0 / {total:,}건", 0, total)

            def store(records, skipped, count):
                nonlocal done, saved
                records = records + [(hid, None, None) for hid in skipped]
                out.executemany("INSERT OR REPLACE INTO body VALUES(?,?,?)", records)
                out.commit()
                self.body_count += len(records)
                self.rev += 1
                saved += sum(1 for r in records if r[1] or r[2])
                done += count
                progress(f"본문 읽는 중… {done:,} / {total:,}건", done, total)

            self.run_batches(con, flows, analyze_batch, store)
        finally:
            self.body_count = out.execute("SELECT COUNT(*) FROM body").fetchone()[0]
            self.rev += 1
            out.close()
            con.close()
        return {"text": f"요청 {total:,}건의 본문을 읽었습니다. JSON 본문이 있는 것 {saved:,}건."}

    def read_headers(self, opts, progress):
        """모든 요청·응답의 헤더를 읽어 저장한다(pcap을 한 번 다시 읽는다). 헤더를 열이나 조건으로 쓸 수 있게 된다.
        중지하면 그때까지 읽은 것은 남고, 다시 하면 남은 것만 읽는다."""
        con = self.connect()
        out = sqlite3.connect(self.body_db, timeout=60)
        try:
            flows = con.execute("SELECT h.flow, f.cip, f.cport, f.bytes, COUNT(*) FROM http h JOIN flows f ON f.id = h.flow "
                                "LEFT JOIN bd.head hd ON hd.id = h.id WHERE h.method != '' AND hd.id IS NULL "
                                "GROUP BY h.flow ORDER BY h.flow").fetchall()
            total, done, big = sum(r[4] for r in flows), 0, 0
            progress(f"헤더 읽는 중… 0 / {total:,}건", 0, total)

            def store(records, skipped, count):
                nonlocal done, big
                out.executemany("INSERT OR REPLACE INTO head VALUES(?,?,?)", records + [(hid, None, None) for hid in skipped])
                out.commit()
                big += len(skipped)
                done += count
                self.rev += 1
                progress(f"헤더 읽는 중… {done:,} / {total:,}건", done, total)

            self.run_batches(con, flows, head_batch, store)
            with out:
                out.execute("INSERT OR REPLACE INTO info VALUES('head', '1')")
            self.head_done = True
        finally:
            self.rev += 1
            out.close()
            con.close()
        return {"text": f"요청 {total:,}건의 헤더를 읽었습니다. 이제 헤더를 열과 검색 조건으로 쓸 수 있습니다."
                        + (f" 큰 다운로드 연결의 요청 {big:,}건은 읽지 않았습니다." if big else "")}

    def run_batches(self, con, flows, worker, store):
        """연결들 [(연결 번호, cip, cport, 크기, 요청 수)]을 번호 순(= 파일 순)으로 묶어 worker(pcap, meta, 묶음)에 넘기고
        그 결과를 store(결과, 읽지 않고 건너뛴 요청 번호들, 요청 수)로 넘긴다. 양이 많으면 여러 프로세스로 나눈다."""
        pool, waiting = None, deque()
        if self.workers > 1 and len(flows) >= PARALLEL_MIN:
            try:
                pool = ProcessPoolExecutor(self.workers, initializer=die_with_parent)
            except (OSError, ValueError):
                pool = None

        def collect(everything):
            nonlocal pool
            while waiting and (everything or len(waiting) >= self.workers * 2 or waiting[0][0].done()):
                future, batch, skipped, count = waiting.popleft()
                try:
                    records = future.result()
                except Exception:  # 작업 프로세스가 죽었으면 여기서 직접 읽고, 남은 것도 직접 읽는다
                    if pool:
                        pool.shutdown(wait=False, cancel_futures=True)
                        pool = None
                    records = worker(self.source, self.meta, batch)
                store(records, skipped, count)

        try:
            i = 0
            while i < len(flows):
                part, size = [], 0
                while i < len(flows) and len(part) < BATCH_FLOWS and (not part or size + flows[i][3] <= BATCH_BYTES):
                    part.append(flows[i])
                    size += min(flows[i][3], BIG_FLOW)
                    i += 1
                ids = [r[0] for r in part]
                marks = ",".join("?" * len(ids))
                rows = {fid: [] for fid in ids}
                for fid, hid, method, uri in con.execute(
                        f"SELECT flow, id, method, uri FROM http WHERE flow IN ({marks}) AND method != '' "
                        "ORDER BY flow, n, id", ids):
                    rows[fid].append((hid, method, uri))
                small = [r[0] for r in part if r[3] <= BIG_FLOW]  # 큰 다운로드 연결은 읽지 않고 '읽음' 표시만 한다
                offs = {fid: bytearray() for fid in small}
                if small:
                    for fid, data in con.execute(f"SELECT flow, data FROM chunks WHERE flow IN ({','.join('?' * len(small))}) "
                                                 "ORDER BY flow, seq", small):
                        offs[fid] += data
                batch = [(r[1], r[2], bytes(offs[r[0]]), rows[r[0]]) for r in part if r[0] in offs]
                skipped = [hid for r in part if r[0] not in offs for hid, _, _ in rows[r[0]]]
                count = sum(r[4] for r in part)
                if pool:
                    try:
                        waiting.append((pool.submit(worker, self.source, self.meta, batch), batch, skipped, count))
                    except Exception:
                        pool = None
                if not pool and not (waiting and waiting[-1][1] is batch):
                    collect(True)
                    store(worker(self.source, self.meta, batch), skipped, count)
                collect(False)
            collect(True)
        finally:
            if pool:
                pool.shutdown(wait=True, cancel_futures=True)

    # ---- 의심 트래픽 찾기
    def detect(self, opts, progress):
        """웹 공격·정보유출로 의심되는 요청을 찾아 본문 저장소에 적어 둔다(전에 찾은 것은 바꿔 쓴다).
        deep이면 pcap을 다시 읽어 요청 헤더와 글자로 된 본문 모두를 본다. 아니면 주소와 읽어 둔 JSON 본문만 본다."""
        deep, began = bool(opts.get("deep")), time.time()
        total, found, big = self.counts[2], [], 0
        con = self.connect()
        try:
            groups, cache = pd.Groups(), {}
            for i, (hid, uri, host, method, status, cip) in enumerate(con.execute(
                    "SELECT h.id, h.uri, h.host, h.method, h.status, f.cip FROM http h JOIN flows f ON f.id = h.flow "
                    "WHERE h.method != ''")):
                if i % 20000 == 0:
                    progress(f"주소 검사 중… {i:,} / {total:,}건", i, total)
                hits = cache.get(uri)
                if hits is None:
                    hits = pd.scan_uri(uri)
                    if len(cache) < 300000:  # 같은 주소가 되풀이되는 일이 많다
                        cache[uri] = hits
                for name, sev, text in hits:
                    found.append((hid, name, sev, text, None))
                groups.add(hid, cip, host or "", method, uri, status)
            found += groups.hits()
            del groups, cache
            progress("묶어서 보는 중…(스캔, 무차별 대입)", total, total)
            found += pd.behavior(con)
            if deep:
                flows = con.execute("SELECT h.flow, f.cip, f.cport, f.bytes, COUNT(*) FROM http h JOIN flows f ON f.id = h.flow "
                                    "WHERE h.method != '' GROUP BY h.flow ORDER BY h.flow").fetchall()
                done = 0

                def store(records, skipped, count):
                    nonlocal done, big
                    found.extend(records)
                    big += len(skipped)
                    done += count
                    progress(f"헤더·본문 검사 중… {done:,} / {total:,}건", done, total)

                progress(f"헤더·본문 검사 중… 0 / {total:,}건", 0, total)
                self.run_batches(con, flows, detect_batch, store)
            else:
                for i, (hid, req, resp) in enumerate(con.execute(
                        "SELECT id, req, resp FROM bd.body WHERE req IS NOT NULL OR resp IS NOT NULL")):
                    if i % 2000 == 0:
                        progress(f"읽어 둔 본문 검사 중… {i:,}건", 0, 0)
                    found += [(hid, name, sev, text, None) for name, sev, text in pd.scan_stored(req, resp)]
        finally:
            con.close()
        seen, unique = set(), []  # 같은 요청에 같은 규칙은 한 번만(주소에서 걸린 것을 먼저 둔다)
        for row in found:
            if row[:2] not in seen:
                seen.add(row[:2])
                unique.append(row)
        info = {"version": pd.VERSION, "deep": deep, "requests": total, "findings": len(unique),
                "flagged": len({row[0] for row in unique}), "time": time.time(), "seconds": round(time.time() - began, 1),
                "big": big, "unread": 0 if deep else max(0, total - self.body_count)}
        out = sqlite3.connect(self.body_db, timeout=60)
        try:
            with out:
                out.execute("DELETE FROM finding")
                out.executemany("INSERT INTO finding VALUES(?,?,?,?,?)", unique)
                out.execute("INSERT OR REPLACE INTO info VALUES('detect', ?)", (json.dumps(info),))
        finally:
            out.close()
        with self.job_lock:  # alert 조건이 든 검색의 건수·통계는 다시 센다
            self.totals.clear()
            self.host_cache.clear()
        return {"text": f"요청 {total:,}건을 검사해 의심스러운 요청 {info['flagged']:,}건(항목 {len(unique):,}개)을 찾았습니다."}

    def detect_info(self, con):
        """마지막으로 찾은 때의 기록. 찾은 적이 없으면 None."""
        try:
            row = con.execute("SELECT value FROM bd.info WHERE key = 'detect'").fetchone()
            return json.loads(row[0]) if row else None
        except (sqlite3.Error, ValueError):
            return None

    def alert_parts(self, q):
        """의심 트래픽 목록의 SQL 조각: (http_parts의 결과, FROM 절, WHERE 절, 값들)."""
        p = self.http_parts(q)
        inner, inner_params = [], []
        cat = str(q.get("cat", ""))
        if cat in pd.CATS:
            inner.append("substr(rule, 1, ?) = ?")
            inner_params += [len(cat) + 1, cat + "."]
        elif cat in pd.RULES:
            inner.append("rule = ?")
            inner_params.append(cat)
        if str(q.get("sev", "")) in ("2", "3"):
            inner.append("sev >= ?")
            inner_params.append(int(q["sev"]))
        picked = "(SELECT hid, MAX(sev) AS sev, COUNT(*) AS n, MIN(rule) AS rule FROM bd.finding" + (
            " WHERE " + " AND ".join(inner) if inner else "") + " GROUP BY hid)"
        base = f"{p['base']} JOIN {picked} a ON a.hid = h.id"
        return p, base, " WHERE " + p["sql"] if p["sql"] else "", inner_params + p["params"]

    def alert_rows(self, q):
        """의심 트래픽 목록: 걸린 요청마다 한 줄. 검색식·기간은 HTTP 요청 목록과 같이 먹는다."""
        p, base, cond, params = self.alert_parts(q)
        order = ALERT_SORT.get(q.get("sort", ""), "a.sev")
        direction = "ASC" if q.get("dir") == "asc" else "DESC"
        limit, offset = page(q)
        con = self.connect(p["results"])
        try:
            total = con.execute(f"SELECT COUNT(*) {base}{cond}", params).fetchone()[0]
            rows = [dict(r) for r in con.execute(
                "SELECT h.id, h.flow, h.ts, h.method, h.host, h.uri, h.status, h.resp_type, h.resp_len, f.cip, f.cport, "
                f"f.sip, f.sport, a.sev, a.n {base}{cond} ORDER BY {order} {direction}, h.ts, h.id LIMIT ? OFFSET ?",
                params + [limit, offset])]
            alerts = {r["id"]: [] for r in rows}
            if rows:
                for hid, rule, sev, evidence, query in con.execute(
                        f"SELECT hid, rule, sev, evidence, query FROM bd.finding WHERE hid IN ({','.join('?' * len(rows))}) "
                        "ORDER BY sev DESC, rowid", list(alerts)):
                    alerts[hid].append({"rule": rule, "sev": sev, "evidence": evidence, "query": query,
                                        "title": pd.RULES.get(rule, ("", 0, rule))[2]})
            result = {"total": total, "rows": rows, "notes": p["notes"]}
            if not offset:  # 첫 쪽에만: 전체 요약과 마지막으로 찾은 때의 기록
                result.update(
                    detect=self.detect_info(con), version=pd.VERSION, cats=pd.CATS,
                    unread=max(0, self.counts[2] - self.body_count),
                    summary=[{"rule": rule, "sev": sev, "count": count, "title": pd.RULES.get(rule, ("", 0, rule))[2]}
                             for rule, sev, count in con.execute(
                                 "SELECT rule, MAX(sev), COUNT(*) FROM bd.finding GROUP BY rule ORDER BY MAX(sev) DESC, COUNT(*) DESC")])
        finally:
            con.close()
        for r in rows:
            r["alerts"] = alerts[r["id"]]
        return result

    def export(self, opts, progress):
        """현재 조건과 열 그대로 CSV로 저장한다. 행 수나 용량 기준으로 나눠 저장할 수 있다."""
        p = self.http_parts(opts)
        if p["need_body"] and self.pending(opts):
            self.analyze(opts, progress)
        if p["need_head"] and not self.head_done:
            self.read_headers(opts, progress)
        cond = " WHERE " + p["sql"] if p["sql"] else ""
        select = ("h.id, h.ts, f.cip, f.cport, f.sip, f.sport, h.method, h.host, h.uri, h.status, h.resp_type, "
                  "h.resp_len" + "".join(f", {e}" for e in p["exprs"]))
        folder = self.out_folder(opts)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        stem = f"{px.safe_name(str(opts.get('prefix') or '').strip() or self.stem)}_{stamp}"
        zone = tz_label(self.meta["first"])
        url, b64, keep = (opts.get(k) in ("1", True, 1) for k in ("dec_url", "dec_b64", "dec_keep"))
        keep = keep and (url or b64)
        head = [f"time ({zone})"] + EXPORT_COLUMNS[1:] + p["cols"]
        texts = [head.index("url"), *range(len(EXPORT_COLUMNS), len(head))]  # 디코딩하는 열: 주소와 추가한 열
        parts = CsvParts(folder, stem, head + ([f"{head[i]} (원본)" for i in texts] if keep else []),
                         int(opts.get("split_rows") or 0), int(float(opts.get("split_mb") or 0) * 1e6))
        by_ip, last_id, count = {}, None, 0
        con = self.connect(p["results"])
        try:
            total = con.execute(f"SELECT COUNT(*) {p['base']}{cond}", p["params"]).fetchone()[0]
            for row in con.execute(f"SELECT {select} {p['base']}{cond} ORDER BY h.ts, h.id", p["params"]):
                hid, ts, cip, cport, sip, sport, method, host, uri = row[:9]
                cells = [local_time(ts), cip, cport, sip, sport, method, host, f"http://{host}{uri}" if host else uri, *row[9:]]
                if url or b64:
                    old = [cells[i] for i in texts]
                    for i, value in zip(texts, old):
                        if isinstance(value, str):
                            cells[i] = decode_text(value, url, b64)
                    if keep:
                        cells += old
                parts.add(cells)
                stat = by_ip.setdefault(cip, [0, 0, ts, ts])  # [요청 수, 행 수, 처음, 마지막]
                stat[1] += 1
                stat[3] = ts
                if hid != last_id:
                    stat[0] += 1
                    last_id = hid
                count += 1
                if not count % 5000:
                    progress(f"CSV 쓰는 중… {count:,} / {total:,}행", count, total)
        except BaseException:  # 중지했거나 실패하면 쓰다 만 CSV를 남기지 않는다(일부만 든 파일을 전체로 오해하지 않게)
            parts.close()
            for item in parts.files:
                (folder / item["name"]).unlink(missing_ok=True)
            raise
        finally:
            parts.close()
            con.close()
        summary = f"{stem}_요약_IP별.csv"
        with (folder / summary).open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["client_ip", "requests", "rows", f"first ({zone})", f"last ({zone})"])
            for ip, stat in sorted(by_ip.items(), key=lambda kv: -kv[1][1]):
                writer.writerow([ip, stat[0], stat[1], local_time(stat[2]), local_time(stat[3])])
        files = parts.files + [{"name": summary, "rows": len(by_ip), "size": (folder / summary).stat().st_size}]
        return {"folder": str(folder), "files": files, "rows": count,
                "text": f"CSV {count:,}행을 파일 {len(parts.files)}개로 저장했습니다. 출발지 IP {len(by_ip):,}개."}

    def extract(self, opts, progress):
        """파일 탭에서 고른(또는 조건에 맞는) 응답 본문을 파일로 저장하고 목록(files.csv)을 남긴다."""
        cols = ("h.id, h.flow, h.ts, h.host, h.uri, h.path, h.fname, h.resp_type, "
                "f.cip, f.cport, f.sip, f.sport, f.bytes")
        ids = [int(i) for i in opts.get("ids") or []]
        if ids:
            con = self.connect()
            rows = []
            for i in range(0, len(ids), 500):
                marks = ",".join("?" * len(ids[i:i + 500]))
                rows += con.execute(f"SELECT {cols} FROM http h JOIN flows f ON f.id = h.flow "
                                    f"WHERE h.id IN ({marks})", ids[i:i + 500]).fetchall()
        else:
            p = self.http_parts(opts, files=True)
            con = self.connect(p["results"])
            rows = con.execute(f"SELECT {cols} {p['base']} WHERE {p['sql']} GROUP BY h.id", p["params"]).fetchall()
        rows.sort(key=lambda r: (r["flow"], r["id"]))
        folder = self.out_folder(opts, f"files_{datetime.now():%Y%m%d_%H%M%S}")
        saved, total_size, blocked, listed = 0, 0, 0, 0
        out = writer = None

        def save(row, stream, resp):
            nonlocal saved, total_size, blocked, listed
            name, size, digest = "", "", ""
            if resp is None:
                note = "응답을 찾지 못함"
            else:
                path = px.unique_path(folder, f"{row['id']:07d}_" + (
                    row["fname"] or unquote(row["path"].rsplit("/", 1)[-1]) or "response"))
                try:
                    wrote = ph.save_body(stream, resp, path)
                except OSError as e:
                    if e.errno == errno.ENOSPC or getattr(e, "winerror", None) in (39, 112):
                        raise  # 디스크가 가득 찼다: 더 해 봐야 소용없다
                    wrote, note = None, f"저장하지 못함({explain_os(e, where=False)})"  # 이 파일만 건너뛴다
                if wrote:
                    name, note = path.name, "" if resp["complete"] else "불완전(패킷이 빠져 끝까지 받지 못함)"
                    saved += 1
                    try:
                        size = path.stat().st_size
                        total_size += size
                        digest = px.file_sha256(path)
                        mark_downloaded(path)
                    except OSError:  # 쓰자마자 백신이 막거나 격리했다(악성 파일이 든 pcap에서는 흔하다)
                        blocked += 1
                        note = "저장 직후 보안 프로그램(백신)이 막거나 치워서 다시 읽지 못함"
                elif wrote is not None:
                    note = "압축을 풀지 못함"
            writer.writerow([csv_cell(v) for v in (
                name, size, digest, local_time(row["ts"]), row["cip"], row["cport"],
                row["sip"], row["sport"], row["host"], row["uri"], row["resp_type"], note)])
            listed += 1
            if not listed % 50:
                out.flush()

        try:
            # 목록은 끝에 한 번에 쓰지 않고 저장할 때마다 한 줄씩 적는다: 중지하거나 강제로 끝내도(정전 포함)
            # 그때까지 저장한 파일의 목록이 남아, 목록 없는 파일 더미가 되지 않는다
            out = (folder / "files.csv").open("w", newline="", encoding="utf-8-sig")
            writer = csv.writer(out)
            writer.writerow(["saved_as", "size", "sha256", f"time ({tz_label(self.meta['first'])})", "client_ip", "client_port",
                             "server_ip", "server_port", "host", "url", "content_type", "note"])
            with pi.open_capture(self.source, self.meta) as f:
                i = 0
                while i < len(rows):
                    j = i
                    while j < len(rows) and rows[j]["flow"] == rows[i]["flow"]:
                        j += 1
                    first = rows[i]
                    progress(f"파일 추출 중… {i:,} / {len(rows):,}건", i, len(rows))
                    requests = self.request_rows(con, first["flow"])
                    args = (f, self.meta, pi.flow_offsets(con, first["flow"]), first["cip"], first["cport"])
                    if first["bytes"] > BIG_FLOW:  # 큰 연결은 임시 파일에 이어 붙여 메모리를 쓰지 않는다
                        with ph.spooled_streams(*args, self.tmp) as streams:
                            mapped = self.map_pairs(requests, ph.pair(streams, spans=True))
                            for row in rows[i:j]:
                                save(row, streams[False][0], mapped.get(row["id"], (None, None))[1])
                    else:
                        mapped = self.map_pairs(requests, ph.flow_transactions(*args))
                        for row in rows[i:j]:
                            save(row, None, mapped.get(row["id"], (None, None))[1])
                    i = j
        except Exception as e:  # 중지했거나 실패했다: 어디에 얼마나 남았는지 알린다
            left = f" 그때까지 저장한 파일 {saved:,}개와 그 목록(files.csv)은 {folder} 에 남아 있습니다." if saved else ""
            if isinstance(e, JobCancelled):
                raise JobCancelled("중지했습니다." + left)
            text = self.explain(e) or str(e)
            raise RuntimeError(text + ("." if left and not text.endswith(".") else "") + left) from e
        finally:
            con.close()
            if out is not None:
                with contextlib.suppress(OSError):  # 디스크가 가득 차 마지막 몇 줄을 못 쓴 경우
                    out.close()
        return {"folder": str(folder), "rows": saved,
                "files": [{"name": "files.csv", "rows": listed, "size": (folder / "files.csv").stat().st_size}],
                "text": f"파일 {saved:,}개({total_size / 1e6:,.1f} MB)를 저장했습니다. "
                        + (f"그중 {blocked:,}개는 저장 직후 보안 프로그램(백신)이 막았습니다. " if blocked else "")
                        + f"저장하지 못한 것 {listed - saved:,}건. 목록은 files.csv에 있습니다."}

    def open_folder(self, path):
        if path not in self.folders:
            raise ValueError("이 뷰어가 저장한 폴더만 열 수 있습니다.")
        os.startfile(path)
        return {"opened": path}

    def presets(self, save=None):
        """본문 키 열 설정을 이름으로 저장해 두고 다른 pcap에서도 불러 쓴다."""
        if not save:
            return load_profiles().get("presets", {})
        name = str(save.get("name") or "").strip()[:80]
        if not name:
            raise ValueError("설정 이름을 넣으세요.")
        cols, explode = self.key_columns(save)
        preset = {"cols": cols, "explode": f"{explode[0]}:{explode[1]}" if explode else "",
                  "query": str(save.get("query") or "")}

        def change(profiles):
            presets = profiles.setdefault("presets", {})
            presets[name] = preset
            return presets
        try:
            return update_profiles(change)
        except OSError as e:
            raise ValueError(f"설정을 저장하지 못했습니다: {e.strerror or e}")

    # ---- 2단계: 상세

    def flow_row(self, con, flow_id):
        row = con.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
        if row is None:
            raise ValueError("그런 연결이 없습니다.")
        return dict(row)

    def transactions(self, flow_ids, bodies=True):
        """고른 연결들의 패킷만 작은 pcap으로 모아 tshark로 HTTP 거래를 해석한다. (거래, 끝까지 읽었는지)"""
        con = self.connect()
        try:
            offsets = []
            for flow_id in flow_ids:
                offsets.extend(pi.flow_offsets(con, flow_id))
        finally:
            con.close()
        offsets.sort()
        with tempfile.NamedTemporaryFile(dir=self.tmp, suffix=".pcap", delete=False) as tmp:
            small = Path(tmp.name)
        try:
            complete = pi.write_pcap(self.source, self.meta, offsets, small, DETAIL_MAX)
            for tx in px.http_transactions(self.tshark, small, self.keylog, bodies):
                yield tx, complete
        finally:
            small.unlink(missing_ok=True)

    def fast_http(self, flow):
        """연결의 요청·응답을 tshark 없이 직접 해석한다(평문 HTTP). 큰 연결은 헤더만."""
        con = self.connect()
        try:
            rows = con.execute("SELECT id, method, uri, ts, resp_ts FROM http WHERE flow = ? AND method != '' "
                               "ORDER BY n, id", (flow["id"],)).fetchall()
            offsets = pi.flow_offsets(con, flow["id"])
        finally:
            con.close()
        with pi.open_capture(self.source, self.meta) as f:
            args = (f, self.meta, offsets, flow["cip"], flow["cport"])
            if flow["bytes"] > BIG_FLOW:  # 헤더만 보여주므로 앞쪽 패킷만 읽는다
                streams = ph.tcp_streams(f, self.meta, offsets[:BIG_HEAD_PACKETS], flow["cip"], flow["cport"])
                pairs = ph.pair(streams, spans=True)
                for _, resp in pairs:  # 작은 응답(JSON 등)은 큰 연결에서도 본문을 읽는다
                    if resp and resp["span"] and resp["complete"] and resp["raw_size"] <= BIG_SMALL_BODY:
                        start, end = resp["span"]
                        resp["body"] = ph._decode(streams[False][0][start:end], resp["hmap"].get("content-encoding", ""))
            else:
                pairs = ph.flow_transactions(*args)
        row_of = {id(pair[0]): rid for rid, pair in self.map_pairs(rows, pairs).items()}
        by_id = {row["id"]: row for row in rows}
        txs = []
        for i, (req, resp) in enumerate(pairs):
            row = by_id.get(row_of.get(id(req)))
            method, uri, version = req["parts"]
            host = req["hmap"].get("host", "")
            tx = {"frame": i, "hid": row["id"] if row else None, "time": row["ts"] if row else None,
                  "method": method, "uri": uri, "url": f"http://{host}{uri}", "version": version, "host": host,
                  "req_headers": req["headers"], "req_body": req["body"] or b""}
            if resp:
                tx.update(status=resp["parts"][1], reason=resp["parts"][2] if len(resp["parts"]) > 2 else "",
                          resp_version=resp["parts"][0], resp_time=row["resp_ts"] if row else None,
                          resp_headers=resp["headers"], resp_body=resp["body"] or b"",
                          resp_size=resp["raw_size"])
            txs.append(tx)
        return txs

    def flow_http(self, flow):
        """연결의 HTTP 거래 목록. 평문은 직접 해석하고(빠름), 키로 푸는 HTTPS만 tshark를 쓴다."""
        with self.lock:
            if self.cache[0] != flow["id"]:
                txs, complete = [], True
                if not (self.keylog and flow["app"] == "TLS"):
                    txs = self.fast_http(flow)
                if not txs and self.tshark:
                    for tx, complete in self.transactions([flow["id"]], flow["bytes"] <= BIG_FLOW):
                        txs.append(tx)
                    txs.sort(key=lambda t: t["frame"])
                self.cache = (flow["id"], (txs, complete))
            return self.cache[1]

    def preview(self, con, flow):
        """연결의 본문을 주고받은 순서대로 이어 붙인 미리보기(와이어샤크의 '스트림 따라가기'와 비슷)."""
        segments, total, truncated = [], 0, False
        offsets = pi.flow_offsets(con, flow["id"])
        with pi.open_capture(self.source, self.meta) as f:
            for i, offset in enumerate(offsets):
                if i >= PREVIEW_PACKETS or total >= PREVIEW_BYTES:
                    truncated = True
                    break
                ts, _, linktype, data = pi.read_packet(f, self.meta, offset)
                r = pi.dissect(linktype, data)
                if r is None or r[8] <= r[7]:
                    continue
                side = "c" if pi.ip_text(r[1]) == flow["cip"] and r[3] == flow["cport"] else "s"
                chunk = data[r[7]:r[8]][:PREVIEW_BYTES - total]
                total += len(chunk)
                if segments and segments[-1]["side"] == side:
                    segments[-1]["raw"] += chunk
                else:
                    segments.append({"side": side, "ts": ts, "raw": bytearray(chunk)})
        for seg in segments:
            raw = seg.pop("raw")
            seg["len"] = len(raw)
            seg["text"] = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "\u00b7" for b in raw)
        return {"segments": segments, "truncated": truncated,
                "files": [self.files[i].name for i in pi.part_numbers(self.meta, offsets)]}  # 이어 열었을 때 어느 파일의 것인지

    @staticmethod
    def body_view(body):
        view = {"size": len(body), "text": None, "truncated": False, "hex": None}
        if not body:
            return view
        text = None
        for enc in ("utf-8", "cp949"):
            try:
                text = body[:BODY_TEXT_MAX * 4].decode(enc)
                break
            except UnicodeDecodeError as e:
                if enc == "utf-8" and e.start > len(body[:BODY_TEXT_MAX * 4]) - 4:  # 자른 자리에서 글자가 끊긴 경우
                    text = body[:e.start].decode(enc)
                    break
        if text is not None and sum(ch < " " and ch not in "\r\n\t" for ch in text[:2000]) < 20:
            view["text"] = text[:BODY_TEXT_MAX]
            view["truncated"] = len(text) > BODY_TEXT_MAX or len(body) > BODY_TEXT_MAX * 4
        else:
            view["hex"] = body[:512].hex(" ")
        return view

    def detail(self, flow_id):
        con = self.connect()
        try:
            flow = self.flow_row(con, flow_id)
            result = {"flow": flow, "preview": self.preview(con, flow), "http": [], "note": "",
                      "big": flow["bytes"] > BIG_FLOW}
        finally:
            con.close()
        if flow["http"] or (self.keylog and flow["app"] == "TLS"):
            txs, complete = self.flow_http(flow)
            if flow["app"] == "TLS" and not self.tshark:
                result["note"] = "tshark를 찾지 못해 HTTPS를 풀지 못했습니다. Wireshark를 설치하거나 --tshark로 지정하세요."
            elif result["big"]:
                result["note"] = (f"{BIG_FLOW >> 20}MB가 넘는 연결이라 앞부분만 읽었고 "
                                  f"{BIG_SMALL_BODY >> 20}MB가 넘는 본문은 생략합니다. "
                                  "본문 파일은 '파일' 탭에서 골라 추출하세요.")
            if not complete:
                result["note"] += f" 앞쪽 {DETAIL_MAX >> 20}MB까지만 해석했습니다."
            for n, tx in enumerate(txs, 1):
                result["http"].append({
                    "n": n, "hid": tx.get("hid"), "time": tx["time"], "method": tx["method"], "uri": tx["uri"], "url": tx["url"],
                    "version": tx["version"], "host": tx["host"], "path": tx["uri"].split("?", 1)[0],
                    "req_headers": tx["req_headers"], "req_body": self.body_view(tx["req_body"]),
                    "status": tx.get("status", ""), "reason": tx.get("reason", ""),
                    "resp_version": tx.get("resp_version", ""), "resp_time": tx.get("resp_time"),
                    "resp_headers": tx.get("resp_headers", []),
                    "resp_body": self.body_view(tx.get("resp_body", b"")),
                })
        return result

    @classmethod
    def stream_body(cls, body, headers, limit, raw_size=0):
        """스트림 보기용 본문. 글자이고 limit 이하일 때만 싣고, 아니면 왜 뺐는지 적는다."""
        ctype = next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith("content-type:")), "")
        out = {"size": len(body) or raw_size, "type": ctype.split(";")[0], "text": None, "why": ""}
        if not body:
            out["why"] = "읽지 않음" if raw_size else ""
            clen = next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith("content-length:")), "")
            if raw_size and clen.isdigit():  # 앞부분만 읽은 연결: 실제 크기는 헤더에 적힌 값
                out["size"] = int(clen)
        elif len(body) > limit:
            out["why"] = "크기 초과"
        else:
            view = cls.body_view(body)
            if view["text"] is None or view["truncated"]:
                out["why"] = "글자가 아님"
            else:
                out["text"] = view["text"]
        return out

    def stream(self, flow_id, limit):
        """연결 하나의 HTTP 요청·응답을 주고받은 순서대로(와이어샤크의 Follow HTTP Stream). 큰 본문은 뺀다."""
        limit = max(0, min(limit, STREAM_BODY_MAX))
        con = self.connect()
        try:
            flow = self.flow_row(con, flow_id)
        finally:
            con.close()
        txs, complete = self.flow_http(flow)
        items, total, notes = [], 0, []
        for n, tx in enumerate(txs, 1):
            if total > STREAM_TOTAL:
                notes.append(f"요청이 많아 앞쪽 {len(items):,}건만 표시합니다(전체 {len(txs):,}건).")
                break
            item = {"n": n, "hid": tx.get("hid"), "time": tx["time"], "method": tx["method"], "uri": tx["uri"],
                    "status": tx.get("status", ""), "resp_time": tx.get("resp_time"),
                    "req": f"{tx['method']} {tx['uri']} {tx['version']}\r\n" + "".join(tx["req_headers"]),
                    "req_body": self.stream_body(tx["req_body"], tx["req_headers"], limit), "resp": None}
            if item["status"]:
                item["resp"] = (f"{tx.get('resp_version', '')} {tx['status']} {tx.get('reason', '')}".rstrip() + "\r\n"
                                + "".join(tx.get("resp_headers", [])))
                item["resp_body"] = self.stream_body(tx.get("resp_body", b""), tx.get("resp_headers", []), limit,
                                                     tx.get("resp_size", 0))
            total += len(item["req"]) + len(item["resp"] or "") + sum(
                len(item[k]["text"] or "") for k in ("req_body", "resp_body") if k in item)
            items.append(item)
        if flow["bytes"] > BIG_FLOW:
            notes.append(f"{BIG_FLOW >> 20}MB가 넘는 연결이라 앞부분만 읽었습니다.")
        if not complete:
            notes.append(f"앞쪽 {DETAIL_MAX >> 20}MB까지만 해석했습니다.")
        found = self.findings([item["hid"] for item in items if item["hid"]])
        for item in items:
            item["alerts"] = found.get(item["hid"], [])
        return {"flow": flow, "items": items, "limit": limit, "note": " ".join(notes)}

    def findings(self, hids):
        """요청 번호들에 걸린 것 {요청 번호: [{rule, sev, title, evidence, query}]}. 찾은 적이 없으면 빈 것."""
        out = {}
        if not hids:
            return out
        con = self.connect()
        try:
            for i in range(0, len(hids), 900):
                part = hids[i:i + 900]
                for hid, rule, sev, evidence, query in con.execute(
                        f"SELECT hid, rule, sev, evidence, query FROM bd.finding WHERE hid IN ({','.join('?' * len(part))}) "
                        "ORDER BY sev DESC, rowid", part):
                    out.setdefault(hid, []).append({"rule": rule, "sev": sev, "evidence": evidence, "query": query,
                                                    "title": pd.RULES.get(rule, ("", 0, rule))[2]})
        except sqlite3.OperationalError:  # 옛 본문 저장소(찾기 표가 아직 없음)
            pass
        finally:
            con.close()
        return out

    def body(self, flow_id, n, side):
        """상세 화면의 '본문 저장': (본문, 저장할 이름)."""
        con = self.connect()
        try:
            flow = self.flow_row(con, flow_id)
        finally:
            con.close()
        txs, _ = self.flow_http(flow)
        tx = txs[n - 1]
        return tx.get("resp_body" if side == "resp" else "req_body", b""), body_name(flow_id, n, side, tx)

    def flow_pcap(self, flow_id):
        con = self.connect()
        try:
            self.flow_row(con, flow_id)
            offsets = pi.flow_offsets(con, flow_id)
        finally:
            con.close()
        with tempfile.NamedTemporaryFile(dir=self.tmp, suffix=".pcap", delete=False) as tmp:
            path = Path(tmp.name)
        pi.write_pcap(self.source, self.meta, offsets, path)
        return path


# ---------------------------------------------------------------- HTTP 서버

NOT_READY = {"indexing": "아직 색인을 만드는 중입니다.", "error": "이 pcap은 열지 못했습니다. 'pcap 열기…'로 다시 열거나 다른 파일을 여세요.",
             "closed": "다른 pcap으로 바꾸는 중입니다."}
# 목록을 돌려주는 주소 -> (뷰어, 조건) 함수
LISTS = {"/api/flows": Viewer.flow_rows, "/api/hosts": Viewer.host_rows, "/api/http": Viewer.http_rows,
         "/api/files": lambda v, q: v.http_rows(q, files=True), "/api/values": Viewer.values, "/api/keys": Viewer.keys,
         "/api/stats": Viewer.stats, "/api/timeline": Viewer.timeline,
         "/api/alerts": Viewer.alert_rows}


class Opener:
    """pcap을 열어 뷰어를 만든다. 화면에서 다른 pcap을 열면 지금 뷰어를 닫고 새 뷰어로 바꾼다."""

    def __init__(self, tshark, keylog, eager_bodies):
        self.tshark, self.keylog, self.eager_bodies = tshark, keylog, eager_bodies
        self.lock = threading.Lock()
        self.viewers = []  # 지금까지 만든 뷰어(끝낼 때 임시 폴더를 지운다)

    def open(self, files, index=None, force=False):
        with self.lock:
            old = Handler.viewer
            if old and old.files == files and old.broken:  # 보던 중에 색인이 없어지거나 깨졌다: 새로 만든다
                force = True
            if old and old.files == files and old.status["state"] in ("indexing", "ready") and not force:
                return old  # 이미 열려 있거나 색인을 만드는 중
            viewer = Viewer(files, index_path(files, index), self.tshark, self.keylog)
            viewer.eager_bodies = self.eager_bodies
            if old:
                old.close()
            self.viewers.append(viewer)
            Handler.viewer = viewer
        threading.Thread(target=viewer.index, args=(force,), daemon=True).start()
        remember_recent(viewer.path)
        print("".join(f"pcap: {p}\n" for p in files) + f"색인 파일: {viewer.db}", flush=True)
        return viewer


class Server(ThreadingHTTPServer):
    # 윈도우의 SO_REUSEADDR는 다른 프로그램이 쓰는 포트도 같이 열어 버린다(뷰어 둘이 한 포트를 나눠 써서
    # 어느 쪽이 답할지 모르게 된다). 윈도우에서는 끄고, 포트를 혼자 쓰겠다고 한다.
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    viewer = None
    opener = None
    allowed_hosts = ()

    def log_message(self, *args):
        pass

    def send_bytes(self, data, ctype, code=200, download=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if download:
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(download)}")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, code=200):
        try:
            text = json.dumps(obj, ensure_ascii=False, allow_nan=False)
        except ValueError:  # 본문 값에 무한대·NaN이 있다
            text = json.dumps(finite(obj), ensure_ascii=False)
        self.send_bytes(text.encode("utf-8", "replace"), "application/json; charset=utf-8", code)

    def send_error(self, code, message=None, explain=None):
        """서버 기본 오류(영문 HTML)가 나갈 자리. 화면이 읽을 수 있게 JSON으로 알린다.
        주소가 너무 길 때(414)가 대표적이다: 화면은 긴 조건을 본문에 실어 보내지만, 주소로 직접 부르면 여기로 온다."""
        text = {414: "요청 주소가 너무 깁니다. 검색 조건을 줄여 주세요.", 431: "요청이 너무 깁니다. 검색 조건을 줄여 주세요."}.get(code)
        self.close_connection = True
        try:
            self.send_json({"error": text or f"요청을 처리하지 못했습니다({code} {message or ''})".replace(" )", ")")}, code)
        except OSError:
            pass

    def guard(self):
        """다른 사이트가 이 서버를 몰래 부르지 못하게 Host와 Origin(보낸 페이지)을 확인한다."""
        origin = self.headers.get("Origin")
        if self.headers.get("Host") in self.allowed_hosts and (
                not origin or origin in tuple(f"http://{h}" for h in self.allowed_hosts)):
            return True
        self.send_json({"error": "허용되지 않은 접근입니다."}, 403)
        return False

    def handle_errors(self, work):
        try:
            return work()
        except pq.QueryError as e:
            self.send_json({"error": f"검색식 오류: {e}"}, 400)
        except (KeyError, ValueError, IndexError, TypeError) as e:
            self.send_json({"error": f"요청을 처리하지 못했습니다: {e}"}, 400)
        except sqlite3.Error as e:
            known = self.viewer.explain(e) if self.viewer else None
            self.send_json({"error": known or f"검색식을 실행하지 못했습니다: {e}"}, 400)
        except (BrokenPipeError, ConnectionError):
            pass
        except OSError as e:  # pcap이 사라졌거나 파일을 쓸 수 없다
            self.send_json({"error": self.viewer.explain(e) if self.viewer else explain_os(e)}, 500)
        except Exception as e:
            self.send_json({"error": f"오류: {e}"}, 500)

    def do_GET(self):
        if self.guard():
            self.handle_errors(self.get)

    def do_POST(self):
        if self.guard():
            self.handle_errors(self.post)

    def get(self):
        url = urlsplit(self.path)
        q = {k: v[0].strip() for k, v in parse_qs(url.query).items() if v[0].strip()}
        v = self.viewer
        if url.path == "/":
            return self.send_bytes((HERE / "pcap_viewer.html").read_bytes(), "text/html; charset=utf-8")
        if url.path == "/api/status":
            if v is None:  # 파일 없이 띄웠다: 화면에서 고른다
                return self.send_json({"state": "empty", "recent": recent_files(), "picker": picker_available()})
            status = dict(v.status)
            status.update(job=v.job, path=v.path, picker=picker_available())
            if status["state"] == "ready":
                status["summary"] = v.summary()
            return self.send_json(status)
        if url.path == "/api/recent":  # 화면 위 파일 이름을 누르면 나오는 최근 파일
            return self.send_json({"recent": recent_files()})
        if v is None:
            return self.send_json({"error": "pcap 파일을 먼저 여세요."}, 409)
        if v.status["state"] != "ready":
            return self.send_json({"error": NOT_READY.get(v.status["state"], NOT_READY["error"])}, 409)
        if url.path in LISTS:
            return self.send_json(LISTS[url.path](v, q))
        if url.path == "/api/presets":
            return self.send_json(v.presets())
        if url.path == "/api/flow":
            return self.send_json(v.detail(int(q["id"])))
        if url.path == "/api/stream":
            return self.send_json(v.stream(int(q["id"]), int(q.get("max", STREAM_BODY))))
        if url.path == "/api/body":
            data, name = v.body(int(q["id"]), int(q["n"]), q["side"])
            return self.send_bytes(data, "application/octet-stream", download=name)
        if url.path == "/api/flow.pcap":
            path = v.flow_pcap(int(q["id"]))
            try:  # 큰 연결도 메모리에 올리지 않도록 파일에서 바로 흘려보낸다
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Length", str(path.stat().st_size))
                self.send_header("X-Content-Type-Options", "nosniff")
                name = quote(f"{v.stem}_flow{q['id']}.pcap")
                self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{name}")
                self.end_headers()
                with path.open("rb") as f:
                    shutil.copyfileobj(f, self.wfile, 1 << 20)
                return
            finally:
                path.unlink(missing_ok=True)
        self.send_json({"error": "없는 주소입니다."}, 404)

    def upload(self):
        """끌어다 놓은 pcap의 내용을 받아 복사본 폴더에 두고 연다(원래 자리를 찾지 못했을 때만 쓴다).
        주소: /api/upload?name=이름&mtime=고친 시각, 본문: 파일 내용. &keep=1이면 열지 않고 경로만 돌려준다
        (여러 개를 놓았을 때: 화면이 다 받은 뒤 /api/load로 함께 연다)."""
        self.close_connection = True  # 중간에 그만두면 남은 본문이 다음 요청으로 읽히지 않게
        q = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
        size = int(self.headers.get("Content-Length") or 0)
        if size <= 0:
            raise ValueError("빈 파일입니다(0바이트).")
        folder = drop_folder()
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise ValueError(f"복사본을 둘 폴더를 만들 수 없습니다({explain_os(e, where=False)}): {folder}")
        if shutil.disk_usage(folder).free < size + DROP_SPARE:
            raise ValueError(f"디스크에 남은 공간이 모자라 복사본을 만들 수 없습니다: {folder}")
        target = px.unique_path(folder, q.get("name") or "dropped.pcap")
        part = target.with_name(target.name + ".part")
        try:
            with part.open("wb") as f:
                left = size
                while left:
                    chunk = self.rfile.read(min(1 << 20, left))
                    if not chunk:
                        raise ValueError("파일을 받다가 끊겼습니다. 다시 끌어다 놓으세요.")
                    f.write(chunk)
                    left -= len(chunk)
            os.replace(part, target)
            try:
                mtime = float(q.get("mtime") or 0)
                if mtime > 0:
                    os.utime(target, (mtime, mtime))  # 같은 파일을 다시 놓으면 이 복사본을 찾아 그대로 연다
            except (OSError, ValueError, OverflowError):
                pass
            pcap = check_pcap(str(target))
        except BaseException:  # 받다 만 것·pcap이 아닌 것은 남기지 않는다(뷰어가 방금 만든 복사본뿐, 원본은 그대로)
            pi._discard(part)
            pi._discard(target)
            raise
        if q.get("keep"):
            return self.send_json({"path": str(pcap)})
        self.opener.open([pcap])
        self.send_json({"loaded": str(pcap), "copied": True})

    def drop(self, opts):
        """창에 끌어다 놓은 파일: 원래 자리를 모두 찾으면 그대로 연다(여러 개면 이어서). 못 찾은 것이 있으면 열지 않고
        paths(찾은 경로, 못 찾은 것은 "")를 돌려준다. 화면이 못 찾은 것만 복사본으로 보낸 뒤 다시 연다."""
        items = opts["files"] if isinstance(opts.get("files"), list) else [opts]
        if len(items) > PARTS_MAX:
            raise ValueError(f"한 번에 {PARTS_MAX:,}개까지 이어서 열 수 있습니다(놓은 파일 {len(items):,}개).")
        wanted = []
        for item in items:
            name, size = str(item.get("name") or ""), int(item.get("size") or 0)
            if not name or size <= 0:
                raise ValueError("빈 파일이거나 폴더입니다. pcap 파일을 끌어다 놓으세요." + (f"  ({name})" if name else ""))
            head = bytes.fromhex(str(item.get("head") or ""))[:4096]
            try:
                check_head(head)
            except ValueError as e:
                raise ValueError(f"{e}  ({name})")
            wanted.append((name, size, float(item.get("mtime") or 0), head))
        near = ([self.viewer.pcap.parent] if self.viewer else []) + recent_folders()
        paths, until = [], time.monotonic() + DROP_SECONDS * 2
        for name, size, mtime, head in wanted:
            # 하나를 찾으면 나머지는 대개 같은 폴더에 있다. 못 찾는 것이 여럿이어도 오래 기다리게 하지 않는다
            missed = "" in paths
            path = find_dropped(name, size, mtime, near, head,
                                min(DROP_SECONDS, max(until - time.monotonic(), 0.05)) if missed else None)
            paths.append(path or "")
            if path and len(wanted) > 1:
                near.insert(0, Path(path).parent)
        if all(paths):
            files = check_pcaps(paths)
            self.opener.open(files)
            return {"loaded": join_paths(files)}
        folder = drop_folder()
        base = folder if folder.exists() else folder.parent
        return {"loaded": "", "paths": paths, "folder": str(folder), "free": shutil.disk_usage(base).free - DROP_SPARE}

    def post(self):
        v = self.viewer
        if urlsplit(self.path).path == "/api/upload":
            # 다른 사이트는 이 형식으로 보낼 수 없다(브라우저가 먼저 허락을 묻고, 이 서버는 허락하지 않는다)
            if self.headers.get_content_type() != "application/octet-stream":
                return self.send_json({"error": "없는 주소입니다."}, 404)
            return self.upload()
        # 다른 사이트의 폼 전송을 막는다. "text/plain; x=application/json"처럼 꾸민 것도 걸러지게 형식만 본다
        if self.headers.get_content_type() != "application/json":
            return self.send_json({"error": "없는 주소입니다."}, 404)
        opts = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 4 << 20)) or b"{}")
        if not isinstance(opts, dict):
            raise ValueError("형식이 잘못됐습니다.")
        if self.path == "/api/drop":
            try:
                return self.send_json(self.drop(opts))
            except ValueError as e:  # 이유만 짧게 보여준다
                return self.send_json({"error": str(e)}, 400)
        if self.path in ("/api/pick", "/api/load"):
            try:
                if self.path == "/api/pick":  # 파일 열기 창(고를 때까지 기다린다). 지금 pcap이나 최근 pcap의 폴더에서 연다
                    near = [v.pcap.parent] if v else recent_folders()
                    return self.send_json({"path": pick_file(str(near[0]) if near else "")})
                files = check_pcaps(opts.get("path"))  # 다른 pcap 열기
            except ValueError as e:  # 이유만 짧게 보여준다
                return self.send_json({"error": str(e)}, 400)
            self.opener.open(files)
            return self.send_json({"loaded": join_paths(files)})
        if v is None:
            return self.send_json({"error": "pcap 파일을 먼저 여세요."}, 409)
        if v.status["state"] != "ready":
            return self.send_json({"error": NOT_READY.get(v.status["state"], NOT_READY["error"])}, 409)
        if self.path in LISTS:  # 조건이 길어 주소에 다 담지 못할 때(값 수백 개를 고른 열 필터, 긴 검색식)
            q = {key: (val.strip() if isinstance(val, str) else val) for key, val in opts.items() if val not in ("", None)}
            return self.send_json(LISTS[self.path](v, q))
        if self.path == "/api/analyze":
            v.http_parts(opts)  # 검색식 오류는 시작 전에 알린다
            return self.send_json(v.start_job("analyze", v.analyze, opts))
        if self.path == "/api/headers":
            return self.send_json(v.start_job("headers", v.read_headers, opts))
        if self.path == "/api/detect":
            return self.send_json(v.start_job("detect", v.detect, opts))
        if self.path == "/api/export":
            v.http_parts(opts)
            return self.send_json(v.start_job("export", v.export, opts))
        if self.path == "/api/extract":
            return self.send_json(v.start_job("extract", v.extract, opts))
        if self.path == "/api/cancel":
            return self.send_json(v.cancel_job())
        if self.path == "/api/open":
            return self.send_json(v.open_folder(str(opts["path"])))
        if self.path == "/api/presets":
            return self.send_json(v.presets(opts))
        self.send_json({"error": "없는 주소입니다."}, 404)


def find_tshark(user_path):
    for cand in (user_path, shutil.which("tshark"), r"C:\Program Files\Wireshark\tshark.exe"):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


def index_path(files, user_path):
    """색인 파일 위치. pcap 옆에 쓸 수 없으면(읽기 전용 폴더·매체) 임시 폴더에 둔다.
    임시 폴더에서는 다른 폴더의 같은 이름 pcap과 겹치지 않게 이름에 경로의 지문을 넣는다.
    여러 개를 이어 열면 첫 파일 옆에 두고, 다른 묶음과 겹치지 않게 이름에 묶음의 지문을 넣는다."""
    if user_path:
        return Path(user_path)

    def mark(paths):
        text = PATH_SEP.join(os.path.normcase(str(p)) for p in paths)
        return hashlib.sha1(text.encode("utf-8", "surrogatepass")).hexdigest()[:10]

    pcap = files[0]
    if can_write(pcap.parent):
        if len(files) == 1:
            return pcap.with_name(pcap.name + ".pvidx")
        # 같은 폴더의 파일은 이름만 보아, 폴더째 옮겨도 만들어 둔 색인을 다시 쓴다
        return pcap.with_name(f"{pcap.name}+{len(files) - 1}."
                              f"{mark(p.name if p.parent == pcap.parent else p for p in files)}.pvidx")
    folder = Path(tempfile.gettempdir()) / "pcap-viewer-index"
    folder.mkdir(parents=True, exist_ok=True)
    more = f"+{len(files) - 1}" if len(files) > 1 else ""
    return folder / f"{pcap.name}{more}.{mark(files)}.pvidx"


def main():
    ap = argparse.ArgumentParser(description="대용량 pcap을 연결 목록 → 상세 보기 2단계로 보는 로컬 뷰어")
    ap.add_argument("pcap", nargs="*", help="열 pcap/pcapng 파일. 나뉜 파일은 여러 개를 주면 하나로 이어서 연다. "
                    "주지 않으면 화면의 'pcap 열기'로 고른다")
    ap.add_argument("--port", type=int,
                    help=f"뷰어 포트 (기본: {DEFAULT_PORT}. 다른 뷰어가 쓰고 있으면 다음 번호를 쓴다)")
    ap.add_argument("--keylog", help="HTTPS 복호화용 TLS key log 파일 (상세 보기에 적용)")
    ap.add_argument("--tshark", help="tshark 실행 파일 경로")
    ap.add_argument("--index", help="색인 파일 경로 (기본: <pcap>.pvidx)")
    ap.add_argument("--reindex", action="store_true", help="색인을 다시 만든다")
    ap.add_argument("--python-index", action="store_true",
                    help="러스트 색인기(pvindex)가 있어도 파이썬으로 색인한다(속도 비교용)")
    ap.add_argument("--lazy-bodies", action="store_true",
                    help="색인할 때 본문을 미리 읽지 않는다(본문 조건을 쓸 때 읽는다). 러스트 색인기에만 해당")
    ap.add_argument("--no-browser", action="store_true", help="브라우저를 자동으로 열지 않는다")
    args = ap.parse_args()
    if args.python_index:
        os.environ["PCAP_INDEXER"] = "python"
    try:
        given = [p for p in args.pcap if p.strip()]
        files = check_pcaps(given[0] if len(given) == 1 else given) if given else None
    except ValueError as e:
        sys.exit(str(e))
    tshark = find_tshark(args.tshark)
    if not tshark:
        print("[안내] tshark가 없어 --keylog로 HTTPS를 푸는 기능만 쓸 수 없습니다. 나머지는 모두 됩니다.")

    server = error = None
    for port in [args.port] if args.port else range(DEFAULT_PORT, DEFAULT_PORT + 10):
        try:
            server = Server(("127.0.0.1", port), Handler)
            break
        except OSError as e:
            error = e
    if not server:
        tried = args.port or f"{DEFAULT_PORT}~{DEFAULT_PORT + 9}"
        sys.exit(f"포트 {tried}를 열 수 없습니다({error.strerror or error}). --port로 다른 포트를 지정하세요.")
    port = server.server_address[1]
    if not args.port and port != DEFAULT_PORT:
        print(f"포트 {DEFAULT_PORT}은(는) 다른 뷰어나 프로그램이 쓰고 있어 {port}을(를) 씁니다.")
    Handler.allowed_hosts = (f"127.0.0.1:{port}", f"localhost:{port}")
    opener = Handler.opener = Opener(tshark, args.keylog, not args.lazy_bodies)
    url = f"http://127.0.0.1:{port}/"
    print(f"뷰어 주소: {url}\n끝내려면 이 창을 닫거나 Ctrl+C", flush=True)
    if os.name == "nt" and os.environ.get("PCAP_VIEWER_LAUNCHER"):  # pcap_viewer.bat으로 띄운 창의 제목
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW(f"pcap 뷰어 {url} - 이 창을 닫으면 뷰어가 꺼집니다")
    threading.Thread(target=clean_old_tmp, daemon=True).start()
    if files:
        opener.open(files, args.index, args.reindex)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        REGEX.stop()
        for f in TMP_LOCKS:
            f.close()
        for viewer in opener.viewers:
            shutil.rmtree(viewer.tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
