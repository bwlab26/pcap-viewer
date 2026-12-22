"""와이어샤크 표시 필터와 비슷한 검색식을 색인(SQLite) 조건으로 바꾼다.

예:
    ip.addr == 10.0.0.5 && tcp.port == 80
    http.response.code >= 500 || http.request.method == POST
    !(ip.src == 192.168.0.0/16) && tls
    http.request.uri contains "login" && response contains "token"

와이어샤크와 다른 점: contains와 문자열 ==는 대소문자를 가리지 않는다. != 는 "어느 쪽도 같지 않다"는 뜻이다.
"""

import ipaddress
import re

from pcap_index import IP_PROTOS, PORT_APPS

# 따옴표로 묶은 글자. 문서나 메신저에서 복사하면 둥근 따옴표(“ ”, ‘ ’)로 바뀌어 오므로 그것도 따옴표로 받는다
STRING = r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|“[^”]*”|‘[^’]*’"""
TOKEN = re.compile(r"""\s*(?:
    (?P<str>%s)
  | (?P<op>&&|\|\||==|!=|>=|<=|=|[!<>(){}~,])
  | (?P<word>[^\s()&|!=<>{}~,"'“”‘’]+)
)""" % STRING, re.X)
RE_STRING = re.compile(STRING)
INVISIBLE = re.compile("[%s]" % "".join(map(chr, (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF))))  # 복사할 때 딸려 오는 보이지 않는 글자(폭 없는 공백 등)
WIDE = {ord(c) + 0xFEE0: c for c in "=!<>&|(){},~"}  # 전각으로 친 기호(＝ ＆ 등)
WIDE[0x3000] = " "                                     # 전각 공백
WORD_OPS = {"and": "&&", "or": "||", "not": "!", "eq": "==", "ne": "!=", "gt": ">", "ge": ">=", "lt": "<",
            "le": "<=", "contains": "contains", "matches": "matches", "in": "in", "그리고": "&&", "또는": "||"}
COMPARE = {"==", "!=", ">", ">=", "<", "<=", "contains", "matches", "~", "in"}
IN_MAX = 10000  # in { } 안에 쓸 수 있는 값 수(SQLite가 한 번에 받는 값 수보다 작게)

# 이름: (단계, 종류, 열들, 덧붙일 조건).  단계 f=연결, h=HTTP 요청
FIELDS = {}


def _add(names, level, kind, cols, extra=""):
    for name in names.split():
        FIELDS[name] = (level, kind, cols, extra)


_add("ip.addr ipv6.addr addr", "f", "ip", ["f.cip", "f.sip"])
_add("ip.src ipv6.src src", "f", "ip", ["f.cip"])
_add("ip.dst ipv6.dst dst", "f", "ip", ["f.sip"])
_add("port", "f", "int", ["f.cport", "f.sport"])
_add("srcport", "f", "int", ["f.cport"])
_add("dstport", "f", "int", ["f.sport"])
_add("tcp.port", "f", "int", ["f.cport", "f.sport"], "f.proto = 6")
_add("tcp.srcport", "f", "int", ["f.cport"], "f.proto = 6")
_add("tcp.dstport", "f", "int", ["f.sport"], "f.proto = 6")
_add("udp.port", "f", "int", ["f.cport", "f.sport"], "f.proto = 17")
_add("udp.srcport", "f", "int", ["f.cport"], "f.proto = 17")
_add("udp.dstport", "f", "int", ["f.sport"], "f.proto = 17")
_add("proto protocol app", "f", "str", ["f.app"])
_add("bytes size len frame.len", "f", "int", ["f.bytes"])
_add("pkts packets", "f", "int", ["f.pkts"])
_add("duration", "f", "int", ["(f.last - f.first)"])
_add("host", "f", "str", ["f.info"])
_add("tls.sni sni tls.handshake.extensions_server_name", "f", "str", ["f.info"], "f.app = 'TLS'")
_add("http.host", "h", "str", ["h.host"])
_add("http.request.method http.method method", "h", "str", ["h.method"])
_add("http.request.uri http.uri uri", "h", "str", ["h.uri"])
_add("http.request.full_uri http.url url", "h", "str", ["(h.host || h.uri)"])
_add("http.response.code http.status status", "h", "status", ["h.status"])
_add("http.content_type content_type", "h", "str", ["h.resp_type", "h.req_type"])
_add("http.content_length http.response.len", "h", "int", ["h.resp_len"])
_add("http.request.len", "h", "int", ["h.req_len"])
_add("http.file file filename", "h", "str", ["h.fname"])
# 의심 트래픽 찾기에서 걸린 요청. alert 만 쓰면 "걸린 것", alert contains "sqli" 는 규칙 이름으로, alert.sev >= 2 는 위험도로
_add("alert", "h", "str", ["(SELECT group_concat(x.rule, ' ') FROM bd.finding x WHERE x.hid = h.id)"])
_add("alert.sev alert.level", "h", "int", ["(SELECT MAX(x.sev) FROM bd.finding x WHERE x.hid = h.id)"])
BARE = {"http.request": ("h", "(h.method != '')"), "http.response": ("h", "(h.status IS NOT NULL)"),
        "alert": ("h", "EXISTS (SELECT 1 FROM bd.finding x WHERE x.hid = h.id)")}
# 본문 검색 대상: 뒤에 contains가 올 때만 이 뜻으로 읽는다
PAYLOAD = {"request": "req", "req": "req", "response": "resp", "resp": "resp", "payload": "any", "frame": "any",
           "data": "any", "tcp": "any", "udp": "any", "http": "any", "body": "any"}
SIZE_SUFFIX = {"k": 1 << 10, "kb": 1 << 10, "m": 1 << 20, "mb": 1 << 20, "g": 1 << 30, "gb": 1 << 30}
# 이름만 써서 찾을 수 있는 프로토콜: 색인기가 연결에 붙이는 이름들(그 밖에는 IP-47 같은 번호 이름)
APP_NAMES = {a.lower() for a in PORT_APPS.values()} | {p.lower() for p in IP_PROTOS.values()}
FIELD_HEADS = {"http", "ip", "ipv6", "tcp", "udp", "tls", "dns", "frame", "req", "resp", "reqheader", "respheader", "param"}
# 요청마다 따로 꺼내는 값의 이름: 앞머리 -> 종류. body=JSON 본문의 키, head=헤더, param=주소의 ?이름=값
VALUE_HEADS = {"req": "body", "resp": "body", "reqheader": "head", "respheader": "head", "param": "param"}


class QueryError(ValueError):
    pass


METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"}
ALIASES = {"https": "tls", "ssl": "tls"}  # 프로토콜 이름을 이렇게 써도 알아듣는다
RE_IP_PORT = re.compile(r"\[?(\d+\.\d+\.\d+\.\d+)\]?:(\d+)")
HELP = "쓸 수 있는 항목은 검색식 칸을 누르거나 ? 도움말에서 보세요"


def short(text, limit=60):
    """안내 글에 넣을 사용자 입력. 길면 줄인다."""
    return text if len(text) <= limit else text[:limit] + "…"


def ime_hint(name):
    """ㅑㅔ.addr 처럼 한글 자모가 섞였으면 한/영 키를 의심한다."""
    return "  (한/영 키가 한글로 되어 있지 않은지 확인하세요)" if re.search("[ㄱ-ㅎㅏ-ㅣ]", name) else ""


def bare_hint(name, quoted=False):
    """항목 이름도 프로토콜 이름도 아닌 낱말 하나만 쓴 경우, 무엇을 찾으려 했을지 짐작해 쓰는 법을 알려 준다.
    quoted: 따옴표로 묶은 글자만 쓴 경우."""
    shown = short(name)
    try:
        ipaddress.ip_network(name, strict=False)
        return f"IP만 써서는 찾을 수 없습니다. ip.addr == {name} 처럼 쓰세요."
    except ValueError:
        pass
    m = RE_IP_PORT.fullmatch(name)
    if m:
        return f"IP와 포트만 써서는 찾을 수 없습니다. ip.addr == {m.group(1)} && port == {m.group(2)} 처럼 쓰세요."
    if name.isdigit():
        if len(name) == 3 and "100" <= name <= "599":
            return f"숫자만 써서는 찾을 수 없습니다. 상태 코드라면 status == {name}, 포트라면 port == {name} 처럼 쓰세요."
        return f"숫자만 써서는 찾을 수 없습니다. 포트라면 port == {name} 처럼 쓰세요."
    m = re.match(r"[a-z][a-z0-9+.-]*://(.+)", name, re.I)
    if m:
        return f"주소(URL)는 url contains \"{short(m.group(1))}\" 처럼 쓰세요. (http:// 는 빼고 씁니다)"
    if not quoted and name.upper() in METHODS:
        return f"메서드는 method == {name.upper()} 처럼 쓰세요."
    if not quoted and name.lower() in PAYLOAD:
        return (f"'{name}'만 써서는 찾을 수 없습니다. 본문의 글자는 {name} contains \"글자\", "
                "JSON 본문의 값은 resp.키이름 == 값 처럼 쓰세요.")
    if "@" in name:
        return f"본문에서 찾으려면 payload contains \"{shown}\" 처럼 쓰세요."
    if not quoted and "." in name and name.split(".", 1)[0].lower() in FIELD_HEADS:
        return f"모르는 항목입니다: {shown}  ({HELP})"
    if not quoted and "." in name and " " not in name:
        return f"주소 이름이면 host contains \"{shown}\" 처럼 쓰세요. (낱말만 쓰면 프로토콜 이름으로 읽습니다)"
    start = "글자만 써서는 찾을 수 없습니다." if quoted else f"모르는 프로토콜 이름입니다: {shown}."
    return (f"{start} 주소(URL)에서 찾으려면 uri contains \"{shown}\", "
            f"본문에서 찾으려면 payload contains \"{shown}\" 처럼 쓰세요.{ime_hint(name)}")


def unknown_field(name, value):
    """비교식에 쓴 항목 이름을 모를 때. value: 비교하려던 값(없으면 None)."""
    shown = short(name)
    if name.lower().startswith("http.") and value:
        guess = name.rsplit(".", 1)[1].lower().replace("_", "-")  # http.user_agent -> user-agent
        return (f"모르는 항목입니다: {shown}. 요청 헤더는 reqheader.{short(guess, 30)} contains \"{short(value)}\", "
                "응답 헤더는 respheader.이름 처럼 씁니다.")
    tail = ""
    if value and "." not in name:  # password=1234 처럼 본문에 있을 글자를 그대로 쓴 경우로 보인다
        tail = f" 본문에서 글자를 찾으려면 payload contains \"{short(name + '=' + value)}\" 처럼 씁니다."
    return f"모르는 항목입니다: {shown}  ({HELP}){tail}{ime_hint(name)}"


def check_ip(value):
    """== 로 견줄 IP가 제대로 된 것인지 본다. 덜 쓴 IP나 포트를 붙인 IP는 조용히 0건이 되므로 쓰는 법을 알린다."""
    try:
        ipaddress.ip_address(value)
        return value.lower()
    except ValueError:
        pass
    m = RE_IP_PORT.fullmatch(value)
    if m:
        raise QueryError(f"IP와 포트는 따로 씁니다: ip.addr == {m.group(1)} && port == {m.group(2)}")
    if re.fullmatch(r"\d+(\.\d+){0,2}\.?", value):
        raise QueryError(f"IP가 다 쓰이지 않았습니다: {value}  앞부분이 같은 IP를 모두 찾으려면 {value.rstrip('.')}.* 처럼 쓰세요.")
    raise QueryError(f"IP가 잘못됐습니다: {short(value)}  (예: 10.0.0.5 · 앞부분만 10.0.0.* · 대역 10.0.0.0/24)")


def number(value, status=False):
    """크기·포트 같은 숫자 값(10k, 1.5mb 같은 단위 포함)."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([a-z]*)", value.lower())
    if m and (not m.group(2) or m.group(2) in SIZE_SUFFIX):
        return float(m.group(1)) * SIZE_SUFFIX.get(m.group(2), 1)
    if re.fullmatch(r"\d+\s*(-|~|\.\.)\s*\d+", value):
        low, high = re.split(r"\s*(?:-|~|\.\.)\s*", value)
        raise QueryError(f"범위는 이렇게 씁니다: port >= {low} && port <= {high}")
    if status and re.fullmatch(r"\dxx", value.lower()):
        raise QueryError(f"{value} 같은 표기는 == 와 != 에만 쓸 수 있습니다. 예: status == {value}, 또는 status >= {value[0]}00")
    raise QueryError(f"숫자가 와야 합니다: {short(value)}")


def join(parts, word):
    """조건들을 AND/OR로 잇는다. 수백 개를 한 줄로 이으면 SQLite가 식이 너무 깊다며 거절하므로 100개씩 묶어 잇는다."""
    while len(parts) > 100:
        parts = ["(" + f" {word} ".join(parts[i:i + 100]) + ")" for i in range(0, len(parts), 100)]
    return "(" + f" {word} ".join(parts) + ")" if len(parts) > 1 else parts[0]


def json_path(key):
    """'a.b.0.c' -> SQLite JSON 경로 글자 '$."a"."b"[0]."c"' (SQL 문자열로 따옴표까지 붙여서)."""
    path = "$" + "".join(f"[{seg}]" if seg.isdigit() else '."%s"' % seg.replace('"', "")
                         for seg in key.split(".") if seg)
    return "'" + path.replace("'", "''") + "'"


def value_kind(name):
    """요청마다 따로 꺼내는 값의 이름이면 그 종류('body', 'head', 'param'), 아니면 None."""
    head, dot, _ = str(name).partition(".")
    return VALUE_HEADS.get(head.lower()) if dot else None


def value_name(name):
    """이름을 저장된 꼴로 맞춘다. 앞머리는 소문자, 헤더 이름은 대소문자를 가리지 않으니 모두 소문자."""
    head, _, rest = name.partition(".")
    return f"{head.lower()}.{rest.lower() if VALUE_HEADS.get(head.lower()) == 'head' else rest}"


def whole(doc, path):
    """JSON에서 값을 꺼내는 SQL. SQLite는 64비트를 넘는 정수(20자리 식별번호 등)를 1.23e19 같은 실수로 읽으므로,
    그런 값만 적힌 글자 그대로 돌려준다. 경로를 두 번 주면 [값,값] 꼴의 JSON 글자가 나오는 것을 쓴다(wide_text가 푼다)."""
    raw = "e.value" if path == "e.fullkey" else f"json_extract({doc}, {path})"
    return f"CASE WHEN typeof({raw}) = 'real' AND abs({raw}) >= 9.2e18 THEN wide({raw}, json_extract({doc}, {path}, {path})) ELSE {raw} END"


def wide_text(value, pair):
    """SQL의 wide(): '[값,값]'에서 정수의 글자를 꺼낸다. 1.5e30처럼 정수로 적히지 않은 수는 그대로."""
    text = pair[1:1 + (len(pair) - 3) // 2] if pair else ""
    return text if re.fullmatch(r"-?[0-9]+", text) else value


def body_expr(name, explode=None):
    """요청마다 꺼내는 값의 이름을 SQL로 바꾼다.
    req.a.b / resp.a.b = JSON 본문의 키(b), reqheader.이름 / respheader.이름 = 헤더(hd), param.이름 = 주소의 ?이름=값.
    explode=(방향, 배열 경로)면 그 배열 아래의 본문 키는 풀어낸 원소(e)에서 꺼낸다."""
    side, _, key = name.partition(".")
    kind = value_kind(name)
    if kind in ("head", "param") and not key:
        raise QueryError(f"이름이 빠졌습니다: {short(name)}  (예: reqheader.user-agent, param.id)")
    if kind == "head":
        label = key.lower().replace('"', "").replace("'", "''")
        return f"""json_extract(hd.{side.lower()[:-6]}, '$."{label}"')"""
    if kind == "param":
        return "uparam(h.uri, '%s')" % key.replace("'", "''")
    if side not in ("req", "resp"):
        raise QueryError(f"열이나 조건으로 쓸 수 없는 이름입니다: {short(name)}  "
                         "(본문 키는 resp.키 / req.키, 헤더는 reqheader.이름 / respheader.이름, 주소의 값은 param.이름)")
    if explode and explode[0] == side:
        path = explode[1]
        if not path:
            return f"({whole('e.value', json_path(key))})"
        if key == path:
            return f"({whole(f'b.{side}', 'e.fullkey')})"
        if key.startswith(path + "."):
            return f"({whole('e.value', json_path(key[len(path) + 1:]))})"
    return f"({whole(f'b.{side}', json_path(key))})"


def normalize(text):
    """붙여 넣은 식에 딸려 온 보이지 않는 글자를 빼고, 따옴표 밖의 전각 기호(＝ ＆ 등)를 보통 기호로 바꾼다."""
    text = INVISIBLE.sub("", text)
    out, pos = [], 0
    for m in RE_STRING.finditer(text):
        out += [text[pos:m.start()].translate(WIDE), m.group()]
        pos = m.end()
    return "".join(out) + text[pos:].translate(WIDE)


def tokenize(text):
    text = normalize(text)
    tokens, pos = [], 0
    while pos < len(text):
        if not text[pos:].strip():
            break
        m = TOKEN.match(text, pos)
        if not m:
            rest = text[pos:].lstrip()
            if rest[:1] in ("&", "|"):
                raise QueryError(f"'{rest[0]}' 하나만은 쓸 수 없습니다. '그리고'는 &&, '또는'은 || 로 씁니다.")
            if rest[:1] in ('"', "'", "“", "”", "‘", "’"):
                raise QueryError(f"따옴표가 닫히지 않았습니다: {short(rest, 30)}")
            raise QueryError(f"{pos + 1}번째 글자부터 읽을 수 없습니다: {text[pos:pos + 15]!r}")
        pos = m.end()
        if m.group("str"):
            # \" 와 \' 만 푼다. 정규식의 \. 같은 표기는 그대로 둔다.
            tokens.append(("str", re.sub(r"""\\(["'])""", r"\1", m.group("str")[1:-1])))
        elif m.group("op"):
            tokens.append(("op", "==" if m.group("op") == "=" else m.group("op")))  # = 하나도 같다는 뜻으로 받는다
        else:
            word = m.group("word")
            tokens.append(("op", WORD_OPS[word.lower()]) if word.lower() in WORD_OPS else ("word", word))
    return tokens


class Compiler:
    """ctx: 'flows'(연결 목록·IP별 통계) 또는 'http'(HTTP 요청 목록)."""

    def __init__(self, text, ctx, explode=None, neutral=False):
        self.tokens, self.i, self.ctx = tokenize(text), 0, ctx
        self.params, self.searches = [], []
        self.explode = explode    # (방향, 배열 경로): 그 배열을 행으로 풀어 보는 중
        self.neutral = neutral    # True면 본문 키 조건을 '아직 모름'(NULL)으로 둔다
        self.uses = set()         # 식이 쓰는 저장소: 'body'(JSON 본문), 'head'(헤더)

    @property
    def uses_body(self):
        return "body" in self.uses

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.i += 1
        return token

    def compile(self):
        if not self.tokens:
            return "", [], []
        try:
            sql = self.parse_or()
        except RecursionError:
            raise QueryError("괄호나 ! 가 너무 많이 겹쳤습니다.") from None
        if self.i < len(self.tokens):
            kind, left = self.peek()
            if (kind, left) == ("op", ","):
                raise QueryError("',' 는 여기에 쓸 수 없습니다. 여러 값은 port in {80 443} 처럼 중괄호 안에, "
                                 "숫자는 쉼표 없이(1000) 씁니다.")
            if (kind, left) == ("op", ")"):
                raise QueryError("닫는 괄호 ')'에 맞는 여는 괄호 '('가 없습니다.")
            raise QueryError(f"'{short(left)}' 앞에 && 나 || 가 필요합니다.")
        return sql, self.params, self.searches

    def parse_or(self):
        parts = [self.parse_and()]
        while self.peek() == ("op", "||"):
            self.take()
            parts.append(self.parse_and())
        return join(parts, "OR")

    def parse_and(self):
        parts = [self.parse_not()]
        while self.peek() == ("op", "&&"):
            self.take()
            parts.append(self.parse_not())
        return join(parts, "AND")

    def parse_not(self):
        if self.peek() == ("op", "!"):
            self.take()
            return f"(NOT {self.parse_not()})"
        if self.peek() == ("op", "("):
            self.take()
            sql = self.parse_or()
            if self.take() != ("op", ")"):
                raise QueryError("닫는 괄호 ')'가 빠졌습니다.")
            return sql
        return self.parse_atom()

    def value(self):
        kind, value = self.take()
        if kind == "op" and value in ("==", "!=", ">", "<", ">=", "<=", "!"):  # => , =< , <> , === 처럼 쓴 경우
            raise QueryError("비교 기호를 잘못 썼습니다. 같다 ==, 다르다 !=, 이상 >=, 이하 <=, 초과 >, 미만 < 중 하나만 씁니다.")
        if kind not in ("word", "str"):
            raise QueryError("비교할 값이 빠졌습니다.")
        return value

    def parse_atom(self):
        kind, name = self.take()
        if kind is None:
            raise QueryError("식이 중간에 끝났습니다.")
        if kind == "str":  # 따옴표로 묶은 글자만 썼다
            raise QueryError(bare_hint(name, quoted=True))
        if kind != "word":
            if name in COMPARE:
                raise QueryError(f"'{name}' 앞에 항목 이름이 빠졌습니다. 예: port {name} 443" if name in (">", ">=", "<", "<=")
                                 else f"'{name}' 앞에 항목 이름이 빠졌습니다. 예: uri {name} \"글자\"" if name in ("contains", "matches", "~")
                                 else f"'{name}' 앞에 항목 이름이 빠졌습니다.")
            raise QueryError(f"'{name}' 자리에 항목 이름이 와야 합니다.")
        key = name.lower()
        op = self.peek()[1] if self.peek()[0] == "op" and self.peek()[1] in COMPARE else None
        if value_kind(key) and key not in FIELDS:
            return self.body_atom(name, op)
        if op is None:  # 이름만 쓴 경우
            if key in BARE:
                return self.wrap(*BARE[key])
            if key in FIELDS:
                level, _, cols, extra = FIELDS[key]
                cond = "(" + " OR ".join(f"({c} IS NOT NULL AND {c} != '')" for c in cols) + ")"
                return self.wrap(level, f"({cond} AND {extra})" if extra else cond)
            key = ALIASES.get(key, key)
            if key not in APP_NAMES and not re.fullmatch(r"ip-\d+", key):
                raise QueryError(bare_hint(name))
            self.params += [key, {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}.get(key, -1)]
            return "(f.app = ? COLLATE NOCASE OR f.proto = ?)"
        self.take()
        if key in PAYLOAD and key not in FIELDS:
            if op != "contains":
                raise QueryError(f"'{name}'에는 contains만 쓸 수 있습니다. 예: {name} contains \"글자\"")
            return self.keyword(self.value(), PAYLOAD[key])
        if key not in FIELDS:
            kind, value = self.peek()
            raise QueryError(unknown_field(name, value if kind in ("word", "str") else None))
        level, ftype, cols, extra = FIELDS[key]
        if op == "in":
            opener = self.take()
            if opener not in (("op", "{"), ("op", "(")):
                raise QueryError("in 뒤에는 {값 값 ...} 을 씁니다. 예: port in {80 443}")
            close = ("op", "}" if opener[1] == "{" else ")")
            values = []
            while self.peek() != close:
                if self.peek()[0] is None:
                    raise QueryError(f"닫는 괄호 '{close[1]}'가 빠졌습니다.")
                if self.peek() == ("op", ","):
                    self.take()
                    continue
                values.append(self.value())
            self.take()
            if not values:
                raise QueryError("in { } 안에 값이 없습니다.")
            if len(values) > IN_MAX:
                raise QueryError(f"in {{ }} 안의 값이 너무 많습니다({len(values):,}개). {IN_MAX:,}개까지 쓸 수 있습니다.")
            cond = self.any_of(ftype, cols, values)
        else:
            value = self.value()
            # 10 MB 처럼 단위를 띄어 쓴 것도 받는다
            if ftype == "int" and self.peek()[0] == "word" and self.peek()[1].lower() in SIZE_SUFFIX \
                    and re.fullmatch(r"\d+(\.\d+)?", value):
                value += self.take()[1]
            cond = self.compare(ftype, cols, op, value)
        return self.wrap(level, f"({cond} AND {extra})" if extra else cond)

    def any_of(self, ftype, cols, values):
        """in {값 ...}. 그대로 견주는 값은 IN 목록 하나로 묶는다(IP 수천 개를 붙여 넣어도 되게).
        대역·와일드카드·2xx 처럼 따로 견줘야 하는 값은 하나씩 견준다."""
        plain, special = [], []
        for v in values:
            if ftype == "ip" and "/" not in v and not v.endswith("*"):
                plain.append(check_ip(v))
            elif ftype == "int" or (ftype == "status" and not re.fullmatch(r"\dxx", v.lower())):
                plain.append(number(v))
            elif ftype == "str":
                plain.append(v)
            else:
                special.append(v)
        parts = []
        if plain:
            marks, nocase = ",".join("?" * len(plain)), " COLLATE NOCASE" if ftype == "str" else ""
            parts.append("((" + " OR ".join(f"{col}{nocase} IN ({marks})" for col in cols) + ") IS TRUE)")
            self.params += plain * len(cols)
        parts += [self.compare(ftype, cols, "==", v) for v in special]
        return join(parts, "OR")

    def compare(self, ftype, cols, op, value):
        if op == "!=":
            return f"(NOT {self.compare(ftype, cols, '==', value)})"
        parts = []
        for col in cols:
            if op == "contains":
                parts.append(f"instr(lower({col}), lower(?)) > 0")
                self.params.append(value)
            elif op in ("matches", "~"):
                try:
                    re.compile(value)
                except re.error as e:
                    raise QueryError(f"정규식이 잘못됐습니다: {e}")
                parts.append(f"{col} REGEXP ?")
                self.params.append(value)
            elif ftype == "ip":
                if op != "==":
                    raise QueryError("IP에는 ==, !=, contains, in 만 쓸 수 있습니다.")
                if "/" in value:
                    try:
                        ipaddress.ip_network(value, strict=False)
                    except ValueError:
                        raise QueryError(f"IP 대역이 잘못됐습니다: {value}")
                    parts.append(f"in_net({col}, ?)")
                    self.params.append(value)
                elif value.endswith("*"):
                    parts.append(f"{col} LIKE ?")
                    self.params.append(value[:-1] + "%")
                else:
                    parts.append(f"{col} = ?")
                    self.params.append(check_ip(value))
            elif ftype == "status" and op == "==" and re.fullmatch(r"\dxx", value.lower()):
                parts.append(f"{col} / 100 = ?")
                self.params.append(int(value[0]))
            elif ftype in ("int", "status"):
                parts.append(f"{col} {'=' if op == '==' else op} ?")
                self.params.append(number(value, ftype == "status"))
            else:
                if op != "==":
                    raise QueryError("글자 항목에는 ==, !=, contains, matches, in 만 쓸 수 있습니다.")
                parts.append(f"{col} = ? COLLATE NOCASE")
                self.params.append(value)
        return "((" + " OR ".join(parts) + ") IS TRUE)"

    def body_atom(self, name, op):
        """요청마다 꺼내는 값의 조건. 예: resp.customer.name contains "김", req.username == admin, resp.amount > 100000,
        reqheader.user-agent contains "sqlmap", respheader.set-cookie, param.id == 3"""
        kind = value_kind(name)
        name = value_name(name)
        if kind == "body":
            self.uses.add("body")
            name = re.sub(r"\[(\d+)\]", r".\1", name)  # resp.items[0].id 처럼 쓴 것도 resp.items.0.id 로 읽는다
        elif kind == "head":
            self.uses.add("head")
        if op is None:
            values = []
        else:
            self.take()
            if op == "in":
                raise QueryError("본문 키·헤더·주소의 값에는 in 을 쓸 수 없습니다. || 로 이어 쓰세요.")
            values = [self.value()]
        if self.neutral and kind == "body":
            return "NULL"
        in_http = self.ctx == "http"
        expr = body_expr(name, self.explode if in_http else None)
        if op is None:
            cond = f"({expr} IS NOT NULL)"
        elif op == "!=":
            cond = f"((CAST({expr} AS TEXT) = ? COLLATE NOCASE) IS NOT TRUE)"
        elif op == "==":
            cond = f"((CAST({expr} AS TEXT) = ? COLLATE NOCASE) IS TRUE)"
        elif op == "contains":
            cond = f"((instr(lower(CAST({expr} AS TEXT)), lower(?)) > 0) IS TRUE)"
        elif op in ("matches", "~"):
            try:
                re.compile(values[0])
            except re.error as e:
                raise QueryError(f"정규식이 잘못됐습니다: {e}")
            cond = f"((CAST({expr} AS TEXT) REGEXP ?) IS TRUE)"
        else:
            text = values[0]
            try:
                values = [float(text)]
            except ValueError:
                raise QueryError(f"크기 비교에는 숫자가 와야 합니다: {text}")
            if re.fullmatch(r"-?[0-9]{1,19}", text) and abs(int(text)) < 1 << 63:  # 실수로 견주면 16자리부터 끝자리가 뭉개진다
                values = [int(text)]
            cond = f"((CAST({expr} AS NUMERIC) {op} ?) IS TRUE)"
        self.params += values
        if in_http:
            return cond
        join = {"body": " JOIN bd.body b ON b.id = h.id", "head": " JOIN bd.head hd ON hd.id = h.id"}.get(kind, "")
        return f"EXISTS (SELECT 1 FROM http h{join} WHERE h.flow = f.id AND {cond})"

    def keyword(self, text, side):
        if not text:
            raise QueryError("찾을 글자가 비어 있습니다.")
        self.searches.append((text, side))
        sid = len(self.searches) - 1
        return f"kwhit({sid}, 'h', h.id)" if self.ctx == "http" else f"kwhit({sid}, 'f', f.id)"

    def wrap(self, level, cond):
        """HTTP 항목을 연결 목록에서 쓰면 '그런 요청이 하나라도 있는 연결'로 읽는다."""
        if level == "h" and self.ctx != "http":
            return f"EXISTS (SELECT 1 FROM http h WHERE h.flow = f.id AND {cond})"
        return cond


def compile_query(text, ctx, explode=None, neutral=False):
    """검색식을 (SQL 조건, 값들, [(찾을 글자, 방향)], 쓰는 저장소들)로 바꾼다. 빈 식이면 조건이 ''.
    쓰는 저장소들: 'body'(JSON 본문 키), 'head'(헤더)가 든 묶음. 아무것도 안 쓰면 비어 있다."""
    compiler = Compiler(text or "", ctx, explode, neutral)
    sql, params, searches = compiler.compile()
    return sql, params, searches, frozenset(compiler.uses)
