"""HTTP 요청·응답에서 웹 공격과 정보유출로 의심되는 것을 찾는다(뷰어의 '의심 트래픽' 탭).

보는 것은 네 가지다.
  1. 요청의 주소: URL 디코딩을 두 번 한 뒤 공격 문자열(SQL 삽입, XSS, 경로 조작, 명령 실행 …)과 민감 경로.
  2. 요청의 헤더와 본문: 같은 공격 문자열, 스캐너 이름, 스크립트 파일 올리기.
  3. 응답 본문: 개인정보가 여러 건 들었는지, 비밀값이 드러났는지, 공격이 통한 흔적(/etc/passwd 내용, SQL 오류 …).
  4. 여러 요청을 묶어서: 한 IP가 없는 경로를 훑는지(스캔), 같은 로그인 주소를 두드리는지(무차별 대입),
     번호만 바꿔 가며 같은 API를 조회하는지(식별자 열거: 취약한 API로 남의 정보를 긁어 가는 전형).

찾은 것은 '의심'이다. 정상 요청이 걸릴 수 있고(게시판에 올린 HTML, 내부 주소를 넘기는 설정 API), 암호화된 것과
규칙에 없는 수법은 빠진다. 사람이 스트림을 열어 확인한다.
정규식은 반복 횟수를 모두 묶어 두었다(공격자가 만든 긴 주소에서 오래 걸리지 않게).
"""
import json
import re
from urllib.parse import unquote_plus

VERSION = 1          # 규칙이 바뀌면 올린다(전에 찾아 둔 결과가 옛 규칙의 것임을 알리는 데 쓴다)
HIGH, MID, LOW = 3, 2, 1
URI_MAX = 8000       # 주소·헤더·요청 본문에서 살펴보는 앞부분 길이
BODY_MAX = 64 << 10
RESP_MAX = 2 << 20
SCAN_PATHS = 30      # 한 IP가 4xx를 받은 서로 다른 경로가 이만큼이면 스캔으로 본다
BRUTE_POSTS = 20     # 한 IP가 같은 로그인 주소로 보낸 POST가 이만큼이면 무차별 대입으로 본다
ENUM_IDS = 20        # 한 IP가 번호만 바꿔 조회한 서로 다른 번호가 이만큼이면 식별자 열거로 본다

CATS = {"sqli": "SQL 삽입", "xss": "스크립트 삽입(XSS)", "path": "경로 조작·파일 읽기", "cmd": "명령 실행",
        "rce": "원격 코드 실행", "ssrf": "서버 쪽 요청 위조(SSRF)", "xxe": "XML 외부 개체(XXE)",
        "shell": "웹셸", "recon": "정찰·민감 경로", "scan": "경로 스캔", "brute": "로그인 무차별 대입",
        "enum": "API 열거·대량 조회", "leak": "정보유출", "hit": "공격 성공 흔적"}

F = re.I | re.S
SURE_CMDS = (r"(?:whoami|uname|wget|curl|ncat|nc|bash|zsh|nslookup|powershell|certutil|bitsadmin|python\d?|perl|chmod|"
             r"ipconfig|ifconfig|netstat)")
ARG_CMDS = r"(?:cat|ls|ping|rm|type|dir|echo|more|tail|head)\s{1,3}(?:[-/~$]|\.\.?/|[a-z]:\\)"  # 인자가 붙은 짧은 명령
SHORT_CMDS = r"(?:cat|ls|id|pwd|sh|ping|dig|cmd|php|ruby|rm|echo|type|dir|net|sleep|hostname|ps)"
CMD_END = r"(?=[\s;|'\")`&<>]|$)"

# (규칙 이름, 분류, 위험도, 화면에 보일 이름, 정규식, 범위). 범위: all = 주소·헤더·본문, uri = 주소만, body = 요청 본문만,
# head = 헤더만
REQUEST = [(n, c, s, t, re.compile(p, F), w) for n, c, s, t, p, w in [
    ("sqli.union", "sqli", HIGH, "UNION SELECT",
     r"\bunion\b[\s/*+()]{1,20}(?:all[\s/*+]{1,10})?select\b", "all"),
    ("sqli.bool", "sqli", HIGH, "항상 참인 조건(or 1=1)",
     r"\b(?:or|and)\b\s{0,5}['\"(]{0,2}\s{0,2}(\w{1,8})\s{0,2}['\")]{0,2}\s{0,3}=\s{0,3}['\"(]{0,2}\s{0,2}\1\b"
     r"|['\")]\s{0,3}\b(?:or|and)\b\s{1,5}(?:true|\d{1,5})\s{0,3}(?:--|#|/\*|$)", "all"),
    ("sqli.time", "sqli", HIGH, "시간 지연 함수(sleep·benchmark)",
     r"\b(?:sleep|pg_sleep|benchmark)\s{0,3}\(\s{0,3}\d|\bwaitfor\s{1,5}delay\b|dbms_pipe\.receive_message", "all"),
    ("sqli.schema", "sqli", HIGH, "DB 구조·시스템 함수 조회",
     r"information_schema|\bsys(?:objects|columns)\b|sqlite_master|pg_catalog|all_tab_columns|xp_cmdshell"
     r"|\bload_file\s{0,3}\(|\binto\s{1,5}(?:out|dump)file\b|\b(?:extractvalue|updatexml)\s{0,3}\(|@@version"
     r"|\bconcat\s{0,3}\(\s{0,3}0x", "all"),
    ("sqli.select", "sqli", MID, "SELECT … FROM 문",
     r"\bselect\b[^&=]{1,80}?\bfrom\b\s{1,5}[\w`\"\[(]", "uri"),
    ("sqli.compare", "sqli", MID, "숫자 비교 조건(and 1=2)",
     r"\b(?:and|or)\s{1,5}\d{1,6}\s{0,3}(?:=|<>|!=|<|>)\s{0,3}\d{1,6}\b", "uri"),
    ("sqli.order", "sqli", MID, "열 수 알아보기(order by 5--)",
     r"\border\s{1,5}by\s{1,5}\d{1,3}\s{0,3}(?:--|#|/\*)", "uri"),
    ("sqli.quote", "sqli", LOW, "숫자 값 끝에 따옴표(1')", r"=\s{0,3}-?\d{1,12}['\"](?=&|$)", "uri"),
    ("sqli.comment", "sqli", MID, "따옴표 뒤 주석·이어 붙인 SQL문",
     r"['\"]\s{0,3}(?:--[\s+-]|--$|/\*)|;\s{0,3}(?:drop|delete|insert|update|alter|create|truncate|exec)\b\s{1,5}\w", "uri"),

    ("xss.script", "xss", HIGH, "<script> 태그", r"<\s{0,3}/?\s{0,3}script\b", "all"),
    ("xss.event", "xss", HIGH, "이벤트 속성(onerror= 등)",
     r"<[a-z][^<>]{0,200}?\bon(?:error|load|click|mouseover|focus|toggle|start|begin|pageshow|animationstart)\s{0,3}=",
     "all"),
    ("xss.js", "xss", MID, "javascript: 주소·쿠키 접근",
     r"\b(?:javascript|vbscript)\s{0,3}:|data:text/html|document\.(?:cookie|domain)|\b(?:alert|prompt)\s{0,3}\("
     r"|string\.fromcharcode", "uri"),
    ("xss.tag", "xss", LOW, "<iframe>·<svg>·<object> 태그", r"<\s{0,3}(?:iframe|svg|object|embed)\b", "uri"),

    ("path.dotdot", "path", HIGH, "상위 폴더로 벗어나기(../)",
     r"(?:\.\.[/\\]){2}|\.\.[/\\][^&]{0,40}?(?:etc/|windows|boot\.ini|win\.ini|web-inf)", "all"),
    ("path.file", "path", HIGH, "시스템 파일 이름",
     r"/etc/(?:passwd|shadow|hosts|group)\b|\bwin\.ini\b|\bboot\.ini\b|/proc/self/(?:environ|cmdline|maps)"
     r"|web-inf[/\\]web\.xml|[/\\]\.ssh[/\\]|c:[/\\]windows", "all"),
    ("path.wrapper", "path", HIGH, "파일을 읽는 주소 형식(php://, file://)",
     r"\b(?:php|file|expect|phar|zip|glob|jar|netdoc)://", "all"),
    ("path.null", "path", MID, "널 바이트(%00)", r"\x00", "uri"),

    ("cmd.chain", "cmd", HIGH, "명령 이어 붙이기(; | ` $( ))",
     r"(?:;|\||&&|`|\$\(|\n)\s{0,3}(?:" + SURE_CMDS + CMD_END + "|" + ARG_CMDS + ")", "all"),
    ("cmd.short", "cmd", MID, "짧은 명령 이어 붙이기(;id, |ls)",
     r"(?:;|\||&&|`|\$\(|\n)\s{0,3}" + SHORT_CMDS + CMD_END, "uri"),
    ("cmd.path", "cmd", HIGH, "셸·명령 경로",
     r"/bin/(?:ba|z|da)?sh\b|/usr/bin/(?:id|whoami|wget|curl|python|perl|nc)\b|\bcmd(?:\.exe)?\s{0,3}/c\b"
     r"|\bpowershell(?:\.exe)?\s{1,3}-|/dev/tcp/|\bnc\s{1,3}-[a-z]{0,3}e\b|\bbash\s{1,3}-i\b", "all"),
    ("cmd.shellshock", "cmd", HIGH, "셸쇼크(() { :; };)", r"\(\)\s{0,3}\{\s{0,3}[:;\s]{1,6}\}\s{0,3};", "all"),

    ("rce.jndi", "rce", HIGH, "Log4Shell(${jndi:…})",
     r"\$\{\s{0,3}(?:jndi\b|\$\{)|\$\{(?:lower|upper|env|sys|date|base64)\s{0,3}:", "all"),
    ("rce.ssti", "rce", MID, "템플릿 삽입({{7*7}})",
     r"\{\{\s{0,3}\d{1,6}\s{0,3}[*+]\s{0,3}\d{1,6}\s{0,3}\}\}|\$\{\s{0,3}\d{1,6}\s{0,3}[*+]\s{0,3}\d{1,6}\s{0,3}\}"
     r"|#\{\s{0,3}\d{1,6}\s{0,3}\*|\{\{[^{}]{0,60}?(?:__class__|config\.|self\.|constructor)", "all"),
    ("rce.php", "rce", HIGH, "PHP 코드 실행",
     r"\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open)\s{0,3}\(\s{0,3}(?:\$_|base64_decode|gzinflate|['\"])"
     r"|\bbase64_decode\s{0,3}\(|<\?php\b|\bphpinfo\s{0,3}\(\s{0,3}\)|<\?=\s{0,3}(?:`|\$_)", "all"),
    ("rce.java", "rce", HIGH, "자바 역직렬화·표현식 삽입",
     r"rO0AB[A-Za-z0-9+/]{8}|class\.module\.classloader|#_memberaccess|java\.lang\.(?:runtime|processbuilder)"
     r"|getruntime\(\)\.exec|%\{\s{0,3}[#(@]", "all"),
    ("rce.script", "rce", MID, "스크립트 실행 함수·프로토타입 오염",
     r"__import__\s{0,3}\(|\bos\.(?:system|popen)\s{0,3}\(|child_process|process\.mainmodule|__proto__"
     r"|constructor\.prototype", "all"),

    ("ssrf.meta", "ssrf", HIGH, "클라우드 메타데이터 주소",
     r"169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data|\b(?:gopher|dict)://", "all"),
    ("ssrf.inner", "ssrf", MID, "내부 주소를 값으로 넘김",
     r"=\s{0,3}(?:https?|ftp|ldap|tftp)://(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0"
     r"|localhost\b|\[::1?\])", "uri"),

    ("xxe.entity", "xxe", HIGH, "외부 개체 선언(<!ENTITY)",
     r"<!entity\b[^>]{0,200}?\b(?:system|public)\b"
     r"|<!doctype\b[^>\[]{0,200}?\b(?:system|public)\b\s{0,3}['\"](?:file|php|expect|ftp|http)", "all"),

    ("shell.param", "shell", HIGH, "스크립트 파일에 명령을 넘김(cmd=whoami)",
     r"\.(?:php\d?|phtml|jspx?|aspx?|ashx|cgi)\?(?:[^#]{0,200}?&)?(?:cmd|exec|command|execute|shell|c|e|code|run|do)="
     r"(?:" + SURE_CMDS + "|" + SHORT_CMDS + r")\b", "uri"),
    ("shell.upload", "shell", HIGH, "스크립트 파일 올리기",
     r"filename\s{0,3}=\s{0,3}\"[^\"\r\n]{0,200}\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|asmx|cgi|war)\s{0,3}\"", "body"),

    ("recon.tool", "recon", MID, "스캐너·공격 도구 이름",
     r"\b(?:sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|ffuf|feroxbuster|wfuzz|nuclei|wpscan|acunetix|nessus|openvas"
     r"|hydra|arachni|w3af|havij|netsparker|appscan|metasploit|zaproxy|owasp[ _]zap|burp ?suite|dirsearch|whatweb|joomscan)\b",
     "head"),
    ("leak.urlsecret", "leak", LOW, "주소에 비밀번호·토큰",
     r"[?&](?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|jumin|ssn)=[^&\s]{3}", "uri"),
    ("enum.bulk", "enum", MID, "한 번에 아주 많이 달라고 함(limit=10000)",
     r"[?&](?:limit|size|page_?size|per_?page|rows|count|top|max|max_?results|take)=[1-9]\d{3,9}(?=&|$)", "uri"),
    ("recon.graphql", "recon", LOW, "GraphQL 구조 조회", r"__schema\b|introspectionquery", "all"),
]]

# 경로(주소에서 ? 앞)에만 쓴다
PATHS = [(n, c, s, t, re.compile(p, F)) for n, c, s, t, p in [
    ("shell.name", "shell", MID, "알려진 웹셸 파일 이름",
     r"/(?:c99|c100|r57|b374k|wso|shell|cmd|webshell|backdoor|indoxploit|alfa)\d{0,3}\.(?:php\d?|phtml|jspx?|aspx?|ashx|cfm)$"),
    ("recon.hidden", "recon", MID, "숨김·설정 파일(.git, .env)",
     r"/\.(?:git|svn|hg|bzr)(?:/|$)|/\.(?:env|htpasswd|htaccess|ds_store|npmrc|dockerenv)\b|/\.(?:aws|ssh|vscode|idea)/"
     r"|\bid_rsa\b"),
    ("recon.admin", "recon", MID, "관리 도구·콘솔 주소",
     r"/(?:phpmyadmin|pma|adminer|myadmin)(?:/|$)|/wp-(?:login\.php|config\.php)|/xmlrpc\.php|/manager/html\b"
     r"|/(?:jmx|web)-console\b|/server-(?:status|info)$|/(?:php)?info\.php$|/actuator(?:/|$)|/solr/admin\b|/console/?$"
     r"|/heapdump$"),
    ("recon.apidoc", "recon", LOW, "API 문서 주소(swagger)",
     r"/swagger(?:-ui|-resources)?\b|/(?:v[23]/)?api-docs\b|/openapi\.(?:json|ya?ml)$"),
    ("recon.backup", "recon", LOW, "백업·설정·덤프 파일",
     r"\.(?:bak|old|orig|backup|swp|sql|sqlite3?|mdb|dump|tgz|pem|pfx|p12|jks|kdbx)$|\.tar\.gz$|~$"
     r"|/(?:backup|dump|database|db|www|site)\.(?:zip|rar|7z|gz)$|/web\.config$|/config\.(?:php|json|ya?ml|inc)$"),
]]

# 응답 본문에 쓴다
JUMIN = re.compile(r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-4]\d{6}(?!\d)"
                   r"|(?:jumin|rrn|ssn|resident|주민)[^,}<]{0,30}?(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[1-4]\d{6}(?!\d)", F)
PHONE = re.compile(r"(?<![\d.])01[016789][-. ]?\d{3,4}[-. ]?\d{4}(?![\d.])")
EMAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,63}){1,4}")
CARD = re.compile(r"(?<![\d.])(?:\d{4}[- ]){3}\d{4}(?![\d.])")
SECRET = re.compile(r"\"(?:password|passwd|pwd|pass|secret|private[_-]?key|client[_-]?secret|secret[_-]?key|비밀번호)\"\s?:\s?\"[^\"]{4}", F)
TOKEN = re.compile(r"\"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?id|jwt)\"\s?:\s?\"[^\"]{8}", F)
# (규칙 이름, 정규식): 한 번이라도 나오면 건다
RESPONSE = [(n, re.compile(p)) for n, p in [
    ("hit.passwd", r"root:[x*!]?:0:0:"),
    ("hit.winini", r"\[fonts\]\s{1,4}\[extensions\]|; for 16-bit app support|\[boot loader\]"),
    ("hit.cmd", r"uid=\d{1,6}\([\w.-]{1,32}\) gid=\d{1,6}\("),
    ("hit.gitconfig", r"\[core\]\s{1,8}repositoryformatversion"),
    ("hit.sqlerror", r"SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|Unclosed quotation mark after"
                     r"|PG::\w{1,40}Error|SQLite3?::\w{0,20}Exception|sqlite3\.OperationalError|Microsoft OLE DB Provider for"
                     r"|ODBC SQL Server Driver|mysql_fetch_\w{1,12}\(\)|Warning: (?:mysqli?|pg)_\w{1,20}\("),
    ("leak.stack", r"org\.(?:springframework|hibernate|apache)\.[\w.]{1,80}Exception|Traceback \(most recent call last\)"
                   r"|\bat [\w$.]{1,120}\([\w$]{1,60}\.java:\d{1,6}\)|System\.[\w.]{1,60}Exception: |Fatal error: Uncaught"
                   r"|\"stack_?[tT]race\"\s?:"),
    ("leak.listing", r"<title>Index of /|<h1>Index of /|\[To Parent Directory\]"),
    ("leak.phpinfo", r"<title>phpinfo\(\)</title>|PHP Version \d\.\d{1,2}\.\d{1,2}</h1>"),
    ("leak.key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ("leak.cloudkey", r"\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bxox[baprs]-[0-9A-Za-z-]{10}"),
    ("leak.env", r"(?m)^(?:DB_PASSWORD|APP_KEY|SECRET_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL)\s?=\s?\S"),
]]

LOGIN = re.compile(r"log-?in|sign-?in|logon|auth|session|token|passw|로그인", re.I)
STATIC = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|ico|css|js|map|woff2?|ttf|eot|ts|m4s|mp4|mp3|pdf)$", re.I)
NUM_SEGMENT = re.compile(r"/\d{1,18}(?=/|$)")
NUM_PARAM = re.compile(r"([?&])([\w.\[\]-]{1,40})=(\d{1,18})(?=&|$)")
# 번호가 바뀌어도 열거가 아닌 매개변수(쪽 넘기기, 캐시 피하기, 크기)
NOT_ID = {"page", "p", "pg", "pageno", "pagenum", "pageindex", "offset", "start", "from", "limit", "size", "pagesize",
          "per_page", "perpage", "rows", "count", "max", "top", "skip", "_", "t", "ts", "time", "timestamp", "v", "ver",
          "version", "cb", "rnd", "rand", "random", "nocache", "w", "h", "width", "height", "x", "y", "z", "q", "quality"}
TEXT_TYPES = ("json", "html", "xml", "text/plain", "x-www-form-urlencoded", "multipart/form-data", "graphql", "yaml")
BINARY_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"%PDF", b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"MZ", b"7z\xbc\xaf")
SKIP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "referer", "origin", "date", "if-modified-since"}

RULES = {n: (c, s, t) for n, c, s, t, *_ in REQUEST + PATHS}
RULES.update({
    "leak.jumin": ("leak", HIGH, "응답에 주민등록번호"),
    "leak.card": ("leak", HIGH, "응답에 카드번호"),
    "leak.phone": ("leak", MID, "응답에 휴대전화 번호 여러 건"),
    "leak.email": ("leak", LOW, "응답에 이메일 주소 여러 건"),
    "leak.secret": ("leak", MID, "응답에 비밀번호·비밀키"),
    "leak.token": ("leak", LOW, "응답에 토큰·API 키"),
    "leak.stack": ("leak", MID, "오류 내용 노출(스택)"),
    "leak.listing": ("leak", MID, "폴더 목록 노출"),
    "leak.phpinfo": ("leak", MID, "phpinfo 화면 노출"),
    "leak.key": ("leak", HIGH, "응답에 개인키"),
    "leak.cloudkey": ("leak", HIGH, "응답에 클라우드·서비스 키"),
    "leak.env": ("leak", HIGH, "설정 파일(.env) 내용 노출"),
    "hit.passwd": ("hit", HIGH, "응답에 /etc/passwd 내용"),
    "hit.winini": ("hit", HIGH, "응답에 윈도우 설정 파일 내용"),
    "hit.cmd": ("hit", HIGH, "응답에 명령 실행 결과(uid=…)"),
    "hit.gitconfig": ("hit", HIGH, "응답에 .git/config 내용"),
    "hit.sqlerror": ("hit", MID, "응답에 SQL 오류 문구"),
    "scan.paths": ("scan", MID, "없는 경로를 훑음(4xx 다수)"),
    "brute.login": ("brute", MID, "같은 로그인 주소로 반복 POST"),
    "enum.ids": ("enum", MID, "번호만 바꿔 가며 같은 API 조회"),
})
PII = ("leak.jumin", "leak.card", "leak.phone", "leak.email", "leak.secret")


def decode(text):
    """주소를 두 번까지 URL 디코딩한다(%2527 처럼 겹쳐 숨긴 것)."""
    text = unquote_plus(text[:URI_MAX], errors="replace")
    return unquote_plus(text, errors="replace") if "%" in text else text


def snippet(text, start, end):
    """맞은 부분과 그 앞뒤 조금. 줄바꿈은 빈칸으로."""
    a, b = max(0, start - 24), min(len(text), max(end, start + 1) + 24, start + 120)
    out = ("…" if a else "") + text[a:b] + ("…" if b < len(text) else "")
    return " ".join(out.replace("\x01", " ").split())[:160]


def _apply(rules, text, scopes, seen, hits, where):
    for name, _, sev, _, regex, *scope in rules:
        if name in seen or (scope and scope[0] not in scopes):
            continue
        m = regex.search(text)
        if m:
            seen.add(name)
            hits.append((name, sev, f"{where(m.start()) if callable(where) else where}: {snippet(text, m.start(), m.end())}"))


def scan_uri(uri):
    """요청 주소에서 걸린 규칙들 [(규칙 이름, 위험도, 근거)]. 규칙마다 한 번만 넣는다."""
    hits, seen = [], set()
    target = decode(uri or "")
    _apply(REQUEST, target, ("all", "uri"), seen, hits, "주소")
    _apply(PATHS, target.split("?", 1)[0], (), seen, hits, "주소")
    return hits


def scan_body(text, form=False, seen=None):
    """요청 본문(글자)에서 걸린 규칙들."""
    hits = []
    text = decode(text[:BODY_MAX]) if form else text[:BODY_MAX]
    if text:
        _apply(REQUEST, text, ("all", "body"), set() if seen is None else seen, hits, "요청 본문")
    return hits


def scan_headers(lines, seen=None):
    """요청 헤더 줄들에서 걸린 규칙들. 줄을 하나로 이어 한 번만 훑는다."""
    names, values = [], []
    for line in lines:
        name, _, value = line.partition(":")
        if name.strip().lower() not in SKIP_HEADERS and value.strip():
            names.append(name.strip())
            values.append(decode(value.strip()))
    text, hits = "\x01".join(values)[:URI_MAX * 4], []
    if text:
        _apply(REQUEST, text, ("all", "head"), set() if seen is None else seen, hits,
               lambda pos: "헤더 " + names[text.count("\x01", 0, pos)])
    return hits


def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def distinct(regex, text, limit=5000):
    """정규식에 맞은 서로 다른 값들(처음 limit개까지 본다)."""
    found = {}
    for m in regex.finditer(text):
        found.setdefault(m.group(0), m.start())
        if len(found) >= limit:
            break
    return found


def scan_response(body):
    """응답 본문(글자)에서 걸린 규칙들 [(규칙 이름, 위험도, 근거)]."""
    if not body:
        return []
    text, hits = body[:RESP_MAX], []

    def add(name, found, sev=None, least=1):
        if len(found) >= least:
            value, pos = next(iter(found.items()))
            hits.append((name, sev or RULES[name][1],
                         f"응답 본문: {len(found):,}건, 예: {snippet(text, pos, pos + len(value))}"))

    add("leak.jumin", distinct(JUMIN, text), least=2)  # 한 건은 본인 정보 조회일 때가 많다
    cards = {v: p for v, p in distinct(CARD, text).items() if luhn(re.sub(r"\D", "", v))}
    add("leak.card", cards)
    phones = distinct(PHONE, text)
    add("leak.phone", phones, HIGH if len(phones) >= 50 else MID, least=5)
    emails = distinct(EMAIL, text)
    add("leak.email", emails, MID if len(emails) >= 50 else LOW, least=5)
    secrets = distinct(SECRET, text)
    add("leak.secret", secrets, HIGH if len(secrets) >= 5 else MID)
    add("leak.token", distinct(TOKEN, text))
    for name, regex in RESPONSE:
        m = regex.search(text)
        if m:
            hits.append((name, RULES[name][1], f"응답 본문: {snippet(text, m.start(), m.end())}"))
    return hits


def _text(message, limit):
    """메시지 본문을 (글자, 폼인지)로. 글자가 아닌 종류(그림, 압축 파일 …)거나 없으면 ''.
    JSON은 \\u003c 같은 표기를 풀어 둔다."""
    body = message.get("body")
    if not body:
        return "", False
    ctype = message["hmap"].get("content-type", "").lower()
    head = body[:64].lstrip()[:1]
    plain = ctype.split(";")[0].strip() in ("", "application/octet-stream", "binary/octet-stream", "application/unknown")
    if not (any(t in ctype for t in TEXT_TYPES) or ctype.startswith("text/") or head in (b"{", b"[", b"<")
            or (plain and b"\x00" not in body[:1024] and not body.startswith(BINARY_MAGIC))):
        return "", False
    text = body[:limit].decode("utf-8", "replace")
    if head in (b"{", b"[") and len(body) <= limit and "\\u" in text:
        try:
            text = json.dumps(json.loads(text), ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
    return text, "x-www-form-urlencoded" in ctype


def scan_messages(req, resp):
    """pcap에서 다시 읽은 요청·응답 한 쌍에서 걸린 규칙들(주소는 따로 본다). 헤더, 요청 본문, 응답 본문을 본다."""
    hits, seen = [], set()
    if req:
        hits += scan_headers(req.get("headers") or [], seen)
        text, form = _text(req, BODY_MAX)
        if text:
            hits += scan_body(text, form, seen)
    if resp:
        text, _ = _text(resp, RESP_MAX)
        found = scan_response(text) if text else []
        # 로그인하지 않은 요청(인증 헤더도 쿠키도 없음)에 개인정보가 나갔으면 더 무겁게 본다
        if req and found and not any(k in req["hmap"] for k in ("authorization", "cookie", "x-api-key", "x-auth-token")):
            found = [(n, min(HIGH, s + 1), e + " · 인증 헤더·쿠키 없는 요청") if n in PII else (n, s, e) for n, s, e in found]
        hits += found
    return hits


def scan_stored(req, resp):
    """뷰어가 읽어 둔 JSON 본문(요청, 응답)에서 걸린 규칙들: 빠른 검사에서 쓴다."""
    return (scan_body(req) if req else []) + (scan_response(resp) if resp else [])


def quote(value):
    """검색식에 넣을 따옴표 글자. 넣을 수 없는 글자가 있으면 None."""
    return None if value is None or '"' in value or "'" in value else f'"{value}"'


class Groups:
    """요청들을 차례로 받아, 한 IP가 번호만 바꿔 가며 같은 주소를 조회한 묶음을 찾는다(식별자 열거)."""

    def __init__(self):
        self.groups = {}  # (IP, host, 메서드, 번호를 {n}으로 바꾼 주소) → [첫 요청 번호, 서로 다른 번호들, 요청 수, 성공 수]

    def add(self, hid, cip, host, method, uri, status):
        path, _, query = (uri or "")[:2000].partition("?")
        if STATIC.search(path):
            return
        ids = NUM_SEGMENT.findall(path)
        shape = NUM_SEGMENT.sub("/{n}", path)
        if query:
            def swap(m):
                if m.group(2).lower() in NOT_ID:  # 번호로 세지는 않지만, 값이 달라도 같은 주소로 묶는다
                    return f"{m.group(1)}{m.group(2)}={{x}}"
                ids.append(m.group(3))
                return f"{m.group(1)}{m.group(2)}={{n}}"
            shape += "?" + NUM_PARAM.sub(swap, "&" + query)[1:]
        if not ids:
            return
        g = self.groups.setdefault((cip, host, method, shape), [hid, set(), 0, 0])
        if len(g[1]) < 100000:
            g[1].add(tuple(ids))
        g[2] += 1
        g[3] += 200 <= (status or 0) < 300

    def hits(self):
        """[(첫 요청 번호, 규칙 이름, 위험도, 근거, 관련 요청을 고르는 검색식)]"""
        out = []
        for (cip, host, method, shape), (hid, ids, count, ok) in self.groups.items():
            if len(ids) < ENUM_IDS:
                continue
            sev = HIGH if len(ids) >= 100 and ok * 2 >= count else MID if ok else LOW
            pattern = quote("^" + re.sub(r"\\\{[nx]\\\}", lambda _: r"\d+", re.escape(shape)) + "$")
            query = f"ip.src == {cip} && http.request.method == {method} && http.request.uri matches {pattern}"
            if host and quote(host):
                query += f" && http.host == {quote(host)}"
            out.append((hid, "enum.ids", sev, f"{cip} → {method} {host}{shape[:120]} : 서로 다른 번호 {len(ids):,}개, "
                        f"요청 {count:,}건 중 성공(2xx) {ok:,}건", query if pattern and len(query) < 900 else None))
        return out


def behavior(con):
    """여러 요청을 묶어 보는 규칙(스캔, 무차별 대입). con: 색인 연결.
    [(첫 요청 번호, 규칙 이름, 위험도, 근거, 관련 요청을 고르는 검색식)]"""
    out = []
    for cip, paths, count, hid in con.execute(
            "SELECT f.cip, COUNT(DISTINCT h.host || h.path), COUNT(*), MIN(h.id) FROM http h JOIN flows f ON f.id = h.flow "
            "WHERE h.method != '' AND h.status IN (400, 401, 403, 404, 405) GROUP BY f.cip "
            f"HAVING COUNT(DISTINCT h.host || h.path) >= {SCAN_PATHS}"):
        out.append((hid, "scan.paths", HIGH if paths >= 200 else MID,
                    f"{cip} : 4xx 응답을 받은 서로 다른 경로 {paths:,}개(요청 {count:,}건)",
                    f"ip.src == {cip} && http.response.code in {{400 401 403 404 405}}"))
    for cip, host, path, count, denied, hid in con.execute(
            "SELECT f.cip, h.host, h.path, COUNT(*), SUM(h.status IN (400, 401, 403, 429)), MIN(h.id) FROM http h "
            "JOIN flows f ON f.id = h.flow WHERE h.method = 'POST' GROUP BY f.cip, h.host, h.path "
            f"HAVING COUNT(*) >= {BRUTE_POSTS}"):
        if LOGIN.search(path or ""):
            query = f"ip.src == {cip} && http.request.method == POST"
            if quote(path):
                query += f" && http.request.uri contains {quote(path[:300])}"
            out.append((hid, "brute.login", HIGH if count >= 100 or (denied or 0) * 2 >= count else MID,
                        f"{cip} → POST {host}{(path or '')[:120]} : {count:,}건(거절 응답 {denied or 0:,}건)", query))
    return out
