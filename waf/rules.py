"""Signature engine: ~110 hand-written detection rules over normalised request fields.

Every client-controlled value (path, query, body, selected headers) is decoded repeatedly
(URL / HTML / unicode escapes), then matched against several "views" so that common evasions
(case changes, SQL comments, double encoding, whitespace tricks) do not hide a payload.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .request import Request, canonical, decode_layers, extract_fields

CATEGORIES = {
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting",
    "path_traversal": "Path Traversal / LFI",
    "cmd_injection": "OS Command Injection",
    "rce": "Code Injection / RCE",
    "ssrf": "Server-Side Request Forgery",
    "xxe": "XML External Entity",
    "ssti": "Template Injection",
    "deserialization": "Insecure Deserialization",
    "nosql": "NoSQL Injection",
    "ldap_xpath": "LDAP / XPath Injection",
    "crlf": "CRLF / Header Injection",
    "ssi": "Server-Side Include",
    "java_exploit": "Log4Shell / OGNL / Shellshock",
    "proto_pollution": "Prototype Pollution",
    "scanner": "Attack Tool / Scanner",
    "overflow": "Buffer Overflow / Format String",
    "recon": "Reconnaissance / Info Disclosure",
    "protocol": "Protocol Violation",
}

# views a rule can run on: "c" canonical (comments->space), "n" canonical (comments removed),
# "d" decoded (case + newlines kept, lower-cased), "r" raw, case-sensitive
@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern
    views: str = "cn"
    scope: str = ""        # only fields whose location starts with this (e.g. "header:user-agent")
    desc: str = ""
    skip: str = ""         # never run on fields whose location starts with this


_RULES: list[Rule] = []


def R(rid: str, cat: str, weight: float, pattern: str, views: str = "cn", scope: str = "", desc: str = "",
      flags: int = re.I, skip: str = "") -> None:
    _RULES.append(Rule(rid, cat, weight, re.compile(pattern, flags), views, scope, desc or rid, skip))


_STRONG = (r"(?:whoami|uname|wget|curl|nc|ncat|netcat|bash|zsh|powershell|pwsh|nslookup|ifconfig|ipconfig|netstat|chmod|chown|"
           r"useradd|crontab|nmap|mkfifo|xargs|systeminfo|tasklist|wmic|certutil|bitsadmin|base64|printenv|taskkill|telnet|sh|cmd|"
           r"python[23]?|perl|ruby|php|node)")
_WEAK = (r"(?:cat|ls|id|pwd|ping|echo|rm|kill|touch|mkdir|sleep|env|find|type|dir|net|reg|sc|more|head|tail|ssh|scp|ftp|tftp|"
         r"shutdown|reboot|dig|passwd|tee|nl|set|copy|del|start)")
_CMD = rf"(?:{_STRONG}|{_WEAK})"
_SEP = r"(?:;|\|\|?|`|\n|\r|&&)"

# ------------------------------------------------------------------ SQL injection
R("sqli-union", "sqli", .95, r"\bunion\b\s*(?:all\s*|distinct\s*)?\(?\s*select\b", desc="UNION SELECT")
R("sqli-like", "sqli", .70, r"['\"]\s*(?:or|and)\s+['\"\w]+\s+like\s+['\"]", desc="LIKE tautology")
R("sqli-tautology-quote", "sqli", .90,
  r"['\"`]\s*(?:or|and|xor|\|\||&&)\s*['\"(]?\s*[\w@.\-]+['\")]?\s*(?:=|<>|!=|<|>)\s*['\"(]?\s*[\w@.\-]*",
  desc="quote-break tautology (' OR 1=1)")
R("sqli-tautology-num", "sqli", .90,
  r"\b(?:or|and|xor)\b\s+\(?\s*(?:\d+|'[^']*'|\"[^\"]*\")\s*\)?\s*(?:=|<>|!=|\blike\b)\s*\(?\s*(?:\d+|'[^']*'|\"[^\"]*\")",
  desc="numeric tautology (OR 1=1)")
R("sqli-compare-num", "sqli", .45, r"\b(?:or|and)\b\s+\(?\s*\d+\s*\)?\s*[<>]=?\s*\(?\s*\d+", desc="numeric comparison after OR/AND")
R("sqli-empty-str", "sqli", .90, r"\b(?:or|and)\b\s*(?:''|\"\")\s*=\s*['\"]|\|\|\s*\d+\s*=\s*\d+|\b(?:or|and)\s+\d+\s*[-+*]\s*\d+\s*=\s*\d+", desc="empty-string / arithmetic tautology")
R("sqli-quote-orderby", "sqli", .88, r"['\"]\s*(?:order|group)\s+by\b|\b(?:or|and)\b\s+\d+\s+(?:in|between)\b", desc="ORDER BY / IN probe after quote")
R("sqli-tautology-bool", "sqli", .80, r"\b(?:or|and)\b\s+(?:true|false|null)\b\s*(?:--|#|;|/\*|$)", desc="boolean tautology")
R("sqli-quote-comment-tight", "sqli", .80, r"['\"`]\)*(?:--|#|/\*)", desc="quote immediately followed by comment")
R("sqli-quote-comment", "sqli", .55, r"['\"`]\s*\)*\s*(?:--(?:\s|$|-)|#\s*$|;\s*--|/\*)", desc="quote followed by comment")
R("sqli-paren-break", "sqli", .80, r"['\"]\s*\)+\s*(?:or|and|union|order|group|having|limit|--|#|;)", desc="parenthesis break-out")
R("sqli-stacked", "sqli", .85,
  r";\s*(?:drop|delete|insert|update|alter|create|truncate|exec|execute|shutdown|select|declare|grant|revoke|merge)\b",
  desc="stacked query")
R("sqli-time", "sqli", .92, r"\b(?:sleep|benchmark|pg_sleep|randomblob|dbms_pipe\.receive_message|dbms_lock\.sleep)\s*\(\s*['\"]?\d",
  desc="time-based blind")
R("sqli-waitfor", "sqli", .95, r"\bwaitfor\s+delay\b|\bwaitfor\s+time\b", desc="WAITFOR DELAY")
R("sqli-infoschema", "sqli", .85,
  r"\b(?:information_schema|sysobjects|syscolumns|pg_catalog|sqlite_master|sqlite_schema|mysql\.user|all_tables|user_tables|sys\.tables|pg_tables|msysobjects)\b",
  desc="schema enumeration")
R("sqli-functions", "sqli", .85,
  r"\b(?:load_file|extractvalue|updatexml|group_concat|concat_ws|utl_http|utl_inaddr|xp_cmdshell|xp_dirtree|sp_executesql|sp_oacreate|openrowset|opendatasource)\s*\(|"
  r"\binto\s+(?:out|dump)file\b|@@(?:version|datadir|hostname|servername)|\bversion\s*\(\s*\)|\bdatabase\s*\(\s*\)|\bschema\s*\(\s*\)|\bcurrent_user\s*\(\s*\)|\bsystem_user\b|\bsession_user\b|\bunhex\s*\(",
  desc="DB fingerprint/exfil functions")
R("sqli-xpcmd", "sqli", .95, r"\bxp_cmdshell\b|\bexec(?:ute)?\s*\(?\s*master\.", desc="xp_cmdshell")
R("sqli-dml", "sqli", .85, r"\b(?:insert\s+into\s+\w+|delete\s+from\s+\w+|drop\s+(?:table|database|view|index|user|procedure|schema)\b|truncate\s+table\b|alter\s+table\s+\w+)",
  desc="DML/DDL statement")
R("sqli-update-set", "sqli", .60, r"\bupdate\s+[\w.`\[\]]+\s+set\s+[\w.`\[\]]+\s*=", desc="UPDATE ... SET")
R("sqli-select-from", "sqli", .45, r"\bselect\b[\s\S]{1,80}?\bfrom\b", desc="SELECT ... FROM")
R("sqli-select-from-where", "sqli", .60, r"\bselect\b[\s\S]{1,120}?\bfrom\b[\s\S]{1,80}?\bwhere\b|\bselect\b\s+(?:\*|count\s*\(|\w+\s*,\s*\w+)[\s\S]{0,60}\bfrom\b", desc="SELECT query shape")
R("sqli-subselect", "sqli", .85, r"\(\s*select\b[\s\S]{1,120}?\)", desc="sub-select")
R("sqli-order-probe", "sqli", .60, r"\border\s+by\s+\d+\s*(?:--|#|/\*|;|,|$)|\bgroup\s+by\b[\s\S]{1,60}\bhaving\b", desc="ORDER BY column probe")
R("sqli-having", "sqli", .70, r"\bhaving\s+\d+\s*=\s*\d+|\bhaving\s+['\"]?1['\"]?\s*=", desc="HAVING probe")
R("sqli-casewhen", "sqli", .70, r"\bcase\s+when\b[\s\S]{1,80}\bthen\b[\s\S]{1,40}\belse\b|\bif\s*\([^)]{1,60},[^)]{1,40},[^)]{1,40}\)", desc="conditional blind")
R("sqli-hexblob", "sqli", .45, r"\b0x[0-9a-f]{10,}\b", desc="hex-encoded literal")
R("sqli-char", "sqli", .60, r"\b(?:char|chr|nchar)\s*\(\s*\d+(?:\s*,\s*\d+)*\s*\)(?:\s*\+|\s*\|\||\s*,)", desc="CHAR() building")
R("sqli-concat-quote", "sqli", .60, r"['\"]\s*(?:\+|\|\||\bconcat\b)\s*['\"(]", desc="string concatenation break-out")
R("sqli-like-wild", "sqli", .55, r"['\"]\s*\blike\b\s*['\"]%", desc="LIKE wildcard probe")
R("sqli-null-probe", "sqli", .60, r"\bunion\b[\s\S]{0,20}\bselect\b[\s\S]{0,40}\bnull\b|\bselect\b\s+null\s*,", desc="NULL column probe")
R("sqli-mysql-comment", "sqli", .88, r"/\*!\d{0,6}\s*\w+|/\*![\s\S]*?\*/", views="dr", desc="MySQL versioned comment")

R("sqli-admin-comment", "sqli", .85, r"\badmin['\"]?\s*(?:--|#|/\*)", desc="admin' --")

# ------------------------------------------------------------------ XSS
R("xss-script-open", "xss", .95, r"<\s*/?\s*script\b", desc="<script> tag")
R("xss-script-nospace", "xss", .85, r"<\s*s\s*c\s*r\s*i\s*p\s*t|<scr[\x00-\x20]+ipt", desc="obfuscated <script>")
R("xss-tag-handler", "xss", .95, r"<\s*[a-z][a-z0-9:\-]*\b[^>]{0,200}?[\s/\"'`]on[a-z]{3,20}\s*=", desc="tag with event handler")
R("xss-handler", "xss", .80,
  r"[\s/\"'`;(]on(?:error|load|click|dblclick|mouse\w+|focus\w*|blur|submit|change|toggle|start|finish|input|animation\w+|"
  r"transition\w+|pointer\w+|key\w+|select|resize|scroll|unload|message|hashchange|begin|end|show|wheel|drag\w*|drop|paste|copy|cut|"
  r"play|pause|ended|canplay|loadstart|loadeddata|loadedmetadata|invalid|reset|search|beforeunload|afterprint|beforeprint|contextmenu|"
  r"readystatechange|popstate|storage|online|offline|page\w+|abort|cancel|close|DOMContentLoaded)\s*=",
  desc="event-handler attribute")
R("xss-js-uri", "xss", .88,
  r"\b(?:javascript|vbscript|livescript)\s*:\s*(?:[\w.$\[\]]+\s*[(`=]|void\b|alert|eval|document|window|location|fetch|top\b|self\b|this\b|atob|/)", desc="javascript: URI")
R("xss-data-uri", "xss", .85, r"\bdata\s*:\s*(?:text/html|image/svg\+xml|application/(?:x-)?javascript|text/javascript)[;,]", desc="data: URI payload")
R("xss-dangerous-tag", "xss", .85, r"<\s*(?:iframe|object|embed|applet|meta|base|link|frameset|bgsound|isindex|xml|layer|ilayer)\b", desc="dangerous tag")
R("xss-tag-src", "xss", .85, r"<\s*(?:svg|math|body|video|audio|img|image|input|details|marquee|style|form|button|select|textarea|a|div|source|track|keygen|frame|table|td|th|style)\b[^>]{0,200}?\b(?:src|href|action|formaction|xlink:href|data|background|poster|srcdoc|style)\s*=\s*[\"'`]?\s*(?:javascript|data|vbscript|x\b|1\b|[^\"'>\s]*\.\./)", desc="tag with dangerous attribute")
R("xss-img-src", "xss", .40, r"<\s*img\b[^>]*\bsrc\s*=", desc="<img src=> injection")
R("xss-svg", "xss", .80, r"<\s*svg\b[^>]*>|<\s*math\b[^>]*>", desc="inline SVG/MathML")
R("xss-js-call", "xss", .70, r"\b(?:alert|prompt|confirm|eval|print)\s*(?:\(|`)\s*(?:['\"`\d/]|document|window|this|self|top|[a-z_$]+\s*[.\[)])", desc="JS call (alert/eval)")
R("xss-dom", "xss", .75, r"\bdocument\s*\.\s*(?:cookie|location|write(?:ln)?|domain|body|forms|referrer)\b|\bwindow\s*\.\s*(?:location|name|open|eval)\b|\.\s*innerhtml\s*=|\blocalstorage\b|\bsessionstorage\b", desc="DOM sink access")
R("xss-fromcharcode", "xss", .75, r"\bstring\s*\.\s*fromcharcode\s*\(|\batob\s*\(|\bunescape\s*\(|\bdecodeuri(?:component)?\s*\(", desc="payload decoding")
R("xss-expression", "xss", .70, r"\bexpression\s*\(|-moz-binding|behavior\s*:\s*url|url\s*\(\s*['\"]?\s*javascript", desc="CSS script vector")
R("xss-breakout", "xss", .80, r"[\"'`]\s*/?\s*>\s*<\s*[a-z/!]|[\"'`]\s*/?>\s*[a-z]*\s*<\s*/", desc="attribute/tag breakout", skip="body:xml")
R("xss-breakout-attr", "xss", .85, r"[\"'`]\s*(?:autofocus|onfocus|style|onmouseover|onclick|accesskey)\s*[=\s]", desc="attribute injection")
R("xss-html-ent-lt", "xss", .55, r"&(?:lt|#0*60|#x0*3c);\s*(?:script|img|svg|iframe|body)", views="r", desc="entity-encoded tag")
R("xss-template-lit", "xss", .60, r"\$\{\s*(?:alert|document|window|eval|fetch|constructor)\b", desc="template-literal injection")
R("xss-import", "xss", .75, r"\bimport\s*\(\s*['\"]https?:|<\s*script[^>]*\bsrc\s*=|\bfetch\s*\(\s*['\"]https?://", desc="remote script load")

# ------------------------------------------------------------------ Path traversal / LFI
R("trav-dotdot-2", "path_traversal", .95, r"(?:\.\.[/\\]){2,}|(?:[/\\]\.\.){2,}(?:[/\\]|$)", desc="repeated ../")
R("trav-dotdot-start", "path_traversal", .85, r"^\s*\.\.[/\\]|^\s*/\.\.(?:[/\\]|$)", desc="value starts with ../")
R("trav-dotdot-secret", "path_traversal", .88, r"\.\.[/\\][\w.\-/\\]*(?:secret|passwd|shadow|config|\.env|id_rsa|credential|backup|\.htaccess|\.git|web\.config|database|\.ssh|\.aws|private|token|\.key|\.pem)", desc="../ to sensitive name")
R("trav-dotdot", "path_traversal", .60, r"(?:^|[/\\=\s\"'])\.\.[/\\]|[/\\]\.\.(?:$|[/\\;?])", desc="../ sequence")
R("trav-dotdot-filter", "path_traversal", .93, r"(?:\.{2,}[/\\]+[/\\.]*){2,}", desc="filter-evading ../ chain (....// or ..././)")
R("trav-overlong-dec", "path_traversal", .85, r"\.\.�{1,4}|�{2,4}\.\.|�{2,4}etc", views="d", desc="decoded overlong UTF-8 slash")
R("trav-dotdot-semicolon", "path_traversal", .80, r"\.\.;[/\\]|%252e%252e|%252f|%255c", views="r", desc="semicolon / double-encoded ../")
R("trav-overlong", "path_traversal", .85, r"%c0%a[ef]|%c0%ae|%e0%80%af|%c1%(?:1c|9c|8s|pc)|%uff0e|%u2216|%u2215", views="r", desc="overlong UTF-8 slash/dot")
R("trav-sensitive", "path_traversal", .88,
  r"(?:^|[/\\=\s\"':])(?:etc[/\\]+(?:\./+)*(?:passwd|shadow|hosts|group|issue|motd|fstab|crontab|sudoers|ssh|mysql|nginx|apache2?|httpd)\b|proc[/\\](?:self|version|cpuinfo|net|[0-9]+)\b|"
  r"windows[/\\](?:win\.ini|system32|system\.ini|repair|panther)|winnt[/\\]|boot\.ini|var[/\\](?:log|www|lib|run|mail)[/\\]|"
  r"root[/\\]\.|home[/\\][\w.-]+[/\\]\.(?:ssh|bash_history|aws)|\.ssh[/\\]|id_rsa|id_dsa|authorized_keys|\.bash_history|\.htpasswd|\.htaccess|"
  r"\.aws[/\\]credentials|wp-config\.php|web\.config|\.git[/\\](?:config|head|index)|\.env(?:\.\w+)?\b|\.dockerenv|c:[/\\]|\\\\[\w.-]+\\[\w$]+)",
  desc="sensitive file path")
R("trav-nullbyte", "path_traversal", .65, r"%00|\\x00|\x00", views="r", desc="null-byte injection")
R("trav-wrapper", "path_traversal", .92, r"\b(?:php|phar|zip|expect|glob|gopher|dict|jar|netdoc|data|compress\.\w+|ogg|rar|ssh2\.\w+)://", desc="dangerous URL wrapper")
R("trav-file-uri", "path_traversal", .85, r"\bfile\s*:/{1,3}", desc="file:// URI")
R("trav-php-filter", "path_traversal", .97, r"php://(?:filter|input|fd|memory|temp|stdin)|convert\.base64-(?:en|de)code|resource\s*=", desc="php:// stream wrapper")

# ------------------------------------------------------------------ OS command injection
R("cmd-sep-strong", "cmd_injection", .90, rf"{_SEP}\s*(?:/(?:usr/)?(?:s?bin|local/bin)/)?{_STRONG}\b(?:\s|$|;|\||&|\)|<|>)", views="d", desc="separator + command")
R("cmd-sep-weak", "cmd_injection", .88, rf"{_SEP}\s*(?:/(?:usr/)?(?:s?bin|local/bin)/)?{_WEAK}(?:\s+[-/~.$`\"'][^\s]*|\s*$|\s*[;|&)`<>])", views="d", desc="separator + command with argument")
R("cmd-sleep", "cmd_injection", .88, rf"{_SEP}\s*(?:sleep|usleep|timeout)\s+\d+", views="d", desc="sleep-based blind injection")
R("cmd-obfuscated", "cmd_injection", .85, r"\bc\\+a\\*t\b[\s\S]{0,6}/e\\*t|/et\\+c/pa\\*ss|/etc/pa\\+ss|pass\\+wd|/\?{3}/\?\?[a-z]\b|/e\?+c/p\?+s|\$'\\x[0-9a-f]{2}", desc="obfuscated command / globbing")
R("cmd-amp-cmd", "cmd_injection", .55, rf"&\s*{_CMD}\s+(?:-{{1,2}}\w|/\w|[\w.]*/|\w+\s*\|)", desc="single & + command")
R("cmd-subst", "cmd_injection", .90, rf"\$\(\s*(?:/[\w/]+/)?{_CMD}\b[^)]*\)|\$\(\s*[\w/ .\-]+\)", desc="$(...) substitution")
R("cmd-backtick", "cmd_injection", .88, rf"`\s*(?:/[\w/]+/)?{_CMD}\b[^`]*`", desc="`cmd` substitution")
R("cmd-ifs", "cmd_injection", .85, r"\$\{ifs\}|\$ifs\b|\{(?:cat|ls),|\$\{[a-z_]+:?[-=+?][^}]*\}.*\b(?:cat|ls|id|sh)\b", desc="$IFS / brace obfuscation")
R("cmd-shell-exec", "cmd_injection", .95,
  r"(?:^|[\s;&|`(])(?:/(?:usr/)?bin/)?(?:ba|z|da|k|c|tc|fi)?sh\s+-[a-z]*[ci]\b|/bin/(?:ba|z|da|k|c|tc)?sh\b|\bcmd(?:\.exe)?\s*/[ck]\b|\bpowershell(?:\.exe)?\s+(?:-|/)|\bpwsh\s+-",
  desc="shell invocation")
R("cmd-netcat", "cmd_injection", .95, r"\bn(?:c|cat|etcat)\s+(?:-[a-z]*\s+)*(?:-[a-z]*e\b|[\d.]+\s+\d{2,5})|/dev/(?:tcp|udp)/|\bmkfifo\b|\bbash\s+-i\b", desc="reverse shell")
R("cmd-download", "cmd_injection", .88, r"\b(?:wget|curl|tftp|certutil|bitsadmin)\b\s+(?:-\S+\s+)*(?:(?:https?|ftp)://|[\w.\-]+\.[a-z]{2,}/|\d{1,3}(?:\.\d{1,3}){3})|\bcurl\s+-[a-z]+", desc="payload download")
R("cmd-sensitive-read", "cmd_injection", .88, r"\b(?:cat|tac|strings|xxd)\s+(?:-\S+\s+)*(?:[/\\~]\S+|\.{1,2}/\S*)", desc="file read command")
R("cmd-whoami", "cmd_injection", .70, r"(?:^|[;|&`\s(])(?:whoami|uname\s+-\w+|ifconfig|ipconfig(?:\s+/all)?|netstat\s+-\w+|systeminfo|tasklist|ls\s+-\w+|id\s*;|pwd\s*[;|])(?:$|[\s;|&)`])", desc="recon command")
R("cmd-win-chain", "cmd_injection", .85, r"(?:&&|\|\|?)\s*(?:dir|type|copy|del|ren|ver|set|echo|net|ping|tasklist|netstat|ipconfig|whoami|systeminfo|cmd|powershell|start|calc|notepad)\b(?:\s|$|&|\|)", desc="Windows command chaining")
R("cmd-ping", "cmd_injection", .85, r"\bping\s+-[nc]\s+\d+|\bping\s+(?:\d{1,3}\.){3}\d{1,3}\s*(?:[;&|]|$)|\bnslookup\s+[\w.\-]+\s*(?:[;&|]|$)", desc="ping/nslookup OOB probe")
R("cmd-redirect", "cmd_injection", .70, r"[>]\s*/(?:tmp|dev|var|etc|usr|home)/\S+|\b2>&1\b|>\s*&\s*\d|\|\s*(?:sh|bash|nc|tee)\b", desc="shell redirection")
R("cmd-env", "cmd_injection", .60, r"\$\{?(?:path|home|user|shell|pwd|ifs)\b\}?\s*(?:[;|]|$)|%(?:comspec|systemroot|windir|path)%", desc="env variable probe")

# ------------------------------------------------------------------ Code injection / RCE
R("rce-php-tag", "rce", .92, r"<\?(?:php|=)|<\?\s", desc="PHP open tag")
R("rce-php-func", "rce", .88,
  r"\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|create_function|call_user_func(?:_array)?|preg_replace|file_put_contents|fwrite|include|require)(?:_once)?\s*\(\s*(?:\$|['\"]|base64_decode|chr|file_get_contents|\$_)",
  desc="PHP dangerous function")
R("rce-php-super", "rce", .85, r"\$_(?:get|post|request|cookie|server|files|env)\s*\[", desc="PHP superglobal")
R("rce-base64", "rce", .75, r"\bbase64_decode\s*\(|\bgzinflate\s*\(|\bstr_rot13\s*\(", desc="payload decode")
R("rce-python", "rce", .90, r"\b(?:os\.system|os\.popen|subprocess\.(?:call|run|popen|check_output)|__import__\s*\(|exec\s*\(\s*['\"]|importlib|pty\.spawn|eval\s*\(\s*compile)", desc="Python exec")
R("rce-python-import", "rce", .85, r"\bimport\s+(?:os|sys|subprocess|socket|pty)\b[;\s]|__(?:subclasses|globals|builtins|mro|bases|class|dict|import)__", desc="Python introspection")
R("rce-node", "rce", .90, r"\brequire\s*\(\s*['\"](?:child_process|fs|net|os|vm)['\"]\s*\)|\bchild_process\b|process\.(?:mainmodule|binding|env)|\bnew\s+function\s*\(", desc="Node exec")
R("rce-java", "rce", .92, r"\b(?:java\.lang\.(?:runtime|processbuilder|class|system)|getruntime\s*\(\s*\)\s*\.exec|processbuilder|scriptengine|javax\.script|class\.forname|java\.io\.file)", desc="Java exec")
R("rce-ruby", "rce", .80, r"\b(?:system|exec|spawn|popen3|instance_eval|class_eval|syscall)\s*\(?\s*['\"%`]|%x\{|\bkernel\.(?:system|exec|open)\b|\bio\.popen\b", desc="Ruby exec")
R("rce-perl", "rce", .75, r"\bperl\s+-e\b|\bopen\s*\(\s*[\w]+\s*,\s*['\"]\s*\|", desc="Perl exec")
R("rce-upload-shell", "rce", .80, r"\.(?:php\d?|phtml|phar|jsp|aspx?|cgi)(?:\.(?:jpe?g|png|gif|txt|pdf|bmp)\b|;\.\w+|%00)|\.(?:jpe?g|png|gif)\.(?:php\d?|phtml|jsp|aspx?)\b", views="r", desc="disguised executable upload")
R("rce-webshell", "rce", .90, r"\b(?:c99|r57|wso|b374k|webshell|china\s*chopper)\b|passthru\(\$_|cmd=(?:id|whoami|ls|dir)\b", desc="web shell")

# ------------------------------------------------------------------ SSRF
_PRIV = (r"(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|0\.0\.0\.0|0x7f[0-9a-f]*|2130706433|017700000001|\[?::1?\]?|\[::ffff:[0-9a-f.:]+\]|"
         r"169\.254\.\d{1,3}\.\d{1,3}|metadata\.google\.internal|metadata\.goog|100\.100\.100\.200|"
         r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
         r"[\w.\-]*\.(?:internal|local|localdomain|intranet|corp|lan)\b|0{1,4}(?:\.0{1,4}){0,3})")
R("ssrf-internal", "ssrf", .92, rf"\b(?:https?|ftp|gopher|dict|ldaps?|sftp|tftp|ws|wss|jar|netdoc)://(?:[^/\s@]*@)?{_PRIV}(?::\d+)?(?:[/?#\s\"']|$)", desc="URL to internal host", skip="header:")
R("ssrf-cloud-meta", "ssrf", .95, r"169\.254\.169\.254|169\.254\.170\.2|/latest/(?:meta-data|user-data|dynamic)|/computemetadata/v1|/metadata/instance|/openstack/latest|/metadata/v1", desc="cloud metadata endpoint", skip="header:")
R("ssrf-ip-obf", "ssrf", .88, r"\b(?:https?|ftp|gopher)://(?:0x[0-9a-f]{1,8}|0\d{1,3}|127\.\d{1,3}|0+\.0+|\d{8,10}|0[0-7]{8,11}|\[[0:]*:?(?:ffff:)?(?:7f[0-9a-f]{2}|0{0,4}):?[0-9a-f]*\]|\[::1?\])(?:\.[0-9a-fx]+){0,3}(?:[:/?#\s]|$)", skip="header:", desc="obfuscated loopback / IP in URL")
R("ssrf-at-trick", "ssrf", .85, r"\bhttps?://[^/\s?#]+@(?:127\.|localhost|169\.254|0\.0\.0\.0|\[::)", desc="userinfo @ host trick", skip="header:")
R("ssrf-gopher", "ssrf", .95, r"\bgopher://|\bdict://|\bldap://[^\s]*\?|\btftp://|\bjar:https?://", desc="exotic scheme", skip="header:")
R("ssrf-redirect-dot", "ssrf", .90, r"\b(?:https?://)?(?:[\w\-]+\.)*(?:nip\.io|xip\.io|sslip\.io|localtest\.me|lvh\.me|burpcollaborator\.net|oastify\.com|interact\.sh|requestbin\.\w+|webhook\.site|ngrok\.(?:io|app)|pipedream\.net|canarytokens\.com|dnslog\.cn|ceye\.io)\b", skip="header:", desc="OOB/rebinding service")

# ------------------------------------------------------------------ XXE
R("xxe-entity", "xxe", .96, r"<!\s*entity\b", desc="ENTITY declaration")
R("xxe-doctype-sys", "xxe", .90, r"<!\s*doctype\s+[\w:\-]+\s*(?:system|public|\[)", desc="DOCTYPE with external subset")
R("xxe-doctype-other", "xxe", .55, r"<!\s*doctype\s+(?!html)", desc="non-HTML DOCTYPE")
R("xxe-system", "xxe", .92, r"\bsystem\s+[\"'](?:file|http|https|ftp|php|expect|jar|netdoc|gopher|data):", desc="SYSTEM identifier")
R("xxe-param", "xxe", .90, r"%\s*\w+\s*;\s*\]|<!\s*element\s+\w+\s+any|<!\s*attlist", desc="parameter entity")
R("xxe-xinclude", "xxe", .90, r"<\s*xi:include\b|xmlns:xi\s*=|<\s*xsl:(?:value-of|include|import|copy-of|template)\b|<\s*xsl:stylesheet", desc="XInclude / XSLT")

# ------------------------------------------------------------------ Template injection
R("ssti-arith", "ssti", .90, r"\{\{\s*[-+(]?\s*\d+\s*[*+/\-%]\s*\d+\s*\)?\s*\}\}|\$\{\s*\d+\s*[*+/\-%]\s*\d+\s*\}|#\{\s*\d+\s*[*+/\-%]\s*\d+\s*\}|<%=?\s*\d+\s*[*+/\-%]\s*\d+\s*%>|\{\{\s*\d+\s*\*\s*['\"]\d+['\"]\s*\}\}|\*\{\s*\d+\s*[*+]\s*\d+\s*\}|@\(\s*\d+\s*[*+]\s*\d+\s*\)", desc="arithmetic probe in template syntax")
R("ssti-jinja-intro", "ssti", .96, r"\{\{[^}]{0,200}?(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|\.constructor|\|\s*attr\s*\(|getattribute|\blipsum\b|\bcycler\b|\bjoiner\b|\bnamespace\b)[^}]{0,200}\}\}", desc="Jinja2/Twig introspection")
R("ssti-obj", "ssti", .88, r"\{\{\s*(?:config|self|request|settings|app|_self|this|env|context)\b[^}]{0,100}\}\}", desc="template object access")
R("ssti-el", "ssti", .92, r"\$\{[^}]{0,200}?(?:t\s*\(\s*java|runtime|getclass|\.class\b|new\s+java|processbuilder|freemarker|#context|#request|\bexec\b|\bsystem\b)[^}]{0,200}\}|\*\{\s*t\s*\(|__\$\{", desc="EL/SpEL/Thymeleaf injection")
R("ssti-erb", "ssti", .85, r"<%=?[^%]{0,150}?(?:system|exec|`|\bio\.popen\b|\bopen\s*\(|runtime|require|eval|\bfile\b)[^%]{0,150}%>", desc="ERB/JSP scriptlet")
R("ssti-block", "ssti", .70, r"\{%-?\s*(?:import|include|extends|set|for|if|debug|load|autoescape|raw|macro|call|filter|with|exec)\b[^%]{0,200}-?%\}", desc="template block tag")
R("ssti-freemarker", "ssti", .92, r"<#assign\b|<#include\b|freemarker\.template\.utility\.execute|\"freemarker\.template|\.getclass\s*\(\s*\)\s*\.forname|\$\{\s*\"[^\"]*\"\s*\?\s*(?:eval|new)", desc="FreeMarker")
R("ssti-velocity", "ssti", .85, r"#set\s*\(\s*\$\w+\s*=|#foreach\s*\(|\$class\.inspect|\$\w+\.getclass\(\)|#parse\s*\(", desc="Velocity")
R("ssti-ognl", "ssti", .93, r"%\{\s*[^}]{0,200}\}|#_memberaccess|#context\s*\[|ognlutil|\(#\w+\s*=|@java\.lang\.", desc="OGNL")

# ------------------------------------------------------------------ Deserialization
R("deser-php", "deserialization", .88, r"\b[oacsi]:\d+:(?:\"[^\"]{1,100}\":\d+:)?\{|\bs:\d+:\"[^\"]*\";|unserialize\s*\(", desc="PHP serialized object")
R("deser-java-b64", "deserialization", .96, r"\brO0AB[A-Za-z0-9+/=]{4,}|\bH4sIA[A-Za-z0-9+/=]{20,}|\baced0005\b", views="r", flags=0, desc="Java serialized magic")
R("deser-java-gadget", "deserialization", .94,
  r"\b(?:ysoserial|commons-collections|org\.apache\.commons\.(?:collections|beanutils)|java\.io\.objectinputstream|javax\.naming\.(?:initialcontext|ldap)|com\.sun\.(?:rowset|org\.apache\.xalan)|org\.springframework\.(?:beans|context)|java\.rmi|chainedtransformer|invokertransformer|templatesimpl|annotationinvocationhandler|badattributevalueexpexception)\b",
  desc="Java gadget class")
R("deser-python", "deserialization", .93, r"!!python/(?:object|name|module)|\bcposix\b|\bc__builtin__\b|__reduce__|\bpickle\.loads?\b|\bcpickle\b|\byaml\.(?:unsafe_)?load\b|\bmarshal\.loads\b", desc="Python pickle/YAML")
R("deser-dotnet", "deserialization", .92, r"\"?\$type\"?\s*:\s*\"(?:system|microsoft|windows)\.|\bobjectdataprovider\b|\bbinaryformatter\b|\btypeconfusedelegate\b|\blosformatter\b|\bsoapformatter\b|\bnetdatacontractserializer\b|__viewstate\s*=\s*/w", desc=".NET gadget")
R("deser-ruby", "deserialization", .90, r"\bmarshal\.load\b|--- !ruby/object|!ruby/(?:hash|object|struct)", desc="Ruby unsafe load")
R("deser-pickle", "deserialization", .92, r"\bc(?:os|posix|nt|subprocess|__builtin__|builtins)\s+(?:system|popen|eval|exec|call)\b|\(S'[^']*'\s*\n?\s*tR\.|\bcommands\s+getoutput", desc="pickle opcode payload")

# ------------------------------------------------------------------ NoSQL
R("nosql-operator", "nosql", .88, r"(?:^|[\[{,\s\"'.])\$(?:ne|gt|gte|lt|lte|in|nin|regex|where|exists|or|and|not|nor|expr|elemmatch|all|size|type|mod|text|function|accumulator|jsonschema)\b", desc="MongoDB operator")
R("nosql-where", "nosql", .95, r"\$where\b|\bthis\.\w+\s*(?:==|!=)|;\s*return\s+(?:true|1)\b|\bsleep\s*\(\s*\d+\s*\)\s*;?|\bdb\.\w+\.(?:find|insert|update|remove|drop)\s*\(", desc="MongoDB JS injection")
R("nosql-bool", "nosql", .90, r"['\"]\s*\|\|\s*['\"]?1['\"]?\s*==?\s*['\"]?1|['\"]\s*;\s*return\s", desc="JS boolean injection")
R("nosql-array", "nosql", .80, r"\[\s*\$\w+\s*\]\s*=?", desc="operator in parameter key")

# ------------------------------------------------------------------ LDAP / XPath
R("ldap-filter", "ldap_xpath", .88, r"[()]\s*[|&!]\s*\(\s*[\w\-]+\s*[=~<>]|\*\s*\)\s*\(\s*[|&!]?\s*[\w\-]+\s*=|\)\s*\(\s*(?:uid|cn|objectclass|mail|sn|userpassword)\s*=\s*\*|\)\s*\(\s*[|&!]\s*\)|\(\s*[|&!]\s*\(?\s*[\w\-]+\s*=\s*\*?[^)]*\)", desc="LDAP filter injection")
R("ldap-null", "ldap_xpath", .65, r"\*\)+\s*(?:%00|\x00|$)|\*\)\)", desc="LDAP filter termination")
R("ldap-wild", "ldap_xpath", .75, r"\(\s*(?:uid|cn|objectclass|userpassword|mail|sn)\s*=\s*\*\s*\)", desc="LDAP wildcard filter")
R("xpath-union", "ldap_xpath", .90, r"\]\s*\|\s*//|\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?\s*or\b|/\*\s*\[|\bcount\s*\(\s*/|\bname\s*\(\s*\)\s*=|\bstring-length\s*\(|\bsubstring\s*\(\s*(?:name|//)|\bcontains\s*\(\s*(?:name|//|\.)\s*,|\btext\s*\(\s*\)\s*=", desc="XPath injection")

# ------------------------------------------------------------------ CRLF
R("crlf-header", "crlf", .96, r"[\r\n]\s*(?:set-cookie|location|content-(?:type|length|disposition)|transfer-encoding|refresh|host|x-forwarded-\w+|access-control-[\w-]+|www-authenticate|cookie|authorization|connection)\s*:", views="d", desc="injected header")
R("crlf-status", "crlf", .96, r"[\r\n]\s*http/1\.[01]\s+\d{3}", views="d", desc="injected response status")
R("crlf-double", "crlf", .65, r"%0d%0a|%0a%0d|%e5%98%8a%e5%98%8d|\r\n\r\n", views="r", desc="encoded CRLF")
R("crlf-split-html", "crlf", .92, r"[\r\n]\s*\r?\n\s*<\s*(?:html|script|svg|img|body)\b|\r\n\r\n\s*<", views="d", desc="response splitting")

# ------------------------------------------------------------------ SSI
R("ssi-directive", "ssi", .96, r"<!--\s*#\s*(?:include|exec|echo|config|set|printenv|flastmod|fsize|if|elif|else|endif)\b", desc="SSI directive")
R("ssi-esi", "ssi", .90, r"<\s*esi:(?:include|inline|vars|assign)\b", desc="ESI tag")

# ------------------------------------------------------------------ Java / framework exploits
R("jndi", "java_exploit", .98, r"\$\{\s*jndi\s*:|jndi\s*:\s*(?:ldaps?|rmi|dns|iiop|http|https|nis|corba|nds)\b", desc="Log4Shell JNDI")
R("log4j-obf", "java_exploit", .92, r"\$\{\s*(?:lower|upper|env|sys|java|date|ctx|main|bundle|k8s|docker|log4j|base64|spring|web|jvmrunargs)\s*:[^}]*\}|\$\{\s*:+-[^}]*\}|\$\{[^}]{0,60}\$\{[^}]*\}|\$\{[a-z]{0,10}:-j\}", desc="Log4j lookup obfuscation")
R("spring4shell", "java_exploit", .97, r"class\s*\.\s*(?:module\s*\.\s*)?classloader|\bclass\[['\"]?classloader|spring\.cloud\.function\.routing-expression|spring\.datasource", desc="Spring class loader")
R("shellshock", "java_exploit", .98, r"\(\)\s*\{\s*[^}]{0,50}\}\s*;|\(\)\s*\{\s*:\s*;\s*\}", desc="Shellshock")
R("struts-ognl", "java_exploit", .93, r"\(#\w+\s*=|\bognl\b|#_memberaccess|@java\.lang\.runtime|\$\{\(#|%\{\(#", desc="Struts OGNL")
R("weblogic-tomcat", "java_exploit", .85, r"/(?:_async|wls-wsat|bea_wls_deployment_internal|console/css/%252e)\b|/(?:jmx-console|invoker/jmxinvokerservlet|manager/html|axis2-admin|solr/admin/cores)\b|\bwebdav\b.*\bpropfind\b", desc="known vulnerable endpoints")

# ------------------------------------------------------------------ Prototype pollution
R("proto-pollution", "proto_pollution", .90, r"__proto__|\bconstructor\s*[\[.]\s*[\"']?prototype|\"constructor\"\s*:\s*\{\s*\"prototype\"", desc="__proto__ / constructor.prototype")

# ------------------------------------------------------------------ Scanners (user-agent / headers)
R("scanner-ua", "scanner", .92,
  r"\b(?:sqlmap|nikto|nmap(?:\s+scripting)?|nessus|acunetix|netsparker|burpsuite|burp\s*suite|w3af|dirbuster|dirb|gobuster|ffuf|wfuzz|hydra|masscan|havij|arachni|openvas|whatweb|wpscan|nuclei|metasploit|jaeles|skipfish|appscan|webinspect|zgrab|zmeu|morfeus|paros|grabber|vega|commix|xsstrike|dalfox|feroxbuster|nessus|qualys|rapid7|nexpose|brutus|python-requests/2\.\d+\.\d+ sqlmap)\b",
  scope="header:user-agent", desc="known attack tool")
R("scanner-header", "scanner", .90, r"\b(?:acunetix|sqlmap|nikto|burp|netsparker|appscan|nessus)\b", scope="header:x-", desc="scanner marker header")

# ------------------------------------------------------------------ Overflow / format string
R("overflow-repeat", "overflow", .70, r"(.)\1{255,}", views="d", flags=re.S, desc="very long repeated sequence")
R("overflow-nop", "overflow", .85, r"(?:\\x90|%90|\x90){12,}|(?:\\x41|%41){40,}", views="dr", desc="NOP sled / padding")
R("overflow-fmt", "overflow", .85, r"(?:%[0-9]*\$?[snxp]){4,}|%n%n|%\d+\$n", views="d", desc="format string")
R("overflow-fmt-raw", "overflow", .85, r"(?:%(?:25)?[0-9]{0,2}[xsnp][^%]{0,3}){4,}", views="r", desc="encoded format string")
R("overflow-shellcode", "overflow", .85, r"(?:\\x[0-9a-f]{2}){16,}", views="r", desc="shellcode bytes")

# ------------------------------------------------------------------ Recon / info disclosure
R("recon-sensitive", "recon", .92,
  r"(?:^|/)(?:phpinfo(?:\.php)?|info\.php|\.git(?:/|$)|\.svn/|\.hg/|\.env(?:\.\w+)?$|\.ds_store|web-inf/|meta-inf/|"
  r"actuator/(?:env|heapdump|threaddump|beans|mappings|configprops|loggers|httptrace)|debug/pprof|elmah\.axd|trace\.axd|"
  r"backup\.(?:sql|zip|tar|tgz|gz|bak)|dump\.sql|database\.(?:sql|yml)|config\.(?:bak|old|inc|json\.bak)|composer\.(?:json|lock)|package\.json|\.npmrc|credentials?\.(?:json|xml|txt)|"
  r"cgi-bin/(?:test-cgi|printenv|php))",
  scope="path", desc="sensitive file / config probe")
R("recon-admin", "recon", .80, r"(?:^|/)(?:phpmyadmin|pma|adminer(?:\.php)?|server-status|server-info|wp-admin|wp-login\.php|xmlrpc\.php|manager/html|jenkins|solr|jolokia|hudson|console)(?:/|$|\?)", scope="path", desc="admin panel / server-status probe")


# ------------------------------------------------------------------ strong precision filter (used by engine to count rule families)
RULES: tuple[Rule, ...] = tuple(_RULES)

_SUSPECT = re.compile(
    r"[<>'\"`|$\\{}\[\]%^\r\n\x00-\x08�]|;\s*\w|&&|\.\.|://|\(\)|"
    r"\b(?:union|select|insert|update|delete|drop|alter|truncate|exec|execute|sleep|benchmark|waitfor|javascript|vbscript|"
    r"whoami|passwd|shadow|onerror|onload|jndi|ognl|ysoserial|sqlmap|nikto|acunetix|netsparker|localhost|metadata|"
    r"etc/|proc/|win\.ini|boot\.ini|\.ssh|\.env|\.git|phpinfo|wget|curl|base64|eval|system|cmd|powershell)\b|"
    r"\b(?:or|and)\b[^=<>]{0,40}[=<>]|\bon[a-z]{3,20}\s*=|ro0ab|aced0005|\b0x[0-9a-f]{10,}|"
    r"etc/|proc/|\)\s*\(|\*\)|@\(|\bclass\.|\bcos\b|__proto__|\bconstructor\b|\bsleep\b|\bset-cookie|\bhttp/1\.",
    re.I)
# headers get a stricter pre-filter: user agents / cookies are full of ';' '(' '/' '=' in normal use
_SUSPECT_HDR = re.compile(r"[<>'\"`|$\\{}\[\]%\r\n\x00-\x08]|\.\.|://|\(\)\s*\{|\bjndi\b|union\s+select|\bor\b\s+\d+\s*=|\bclass\.(?:module|classloader)", re.I)


@dataclass
class Match:
    rule: str
    category: str
    weight: float
    location: str
    snippet: str
    desc: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "category": self.category, "weight": self.weight,
                "location": self.location, "snippet": self.snippet, "desc": self.desc}


@dataclass
class RuleResult:
    score: float
    matches: list[Match]
    category_scores: dict[str, float]
    layers: int
    top_category: str | None


def _noisy_or(ws) -> float:
    p = 1.0
    for w in ws:
        p *= (1.0 - w)
    return 1.0 - p


def evaluate_value(location: str, raw: str, seen: set, out: list[Match]) -> int:
    """Run all rules over one field value. Returns number of decoding layers removed."""
    if not raw or len(raw) < 2:
        return 0
    decoded, layers = decode_layers(raw)
    pre = _SUSPECT_HDR if location.startswith("header:") else _SUSPECT
    scoped_only = False      # value looks harmless: still run rules that are bound to this location (path probes, scanner UA)
    if len(decoded) < 300 and not pre.search(raw) and not pre.search(decoded):
        if location != "header:user-agent" and location != "path":
            return layers
        scoped_only = True
    low = decoded.lower()
    views = {
        "d": low,
        "c": canonical(decoded),
        "n": re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", "", low, flags=re.S)).strip(),
        "r": raw,
    }
    for rule in _RULES:
        if rule.id in seen:
            continue
        if rule.scope and not location.startswith(rule.scope):
            continue
        if rule.skip and location.startswith(rule.skip):
            continue
        if scoped_only and not rule.scope:
            continue
        tried: set[str] = set()
        for v in rule.views:
            text = views[v]
            if text in tried:
                continue
            tried.add(text)
            m = rule.pattern.search(text)
            if m:
                seen.add(rule.id)
                out.append(Match(rule.id, rule.category, rule.weight, location, m.group(0)[:80], rule.desc))
                break
    return layers


def run_rules(req: Request) -> RuleResult:
    matches: list[Match] = []
    seen: set = set()
    max_layers = 0
    if req.method not in {"GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS"}:
        matches.append(Match("proto-method", "protocol", 0.75, "method", req.method[:20], "unexpected HTTP method"))
    if len(req.query) > 8192 or len(req.path) > 2048:
        matches.append(Match("proto-length", "overflow", 0.6, "url", f"len={len(req.query) + len(req.path)}", "oversized URL"))
    for loc, val in extract_fields(req):
        max_layers = max(max_layers, evaluate_value(loc, val, seen, matches))
    # evasion by repeated encoding is itself suspicious
    if max_layers >= 3:
        matches.append(Match("evasion-layers", "protocol", 0.55, "any", f"{max_layers} layers", "multi-layer encoding"))
    cat: dict[str, list[float]] = {}
    for m in matches:
        cat.setdefault(m.category, []).append(m.weight)
    cat_scores = {c: _noisy_or(ws) for c, ws in cat.items()}
    score = min(0.999, _noisy_or(m.weight for m in matches)) if matches else 0.0
    top = max(cat_scores, key=cat_scores.get) if cat_scores else None
    matches.sort(key=lambda m: -m.weight)
    return RuleResult(score, matches, cat_scores, max_layers, top)
