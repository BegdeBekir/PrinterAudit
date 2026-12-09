"""PrinterAudit — network printers and print servers: the raw / PJL port (9100: model, status, PJL password and
locks, file system reachable over PJL), IPP (631: model, firmware, location, queues, job names and owners anyone can
list, CUPS web administration, CUPS CVEs) and LPD (515: queue state listing jobs). Only INFO / FSDIRLIST / Get-*
queries: nothing is printed, changed, uploaded or downloaded."""
from __future__ import annotations

import functools
import http.client
import re
import socket
import ssl
import threading
import struct

from . import __version__
from . import _core as core
from . import _eol as eol

UEL = b"\x1b%-12345X"
IPP_PORTS = (631,)
LPD_PORTS = (515,)
IPP_PATHS = ("/ipp/print", "/ipp", "/printer", "/ipp/printer", "/")
LPD_QUEUES = ("lp", "raw", "PASSTHRU", "AUTO", "queue", "text")
CONNECT_TIMEOUT = [2.0]


def connect(host: str, port: int, timeout: float):
    s = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
    s.settimeout(timeout)
    return s


# -- PJL -----------------------------------------------------------------------
def pjl_query(host: str, port: int, cmd: str, timeout: float) -> bytes | None:
    """One PJL command on its own connection; the reply runs to a form feed. None when the port is closed."""
    try:
        s = connect(host, port, timeout)
    except OSError:
        return None
    data = b""
    try:
        s.sendall(UEL + b"@PJL " + cmd.encode() + b"\r\n" + UEL)
        while b"\x0c" not in data and len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    finally:
        s.close()
    return data


def pjl_body(reply: bytes, cmd: str) -> str:
    """The text after the echoed '@PJL <cmd>' line, without the form feed."""
    txt = reply.replace(UEL, b"").decode("latin-1").replace("\x0c", "")
    m = re.search(r"@PJL\s+" + re.escape(cmd.split()[0]) + r"[^\r\n]*\r?\n", txt, re.I)
    return (txt[m.end():] if m else "").strip()


def pjl_variables(body: str) -> dict:
    out = {}
    for line in body.splitlines():
        m = re.match(r"^([A-Z][A-Z0-9_]*)=(\S+)", line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


def pjl_dirlist(body: str) -> list[str]:
    out = []
    for line in body.splitlines():
        m = re.match(r"^(.+?)\s+TYPE=(DIR|FILE)(?:\s+SIZE=(\d+))?", line.strip())
        if m and m.group(1) not in (".", ".."):
            out.append(m.group(1) + ("/" if m.group(2) == "DIR" else " (%s B)" % (m.group(3) or "?")))
    return out


EWS = [  # vendor, page regex, firmware page, firmware regex
    ("HP", r"HP (?:LaserJet|Color LaserJet|PageWide|OfficeJet|DesignJet)|/hp/device/", "/hp/device/DeviceInformation/View",
     r"Firmware Datecode[^0-9]{0,200}?(\d{8})"),
    ("Xerox", r"CentreWare|Xerox", "/properties/description.dhtml", r"(?:System Software|Firmware)[^0-9]{0,120}?(\d+(?:\.\d+){2,})"),
    ("Ricoh", r"Web Image Monitor|RICOH", "/web/guest/en/websys/status/configuration.cgi", r"(?:System|Firmware)[^0-9]{0,120}?(\d+\.\d+(?:\.\d+)*)"),
    ("Canon", r"Remote UI|Canon", "", ""),
    ("Kyocera", r"Command Center|KYOCERA", "", ""),
    ("Brother", r"Brother", "/general/information.html", r"(?:Main Firmware Version|Firmware Version)[^0-9A-Z]{0,120}?([0-9A-Z.]{2,12})"),
    ("Lexmark", r"Lexmark", "/webglue/rawcontent?timedRefresh=1&c=Status&lang=en", r"(?:Firmware|Base)[^0-9A-Z]{0,60}?([A-Z]{2,}\.[0-9A-Z.]+)"),
    ("Epson", r"EPSON|Epson", "", ""),
    ("Konica Minolta", r"PageScope|KONICA MINOLTA", "", ""),
    ("Sharp", r"SHARP|Sharp", "", ""),
]
EWS_AGE_DAYS = 3 * 365


def ews_info(host: str, timeout: float) -> dict:
    """Vendor / model / firmware from the printer's embedded web server (80, then 443)."""
    for port, tls in ((80, False), (443, True)):
        _TLS.on = tls
        try:
            page = http_get(host, port, "/", timeout)
            if not page or page[0] >= 500:
                continue
            body = page[1]
            title = re.search(r"<title>([^<]{1,120})</title>", body, re.I)
            for vendor, rx, fw_path, fw_rx in EWS:
                if not re.search(rx, body):
                    continue
                out = {"vendor": vendor, "port": port, "title": title.group(1).strip() if title else "", "firmware": ""}
                if fw_path:
                    fp = http_get(host, port, fw_path, timeout)
                    m = re.search(fw_rx, fp[1], re.S) if fp and fp[0] == 200 else None
                    if m:
                        out["firmware"] = m.group(1)
                return out
        finally:
            _TLS.on = False
    return {}


def hp_datecode_age(code: str, today=None) -> int | None:
    import datetime
    try:
        d = datetime.date(int(code[:4]), int(code[4:6]), int(code[6:8]))
    except (ValueError, IndexError):
        return None
    return ((today or datetime.date.today()) - d).days


def audit_pjl(t: core.Target, args):
    res = _audit_pjl(t, args)
    if not res or getattr(args, "no_ews", False) or not res[0][0]["model"]:
        return res
    row, F = res[0][0], res[1]
    e = ews_info(t.host, args.timeout)
    if e:
        row["firmware"] = row["firmware"] or e["firmware"]
        row["detail"] = ", ".join(x for x in (row["detail"], "web %s:%d (%s)" % (e["vendor"], e["port"], e["title"] or "-")) if x)
        age = hp_datecode_age(e["firmware"]) if e["vendor"] == "HP" and e["firmware"] else None
        if age is not None and age > EWS_AGE_DAYS:
            F.append(core.Finding(t.host, t.port, "printer-old-firmware", "Printer firmware is %d years old" % (age // 365), "low",
                                  "%s (%s) runs firmware datecode %s, %d days old. HP publishes security fixes for FutureSmart and "
                                  "LaserJet firmware several times a year (e.g. CVE-2023-1707, CVE-2023-1329, CVE-2024-0794); a printer "
                                  "this far behind misses all of them." % (t.host, row["model"], e["firmware"], age),
                                  {"firmware": e["firmware"], "vendor": e["vendor"], "web_port": e["port"]},
                                  "Install the current firmware from HP for this model; enable automatic firmware updates."))
    return res


def _audit_pjl(t: core.Target, args):
    host, port = t.host, t.port
    first = pjl_query(host, port, "INFO ID", args.timeout)
    if first is None:
        return None
    if re.match(rb"HTTP/\d", first) or first.startswith(b"\x15\x03"):
        core.debug("%s:%d answers HTTP / TLS, not a print port" % (host, port))
        return None
    model = pjl_body(first, "INFO ID").strip('"\r\n ') if b"@PJL" in first else ""
    row = {"host": host, "port": port, "service": "raw / PJL" if model else "raw", "model": model, "firmware": "", "detail": ""}
    F: list[core.Finding] = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    if not model:
        if not first and port in (9100, 9101, 9102, 9103):
            row["detail"] = "accepts connections, no PJL reply"
            add("printer-raw-port", "info", "Raw print port open (no PJL reply)", "%s:%d accepts connections on a raw printing port "
                "but did not answer PJL INFO ID; it may print whatever is sent to it." % (host, port), {},
                "Restrict the raw port to print servers.")
            return [row], F
        return None
    status = pjl_variables(pjl_body(pjl_query(host, port, "INFO STATUS", args.timeout) or b"", "INFO STATUS"))
    variables = pjl_variables(pjl_body(pjl_query(host, port, "INFO VARIABLES", args.timeout) or b"", "INFO VARIABLES"))
    files: list[str] = []
    fs_body = ""
    if not args.no_filesystem:
        fs_body = pjl_body(pjl_query(host, port, "INFO FILESYS", args.timeout) or b"", "INFO FILESYS")
        for vol in ("0:", "1:"):
            if vol == "1:" and "1:" not in fs_body:
                continue
            body = pjl_body(pjl_query(host, port, 'FSDIRLIST NAME="%s\\" ENTRY=1 COUNT=64' % vol, args.timeout) or b"", "FSDIRLIST")
            files += [vol + "\\" + f for f in pjl_dirlist(body)]
    display = status.get("DISPLAY", "").strip('"')
    bits = []
    if display:
        bits.append("status '%s'" % display)
    lock = {k: variables[k] for k in ("PASSWORD", "CPLOCK", "DISKLOCK") if k in variables}
    if lock:
        bits.append(" ".join("%s=%s" % kv for kv in lock.items()))
    if files:
        bits.append("%d file system entries" % len(files))
    row["detail"] = ", ".join(bits)
    add("printer-pjl-open", "medium", "Unauthenticated raw / PJL printing port", "%s:%d (%s) takes print jobs and PJL commands from "
        "anyone: print, read status and settings, change settings (PJL SET / DEFAULT), and on many models reach stored jobs, the file "
        "system or a factory reset. It is also the classic way to make a printer send its stored LDAP / SMB / SMTP credentials to "
        "an attacker (pass-back)." % (host, port, model), {"model": model, "status": status},
        "Allow 9100 only from the print servers (printer ACL / firewall); set a PJL password; turn off unused protocols.")
    if variables.get("PASSWORD", "").upper() == "DISABLED" or variables.get("DISKLOCK", "").upper() == "OFF":
        add("printer-pjl-no-password", "low", "PJL password / disk lock not set", "%s:%d reports %s: PJL settings and the disk "
            "are not protected by a PJL password." % (host, port, ", ".join("%s=%s" % kv for kv in lock.items())), lock,
            "Set a PJL password and enable DISKLOCK / CPLOCK.")
    if files:
        add("printer-pjl-filesystem", "high", "Printer file system readable over PJL", "%s:%d lists its file system to an "
            "unauthenticated PJL FSDIRLIST (%s%s). The same interface (FSUPLOAD / FSDOWNLOAD) reads and writes files: stored and "
            "retained jobs, address books, configuration, sometimes credentials." % (host, port, ", ".join(files[:8]),
                                                                                    ", ..." if len(files) > 8 else ""),
            {"entries": files[:100], "filesys": fs_body[:500]},
            "Restrict 9100; set a PJL password / disk lock or disable PJL file system access (vendor setting).")
    return [row], F


# -- IPP -----------------------------------------------------------------------
TEXT_TAGS = set(range(0x41, 0x4A))
INT_TAGS = (0x21, 0x23)


def ipp_attr(tag: int, name: str, value) -> bytes:
    v = value.encode() if isinstance(value, str) else value
    return bytes([tag]) + struct.pack(">H", len(name)) + name.encode() + struct.pack(">H", len(v)) + v


def ipp_request(op: int, uri: str, extra: bytes = b"", rid: int = 1) -> bytes:
    return (struct.pack(">BBHI", 1, 1, op, rid) + b"\x01" + ipp_attr(0x47, "attributes-charset", "utf-8")
            + ipp_attr(0x48, "attributes-natural-language", "en") + ipp_attr(0x45, "printer-uri", uri)
            + ipp_attr(0x42, "requesting-user-name", "printeraudit") + extra + b"\x03")


def requested(*names: str) -> bytes:
    out = ipp_attr(0x44, "requested-attributes", names[0])
    for n in names[1:]:
        out += ipp_attr(0x44, "", n)
    return out


def parse_ipp(data: bytes):
    """-> (status, [(group tag, {name: [values]})])."""
    if len(data) < 8:
        return None
    status = struct.unpack(">H", data[2:4])[0]
    groups, cur, name, i = [], None, None, 8
    while i < len(data):
        tag = data[i]
        i += 1
        if tag == 0x03:
            break
        if tag < 0x10:
            cur = {}
            groups.append((tag, cur))
            continue
        if i + 2 > len(data):
            break
        nl = struct.unpack(">H", data[i:i + 2])[0]
        n = data[i + 2:i + 2 + nl]
        i += 2 + nl
        vl = struct.unpack(">H", data[i:i + 2])[0]
        v = data[i + 2:i + 2 + vl]
        i += 2 + vl
        if cur is None:
            cur = {}
            groups.append((0, cur))
        if nl:
            name = n.decode("utf-8", "replace")
        if name is None or tag in (0x34, 0x37, 0x4A):
            continue
        if tag in INT_TAGS and len(v) == 4:
            val = struct.unpack(">i", v)[0]
        elif tag == 0x22 and len(v) == 1:
            val = bool(v[0])
        elif tag in TEXT_TAGS:
            val = v.decode("utf-8", "replace")
        else:
            val = v.hex()
        cur.setdefault(name, []).append(val)
    return status, groups


_TLS = threading.local()                     # IPPS: set per worker thread by audit_ipp


def http_conn(host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    """Plain HTTP, or TLS without certificate checks when this thread audits IPPS."""
    sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
    sock.settimeout(timeout)
    if getattr(_TLS, "on", False):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        sock = ctx.wrap_socket(sock)
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    c.sock = sock
    return c


def ipp_post(host: str, port: int, path: str, body: bytes, timeout: float):
    """-> (http status, Server header, parsed IPP or None); None when nothing answers."""
    try:
        c = http_conn(host, port, timeout)
        c.request("POST", path, body, {"Content-Type": "application/ipp", "Connection": "close"})
        r = c.getresponse()
        data = r.read(1 << 20)
        c.close()
    except (OSError, http.client.HTTPException):
        return None
    parsed = parse_ipp(data) if r.status == 200 and "ipp" in (r.getheader("Content-Type") or "") else None
    return r.status, r.getheader("Server") or "", parsed


def http_get(host: str, port: int, path: str, timeout: float):
    try:
        c = http_conn(host, port, timeout)
        c.request("GET", path, headers={"Connection": "close"})
        r = c.getresponse()
        body = r.read(65536).decode("utf-8", "replace")
        c.close()
        return r.status, body
    except (OSError, http.client.HTTPException):
        return None


def first(attrs: dict, name: str, default=""):
    v = attrs.get(name)
    return v[0] if v else default


def merged(groups, tag: int) -> dict:
    out: dict = {}
    for t, g in groups:
        if t == tag:
            for k, v in g.items():
                out.setdefault(k, []).extend(v)
    return out


def ipp_jobs(host: str, port: int, path: str, uri: str, timeout: float) -> list[dict]:
    jobs, seen = [], set()
    for which in ("not-completed", "completed"):
        r = ipp_post(host, port, path, ipp_request(0x000A, uri, ipp_attr(0x44, "which-jobs", which)
                                                    + requested("job-id", "job-name", "job-originating-user-name")), timeout)
        if not r or not r[2] or r[2][0] >= 0x0400:
            continue
        for t, g in r[2][1]:
            if t == 0x02:
                name, user = first(g, "job-name"), first(g, "job-originating-user-name")
                key = (first(g, "job-id"), name, user)
                if (name or user) and key not in seen:
                    seen.add(key)
                    jobs.append({"id": first(g, "job-id"), "name": name, "user": user, "state": which})
    return jobs


def audit_ipp(t: core.Target, args):
    """IPP over plain HTTP first; IPPS (IPP over TLS) when the plain attempt finds nothing."""
    for tls in (False, True):
        _TLS.on = tls
        try:
            res = _audit_ipp(t, args)
        except ssl.SSLError:
            res = None
        finally:
            _TLS.on = False
        if res:
            if tls:
                for r in res[0]:
                    r["service"] = r["service"].replace("IPP", "IPPS", 1)
                for f in res[1]:
                    if f.check == "printer-ipp-open":            # TLS is there: only the missing authentication remains
                        f.title = "IPPS without authentication"
            return res
    return None


def _audit_ipp(t: core.Target, args):
    host, port = t.host, t.port
    hostname = "[%s]" % host if ":" in host else host
    found = None
    server = ""
    auth_required = []
    for path in IPP_PATHS:
        uri = "%s://%s:%d%s" % ("ipps" if getattr(_TLS, "on", False) else "ipp", hostname, port, path)
        r = ipp_post(host, port, path, ipp_request(0x000B, uri, requested("all")), args.timeout)
        if r is None:
            if path == IPP_PATHS[0]:
                return None
            continue
        server = server or r[1]
        if r[0] == 401:
            auth_required.append(path)
        if r[2] and r[2][0] < 0x0400:
            found = (path, uri, merged(r[2][1], 0x04))
            break
    cups = None
    m = re.search(r"CUPS/(\d+(?:\.\d+)*)", server)
    if m:
        cups = m.group(1)
    queues = []
    if cups:
        r = ipp_post(host, port, "/", ipp_request(0x4002, "ipp://%s:%d/" % (hostname, port),
                                                  requested("printer-name", "printer-uri-supported", "printer-make-and-model")), args.timeout)
        if r and r[2] and r[2][0] < 0x0400:
            for tg, g in r[2][1]:
                if tg == 0x04 and first(g, "printer-name"):
                    queues.append({"name": first(g, "printer-name"), "model": first(g, "printer-make-and-model")})
    if not found and not cups and not auth_required:
        return None
    F: list[core.Finding] = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    attrs = found[2] if found else {}
    model = first(attrs, "printer-make-and-model") or (queues[0]["model"] if queues else "")
    firmware = first(attrs, "printer-firmware-string-version")
    location, info = first(attrs, "printer-location"), first(attrs, "printer-info")
    security = attrs.get("uri-security-supported", [])
    authn = attrs.get("uri-authentication-supported", [])
    row = {"host": host, "port": port, "service": ("IPP (CUPS %s)" % cups) if cups else "IPP", "model": model, "firmware": firmware,
           "detail": ", ".join(x for x in (("location '%s'" % location) if location else "",
                                           ("queues: " + ", ".join(q["name"] for q in queues[:6])) if queues else "") if x)}
    if found or queues:
        targets = [(found[0], found[1])] if found else []
        for q in queues[:10]:
            p = "/printers/" + q["name"]
            targets.append((p, "ipp://%s:%d%s" % (hostname, port, p)))
        jobs = []
        for path, uri in targets:
            for j in ipp_jobs(host, port, path, uri, args.timeout):
                j["queue"] = path
                jobs.append(j)
        if jobs:
            row["detail"] = ", ".join(x for x in (row["detail"], "%d jobs listed" % len(jobs)) if x)
            add("printer-job-disclosure", "medium", "Print job names and owners readable", "%s:%d lists print jobs to an "
                "unauthenticated Get-Jobs: %s. Document titles and user names leak (salaries, contracts, HR letters) and "
                "show who prints what." % (host, port, "; ".join("'%s' (%s)" % (j["name"], j["user"]) for j in jobs[:6])),
                {"jobs": jobs[:50]}, "CUPS: JobPrivateAccess default / JobPrivateValues default (the default); embedded "
                "printers: require authentication for IPP job operations or turn job history off.")
        if (not security or all(s == "none" for s in security)) and (not authn or all(a == "none" for a in authn)):
            add("printer-ipp-open", "low", "IPP without TLS or authentication", "%s:%d accepts IPP from anyone, in clear text "
                "(uri-security-supported: %s, uri-authentication-supported: %s): any host can print and the content of print jobs "
                "crosses the network unencrypted.%s" % (host, port, ", ".join(security) or "-", ", ".join(authn) or "-",
                                                         (" Model %s%s." % (model, (", firmware " + firmware) if firmware else "")) if model else ""),
                {k: attrs.get(k) for k in ("printer-make-and-model", "printer-firmware-string-version", "printer-location",
                                            "printer-info", "printer-uri-supported", "printer-device-id") if k in attrs},
                "Offer IPPS (IPP over TLS) only and require authentication; restrict 631 to clients and print servers.")
    if cups:
        g = http_get(host, port, "/admin", args.timeout)
        if g and g[0] == 200 and re.search(r"administration", g[1], re.I):
            add("printer-cups-admin", "medium", "CUPS web administration reachable remotely", "%s:%d serves /admin to this host "
                "(HTTP 200): remote administration is enabled. Changes still ask for a CUPS administrator account (lpadmin / "
                "SystemGroup), which this tool does not try." % (host, port), {"status": 200},
                "cupsctl --no-remote-admin (or <Location /admin> Order allow,deny / Allow localhost).")
        a = eol.assess("CUPS", cups, banner=server)
        if a:
            for v in a.vulns:
                sev = v.severity if not v.note else {"critical": "high", "high": "medium", "medium": "low"}.get(v.severity, v.severity)
                add("printer-" + v.cve.lower(), sev, "CUPS %s: %s (%s)" % (cups, v.title, v.cve), "%s:%d reports %s.%s%s" % (
                    host, port, server, " Condition (not verified remotely, severity lowered one level): " + v.note + "." if v.note else "",
                    " Distributions backport fixes: check the package version." if a.backport_possible else ""),
                    {"cve": v.cve, "server": server}, "Update CUPS.")
    if auth_required and not found:
        row["detail"] = ", ".join(x for x in (row["detail"], "authentication required") if x)
    return [row], F


# -- LPD -----------------------------------------------------------------------
def lpd_query(host: str, port: int, queue: str, timeout: float) -> str | None:
    try:
        s = connect(host, port, timeout)
    except OSError:
        return None
    data = b""
    try:
        s.sendall(b"\x03" + queue.encode() + b"\n")
        while len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    finally:
        s.close()
    return data.decode("utf-8", "replace")


LPD_JOB = re.compile(r"^(active|\d+(?:st|nd|rd|th))\s+(\S+)\s+(\d+)\s+(.+?)\s+(\d+) bytes", re.M)


def audit_lpd(t: core.Target, args):
    host, port = t.host, t.port
    answers = {}
    for q in args.lpd_queues or LPD_QUEUES:
        r = lpd_query(host, port, q, args.timeout)
        if r is None:
            if not answers:
                return None
            break
        if r.strip():
            answers[q] = r
            if not args.lpd_queues:
                break
    if not answers:
        return None
    jobs = []
    for q, txt in answers.items():
        for m in LPD_JOB.finditer(txt):
            jobs.append({"queue": q, "user": m.group(2), "id": int(m.group(3)), "name": m.group(4).strip(), "size": int(m.group(5))})
    row = {"host": host, "port": port, "service": "LPD", "model": "", "firmware": "",
           "detail": "queue %s%s" % (", ".join(answers), (", %d jobs listed" % len(jobs)) if jobs else "")}
    F = [core.Finding(host, port, "printer-lpd-open", "LPD print service open", "low", "%s:%d answers LPD queue-state requests "
                      "from anyone (queue %s: '%s'); LPD has no authentication, so any host can also submit jobs." % (
                          host, port, ", ".join(answers), next(iter(answers.values())).splitlines()[0][:80]),
                      {"queues": list(answers)}, "Disable LPD (515) or restrict it to print servers.")]
    if jobs:
        F.append(core.Finding(host, port, "printer-job-disclosure", "Print job names and owners readable", "medium", "%s:%d lists "
                              "print jobs over LPD: %s." % (host, port, "; ".join("'%s' (%s)" % (j["name"], j["user"]) for j in jobs[:6])),
                              {"jobs": jobs[:50]}, "Disable LPD or restrict it to print servers."))
    return [row], F


def audit(t: core.Target, args):
    proto = args.protocol or ("ipp" if t.port in IPP_PORTS or t.service in ("ipp", "ipps") else
                              "lpd" if t.port in LPD_PORTS or t.service == "printer" else "pjl")
    return {"ipp": audit_ipp, "lpd": audit_lpd, "pjl": audit_pjl}[proto](t, args)


async def run(args) -> int:
    CONNECT_TIMEOUT[0] = args.connect_timeout
    targets = core.build_targets(args, services=("jetdirect", "pdl-datastream", "ipp", "printer"), ports=(9100, 631, 515))
    targets = core.with_ports(targets, (9100, 631, 515), args.ports)
    report = core.Report("printeraudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "ports")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("service", "SERVICE"), ("model", "MODEL"), ("firmware", "FIRMWARE"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("printeraudit", "Printer and print server audit: raw / PJL port (model, PJL password, file system), IPP "
                         "(queues, job names and owners, CUPS admin, CUPS CVEs) and LPD. Nothing is printed or changed.", __version__,
                         epilog="examples:\n  printeraudit 10.0.0.0/24\n  printeraudit --from portprobe.json -o printers.json\n"
                                "  printeraudit cups01 -p 631 --no-filesystem")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default 9100,631,515)")
    g.add_argument("--protocol", choices=("pjl", "ipp", "lpd"), help="force one protocol on every port (default: by port: 631 IPP, 515 LPD, else PJL)")
    g.add_argument("--lpd-queues", type=lambda s: [q.strip() for q in s.split(",") if q.strip()],
                   help="LPD queue names to query (default: the first of lp, raw, PASSTHRU, AUTO, queue, text that answers)")
    g.add_argument("--no-filesystem", action="store_true", help="skip PJL INFO FILESYS / FSDIRLIST")
    g.add_argument("--no-ews", action="store_true", help="do not read the printer's web interface (80 / 443) for vendor and firmware")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
