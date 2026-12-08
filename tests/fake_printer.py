"""Lab / test stub: a network printer. Raw port 9100 speaking PJL (INFO ID / STATUS / VARIABLES / FILESYS, FSDIRLIST
with a stored job), IPP on 631 (CUPS-style Get-Printer-Attributes and Get-Jobs, an /admin page open to anyone) and LPD
on 515 (short queue state). Nothing is printed and nothing is stored."""
import socket
import struct
import threading

UEL = b"\x1b%-12345X"


class Printer:
    def __init__(self, model="HP LaserJet 400 M401dne", password="DISABLED", fs=True, http_9100=False,
                 jobs=(("Q3 salaries.xlsx", "j.smith"), ("contract-final.pdf", "a.jones")), admin_open=True,
                 server="CUPS/2.2 IPP/2.1", firmware="20160502", ipp_auth="none"):
        self.model, self.password, self.fs, self.http_9100 = model, password, fs, http_9100
        self.jobs, self.admin_open, self.server, self.firmware, self.ipp_auth = list(jobs), admin_open, server, firmware, ipp_auth

    # -- PJL ------------------------------------------------------------------
    def pjl(self, c):
        data = b""
        while not (b"@PJL" in data and b"\r\n" in data.split(b"@PJL", 1)[1]):
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
            if self.http_9100:  # e.g. a Prometheus node_exporter on 9100
                c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request")
                return
        cmd = data.split(b"@PJL", 1)[1].split(b"\r\n", 1)[0].strip().decode()
        out = None
        if cmd == "INFO ID":
            out = '"%s"' % self.model
        elif cmd == "INFO STATUS":
            out = 'CODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE'
        elif cmd == "INFO VARIABLES":
            out = "COPIES=1 [2 RANGE]\r\n\t1\r\n\t999\r\nPASSWORD=%s [2 ENUMERATED]\r\n\tENABLED\r\n\tDISABLED\r\n" \
                  "CPLOCK=OFF [2 ENUMERATED]\r\n\tOFF\r\n\tON\r\nDISKLOCK=OFF [2 ENUMERATED]\r\n\tOFF\r\n\tON" % self.password
        elif cmd == "INFO FILESYS" and self.fs:
            out = 'VOLUME TOTAL SIZE FREE SPACE LOCATION LABEL STATUS\r\n0:\t1755136 1718272 RAM ? READ-WRITE'
        elif cmd.startswith("FSDIRLIST") and self.fs:
            out = 'ENTRY=1\r\n. TYPE=DIR\r\n.. TYPE=DIR\r\nPJL TYPE=DIR\r\nPostScript TYPE=DIR\r\nsaveDevice TYPE=DIR\r\n' \
                  'webServer TYPE=DIR\r\njobs TYPE=DIR'
        elif cmd.startswith("FSDIRLIST"):
            out = 'FILEERROR=3'
        if out is not None:
            c.sendall(b"@PJL " + cmd.encode() + b"\r\n" + out.encode() + b"\r\n\x0c")
        c.recv(64)

    # -- IPP ------------------------------------------------------------------
    @staticmethod
    def attr(tag, name, value):
        v = value.encode() if isinstance(value, str) else value
        return bytes([tag]) + struct.pack(">H", len(name)) + name.encode() + struct.pack(">H", len(v)) + v

    def ipp(self, c):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
        head, body = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        method, path = lines[0].split()[:2]
        hdrs = {k.lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        if method == "GET":
            if path.startswith("/admin") and not self.admin_open:
                c.sendall(b"HTTP/1.1 401 Unauthorized\r\nServer: %s\r\nWWW-Authenticate: Basic realm=\"CUPS\"\r\nContent-Length: 0\r\n\r\n" % self.server.encode())
                return
            page = b"<html><head><title>%s - CUPS 2.2.1</title></head><body>Administration</body></html>" % (
                b"Administration" if path.startswith("/admin") else b"Home")
            c.sendall(b"HTTP/1.1 200 OK\r\nServer: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % (
                self.server.encode(), len(page)) + page)
            return
        n = int(hdrs.get("content-length", "0"))
        while len(body) < n:
            chunk = c.recv(4096)
            if not chunk:
                break
            body += chunk
        op, rid = struct.unpack(">HI", body[2:8])
        a = self.attr
        out = a(0x47, "attributes-charset", "utf-8") + a(0x48, "attributes-natural-language", "en")
        if op == 0x000B:
            out += b"\x04" + a(0x41, "printer-make-and-model", self.model) + a(0x41, "printer-info", "Finance 2nd floor") \
                + a(0x41, "printer-location", "Building A / Finance") + a(0x45, "printer-uri-supported", "ipp://printer:631/ipp/print") \
                + a(0x44, "uri-security-supported", "none") + a(0x44, "uri-authentication-supported", self.ipp_auth) \
                + a(0x23, "printer-state", struct.pack(">I", 3)) + a(0x41, "printer-firmware-string-version", self.firmware) \
                + a(0x41, "printer-device-id", "MFG:HP;MDL:%s;CMD:PJL,PCL,POSTSCRIPT;" % self.model)
            status = 0
        elif op == 0x000A:
            for i, (name, user) in enumerate(self.jobs):
                out += b"\x02" + a(0x21, "job-id", struct.pack(">I", 100 + i)) + a(0x42, "job-name", name) \
                    + a(0x42, "job-originating-user-name", user)
            status = 0
        else:
            status = 0x0501
        resp = b"\x02\x00" + struct.pack(">HI", status, rid) + out + b"\x03"
        c.sendall(b"HTTP/1.1 200 OK\r\nServer: %s\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n" % (
            self.server.encode(), len(resp)) + resp)

    # -- LPD ------------------------------------------------------------------
    def lpd(self, c):
        req = c.recv(256)
        if req[:1] in (b"\x03", b"\x04"):
            q = req[1:].split(b" ")[0].strip().decode()
            lines = ["%s is ready and printing" % q, "Rank   Owner   Job     File(s)                         Total Size"]
            for i, (name, user) in enumerate(self.jobs):
                lines.append("%-6s %-7s %-7d %-31s %d bytes" % ("active" if i == 0 else "1st", user, 100 + i, name, 48213))
            c.sendall(("\n".join(lines) + "\n").encode())


def serve(port, handler, bind="0.0.0.0"):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.settimeout(5)

            def run(c=c):
                try:
                    handler(c)
                except (OSError, ValueError, IndexError, struct.error):
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


if __name__ == "__main__":
    p = Printer()
    serve(9100, p.pjl)
    serve(631, p.ipp)
    serve(515, p.lpd)
    threading.Event().wait()
