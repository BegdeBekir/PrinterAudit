import argparse
import socket

import fake_printer as fp

from printeraudit import _core as core
from printeraudit import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, protocol=None, no_filesystem=False, lpd_queues=None, no_ews=True)
    a.__dict__.update(kw)
    return a


def run(handler, proto, **kw):
    s = fp.serve(0, handler, "127.0.0.1")
    try:
        return cli.audit(core.Target("127.0.0.1", s.getsockname()[1]), args(protocol=proto, **kw))
    finally:
        s.close()


def checks(res):
    return {f.check: f for f in res[1]}


def test_pjl_full():
    res = run(fp.Printer().pjl, "pjl")
    row, c = res[0][0], checks(res)
    assert row["model"] == "HP LaserJet 400 M401dne" and row["service"] == "raw / PJL"
    assert "PASSWORD=DISABLED" in row["detail"] and "status 'Ready'" in row["detail"]
    assert c["printer-pjl-open"].severity == "medium"
    assert c["printer-pjl-no-password"].severity == "low"
    fs = c["printer-pjl-filesystem"]
    assert fs.severity == "high" and "0:\\PJL/" in fs.evidence["entries"] and "0:\\jobs/" in fs.evidence["entries"]
    assert not any(e.startswith("0:\\.") for e in fs.evidence["entries"])


def test_pjl_hardened():
    c = checks(run(fp.Printer(password="ENABLED", fs=False).pjl, "pjl"))
    assert "printer-pjl-open" in c and "printer-pjl-filesystem" not in c


def test_pjl_password_enabled_but_disk_unlocked():
    p = fp.Printer(password="ENABLED")
    c = checks(run(p.pjl, "pjl"))
    assert "DISKLOCK=OFF" in c["printer-pjl-no-password"].detail


def test_pjl_no_filesystem_flag():
    c = checks(run(fp.Printer().pjl, "pjl", no_filesystem=True))
    assert "printer-pjl-filesystem" not in c


def test_http_on_9100_is_not_a_printer():
    assert run(fp.Printer(http_9100=True).pjl, "pjl") is None


def test_silent_port_is_not_reported_off_9100():
    def silent(c):
        c.recv(100)
    assert run(silent, "pjl") is None


def test_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args(protocol="pjl")) is None
    assert cli.audit(core.Target("127.0.0.1", port), args(protocol="ipp")) is None
    assert cli.audit(core.Target("127.0.0.1", port), args(protocol="lpd")) is None


def test_ipp_cups():
    res = run(fp.Printer().ipp, "ipp")
    row, c = res[0][0], checks(res)
    assert row["service"] == "IPP (CUPS 2.2)" and row["firmware"] == "20160502" and "Building A" in row["detail"]
    jobs = c["printer-job-disclosure"].evidence["jobs"]
    assert len(jobs) == 2 and {"Q3 salaries.xlsx", "contract-final.pdf"} == {j["name"] for j in jobs}
    assert c["printer-ipp-open"].severity == "low"
    assert c["printer-cups-admin"].severity == "medium"
    cve = c["printer-cve-2023-32360"]
    assert cve.severity == "low" and "lowered" in cve.detail


def test_ipp_hardened():
    c = checks(run(fp.Printer(jobs=(), admin_open=False, server="CUPS/2.4.14 IPP/2.1", ipp_auth="requesting-user-name").ipp, "ipp"))
    assert not {"printer-job-disclosure", "printer-cups-admin", "printer-ipp-open"} & set(c)
    assert not any(k.startswith("printer-cve") for k in c)


def test_ipp_embedded_printer():
    res = run(fp.Printer(server="HP HTTP Server; HP LaserJet 400").ipp, "ipp")
    assert res[0][0]["service"] == "IPP" and "printer-cups-admin" not in checks(res)


def test_ipp_parse_roundtrip():
    body = b"\x02\x00\x00\x00\x00\x00\x00\x01\x01" + cli.ipp_attr(0x47, "attributes-charset", "utf-8") + b"\x04" \
        + cli.ipp_attr(0x44, "printer-state-reasons", "none") + cli.ipp_attr(0x44, "", "toner-low") \
        + cli.ipp_attr(0x21, "queued-job-count", b"\x00\x00\x00\x05") + b"\x03"
    status, groups = cli.parse_ipp(body)
    attrs = cli.merged(groups, 0x04)
    assert status == 0 and attrs["printer-state-reasons"] == ["none", "toner-low"] and attrs["queued-job-count"] == [5]


def test_lpd():
    res = run(fp.Printer().lpd, "lpd")
    c = checks(res)
    assert res[0][0]["detail"] == "queue lp, 2 jobs listed"
    assert c["printer-lpd-open"].severity == "low"
    assert {j["user"] for j in c["printer-job-disclosure"].evidence["jobs"]} == {"j.smith", "a.jones"}


def test_lpd_empty_queue_and_named_queue():
    res = run(fp.Printer(jobs=()).lpd, "lpd", lpd_queues=["finance"])
    c = checks(res)
    assert "printer-job-disclosure" not in c and "finance" in c["printer-lpd-open"].detail


def test_protocol_by_port():
    seen = []
    orig = cli.audit_ipp, cli.audit_lpd, cli.audit_pjl
    try:
        cli.audit_ipp = lambda t, a: seen.append("ipp")
        cli.audit_lpd = lambda t, a: seen.append("lpd")
        cli.audit_pjl = lambda t, a: seen.append("pjl")
        for p in (631, 515, 9100, 9101):
            cli.audit(core.Target("h", p), args())
    finally:
        cli.audit_ipp, cli.audit_lpd, cli.audit_pjl = orig
    assert seen == ["ipp", "lpd", "pjl", "pjl"]


# -- final-pass additions: embedded web server, IPPS -----------------------------------
import datetime
import os
import shutil
import ssl
import subprocess
import tempfile

import pytest


def test_hp_datecode_age():
    assert cli.hp_datecode_age("20200115", datetime.date(2026, 1, 15)) == 2192
    assert cli.hp_datecode_age("garbage") is None


def test_ews_old_hp_firmware(monkeypatch):
    pages = {(80, "/"): (200, "<title>HP LaserJet M402dn</title><a href='/hp/device/'>"),
             (80, "/hp/device/DeviceInformation/View"): (200, "<td>Firmware Datecode:</td><td>20190418</td>")}

    def fake_get(host, port, path, timeout):
        return pages.get((port, path))
    monkeypatch.setattr(cli, "http_get", fake_get)
    assert cli.ews_info("h", 1) == {"vendor": "HP", "port": 80, "title": "HP LaserJet M402dn", "firmware": "20190418"}
    monkeypatch.setattr(cli, "_audit_pjl", lambda t, a: ([{"host": "h", "port": 9100, "service": "raw / PJL", "model": "HP LaserJet M402dn",
                                                           "firmware": "", "detail": ""}], []))
    res = cli.audit_pjl(core.Target("h", 9100), args(no_ews=False))
    assert res[0][0]["firmware"] == "20190418" and "web HP:80" in res[0][0]["detail"]
    assert checks(res)["printer-old-firmware"].severity == "low"


def test_ews_unknown_page(monkeypatch):
    monkeypatch.setattr(cli, "http_get", lambda *a: (200, "<title>Intranet</title>"))
    assert cli.ews_info("h", 1) == {}


@pytest.fixture(scope="module")
def tls_ctx():
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl not available to make a throwaway test certificate")
    d = tempfile.mkdtemp()
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    if subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=t"],
                      capture_output=True).returncode:
        pytest.skip("openssl could not make a certificate")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    yield ctx
    shutil.rmtree(d, ignore_errors=True)


def test_ipps_only(tls_ctx):
    inner = fp.Printer(server="CUPS/2.4.14 IPP/2.1").ipp

    def h(c):
        try:
            t = tls_ctx.wrap_socket(c, server_side=True)
        except (OSError, ssl.SSLError):
            return
        inner(t)
    res = run(h, "ipp")
    assert res[0][0]["service"].startswith("IPPS (CUPS 2.4.14")
    c = checks(res)
    assert "printer-ipp-open" not in c or c["printer-ipp-open"].title == "IPPS without authentication"
