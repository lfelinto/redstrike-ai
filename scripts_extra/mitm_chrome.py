"""mitmproxy addon: run every request through a REAL Chrome (in-process ChromeProxy), so the
target sees Chrome's TLS/JA3 fingerprint + cookie jar. No extra HTTP hop.

Run:
  mitmdump --listen-port 28800 -q -s scripts_extra/mitm_chrome.py
Clients: curl -x http://127.0.0.1:28800 https://target/   (trust the mitm CA, or -k)
"""
import base64
import os
import sys

from mitmproxy import http

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from chrome_proxy import ChromeProxy  # noqa: E402  (owns the headless Chrome + CDP)

_P = None


def running():
    global _P
    if _P is None:
        _P = ChromeProxy()


def done():
    global _P
    if _P is not None:
        _P.close()
        _P = None


def request(flow: http.HTTPFlow) -> None:
    req = flow.request
    hdrs = {k: v for k, v in req.headers.items()}
    try:
        status, rh, body = _P.request(req.method, req.pretty_url, hdrs, req.content or b"")
        flow.response = http.Response.make(status, body, rh)
    except Exception as e:
        flow.response = http.Response.make(
            502, ("chrome addon error: %s" % e).encode(), {"content-type": "text/plain"})
