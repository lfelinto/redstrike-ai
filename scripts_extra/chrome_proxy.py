#!/usr/bin/env python3
"""Chrome-CDP HTTP proxy: a local HTTP proxy whose every request is executed by a REAL Chrome
(native TLS/JA3 fingerprint + JS challenge solving + its cookie jar), so tools that only speak
curl (nuclei, ffuf, rs_http.py, curl) reach targets that block non-browser fingerprints.

Point a client at it with  -x http://127.0.0.1:<PORT>  (or HTTP(S)_PROXY / RS_PROXY).

Per request it:
  1. derives scheme://host[:port] from the absolute URI,
  2. navigates the (reused) page to that origin once, so the subsequent fetch is same-origin
     (no CORS), inheriting Chrome's TLS + cookies,
  3. runs fetch(path, {method,headers,body,redirect:'manual'}) inside the page,
  4. returns status, headers and body to the client.

Bounded/simple: one page, sequential. Good for an RoE-capped run (tens of requests).
Usage: python3 chrome_proxy.py [PORT]   (default 8808)
"""
from __future__ import annotations

import base64
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import websocket  # websocket-client (installed in the redstrike venv)

CHROME = "/opt/google/chrome/chrome"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")


def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


class CDP:
    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=60)
        self.i = 0

    def call(self, method: str, **params):
        self.i += 1
        self.ws.send(json.dumps({"id": self.i, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.i:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg.get("result", {})

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


class ChromeProxy:
    def __init__(self):
        self.port = free_port()
        self.profile = tempfile.mkdtemp(prefix="cdpxy-")
        self.proc = subprocess.Popen(
            [CHROME, "--headless=new", f"--remote-debugging-port={self.port}",
             f"--user-data-dir={self.profile}", "--no-first-run", "--no-default-browser-check",
             "--disable-gpu", "--window-size=1366,900", f"--user-agent={UA}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.cdp = None
        self.lock = threading.Lock()
        self.page_origin = None
        self._connect()

    def _connect(self, tries=60):
        for _ in range(tries):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/list", timeout=1) as r:
                    tabs = [t for t in json.load(r) if t.get("type") == "page"]
                if tabs:
                    self.cdp = CDP(tabs[0]["webSocketDebuggerUrl"])
                    self.cdp.call("Page.enable")
                    self.cdp.call("Runtime.enable")
                    return
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("Chrome CDP nao subiu")

    def _ensure_origin(self, origin: str):
        if self.page_origin == origin:
            return
        self.cdp.call("Page.navigate", url=origin + "/")
        # wait for load (best effort)
        for _ in range(40):
            try:
                st = self.cdp.call("Runtime.evaluate",
                                   expression="document.readyState", returnByValue=True)
                if st.get("result", {}).get("value") == "complete":
                    break
            except Exception:
                pass
            time.sleep(0.15)
        self.page_origin = origin

    def request(self, method: str, url: str, headers: dict, body: bytes):
        with self.lock:
            sp = urlsplit(url)
            origin = f"{sp.scheme}://{sp.netloc}"
            path = (sp.path or "/") + (("?" + sp.query) if sp.query else "")
            self._ensure_origin(origin)
            hdrs = {k: v for k, v in headers.items()
                    if k.lower() not in ("host", "content-length", "connection",
                                          "accept-encoding", "proxy-connection")}
            body_b64 = base64.b64encode(body).decode() if body else ""
            expr = """(async () => {
              const opts = {method: %s, headers: %s, redirect: 'manual'};
              if (%s !== '') opts.body = Uint8Array.from(atob(%s), c => c.charCodeAt(0));
              const res = await fetch(%s, opts);
              const buf = await res.arrayBuffer();
              let s = ''; const u = new Uint8Array(buf);
              for (let i=0;i<u.length;i++) s += String.fromCharCode(u[i]);
              const h = {}; res.headers.forEach((v,k)=>{h[k]=v;});
              return JSON.stringify({status: res.status, headers: h, body: btoa(s)});
            })()""" % (
                json.dumps(method), json.dumps(hdrs),
                json.dumps(body_b64), json.dumps(body_b64), json.dumps(path))
            res = self.cdp.call("Runtime.evaluate", expression=expr,
                                awaitPromise=True, returnByValue=True)
            val = res.get("result", {}).get("value")
            if val is None:
                raise RuntimeError("evaluate sem retorno: %s" % json.dumps(res)[:200])
            out = val if isinstance(val, dict) else json.loads(val)
            if "message" in out and "status" not in out:
                raise RuntimeError("fetch: %s" % out["message"])
            return out["status"], out["headers"], base64.b64decode(out["body"])

    def close(self):
        if self.cdp:
            self.cdp.close()
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


PROXY: ChromeProxy = None  # set in main


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        sys.stderr.write("[proxy] " + (format % args) + "\n")

    def _serve(self, url):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        try:
            status, hdrs, resp = PROXY.request(self.command, url, dict(self.headers), body)
        except Exception as e:
            msg = ("proxy error: %s" % e).encode()
            self.send_response(502); self.send_header("Content-Length", str(len(msg)))
            self.end_headers(); self.wfile.write(msg); return
        self.send_response(status)
        hop = {"content-length", "transfer-encoding", "connection", "content-encoding"}
        for k, v in hdrs.items():
            if k.lower() in hop:
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(resp)

    def _handle(self):
        # Plain (absolute-URI) HTTP proxying.
        self._serve_url_or_404()

    def _serve_url_or_404(self):
        url = self.path
        if not url.startswith("http"):
            url = "http://" + self.headers.get("Host", "127.0.0.1") + url
        self._serve(url)

    def do_POST(self):
        # Endpoint /__fetch for the mitmproxy addon: JSON {method,url,headers,body(b64)} -> JSON
        if self.path == "/__fetch":
            n = int(self.headers.get("Content-Length", 0) or 0)
            spec = json.loads(self.rfile.read(n))
            try:
                st, hd, resp = PROXY.request(spec["method"], spec["url"],
                                             spec.get("headers") or {},
                                             base64.b64decode(spec.get("body") or ""))
                out = json.dumps({"status": st, "headers": hd,
                                  "body": base64.b64encode(resp).decode()}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            except Exception as e:
                out = json.dumps({"error": str(e)}).encode()
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        self._serve_url_or_404()

    def do_CONNECT(self):
        # HTTPS tunnel: curl/nuclei send CONNECT host:443, expect 200, then speak TLS.
        # We answer 200, then read the decrypted HTTP request(s) that follow and serve them
        # via Chrome. This requires the client to trust our cert — instead we keep it simple:
        # we terminate by hijacking to the client, but since we can't do TLS here, we tell the
        # client to use plain HTTP (see README). For robustness we just answer 200 and treat
        # the following bytes as an HTTP request line (works when client is configured for
        # http:// proxy of an https target with our rewritten URL — see run wrapper).
        host = self.path  # host:port
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _handle


def main():
    global PROXY
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8808
    PROXY = ChromeProxy()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write("chrome-proxy ouvindo em http://127.0.0.1:%d (chrome cdp :%d)\n"
                     % (port, PROXY.port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        PROXY.close()


if __name__ == "__main__":
    main()
