#!/usr/bin/env python3
"""Open each URL in real Chrome (headless, native TLS/JA3 fingerprint) via CDP and report
status, title and whether we got the WAF block. Proves whether the curl 403 is a fingerprint/JS
challenge (Chrome passes) or a hard WAF/geo rule (Chrome also blocked).

Usage: cdp_probe.py <url> [<url> ...]
Launches its own headless Chrome with a temp profile (no need to touch the user's session).
"""
import json, subprocess, sys, time, os, tempfile, urllib.request, socket

import websocket  # websocket-client, installed in the venv


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def launch_chrome(port, profile):
    args = [
        "/opt/google/chrome/chrome",
        "--headless=new",
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile}",
        "--no-first-run", "--no-default-browser-check",
        "--disable-gpu", "--window-size=1366,900",
        "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
    ]
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_cdp(port, tries=40):
    for _ in range(tries):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1) as r:
                return True
        except Exception:
            time.sleep(0.25)
    return False


class CDP:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=30)
        self.i = 0

    def call(self, method, **params):
        self.i += 1
        self.ws.send(json.dumps({"id": self.i, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.i:
                return msg.get("result", {})

    def close(self):
        self.ws.close()


def new_tab(port):
    # Chrome >=111 requires PUT for /json/new; also fall back to the default blank tab.
    for method in ("PUT", "GET"):
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new",
                                         method=method)
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.load(r)
        except Exception:
            pass
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
        tabs = [t for t in json.load(r) if t.get("type") == "page"]
    if not tabs:
        raise RuntimeError("sem aba CDP disponivel")
    return tabs[0]


def probe(port, url):
    tab = new_tab(port)
    c = CDP(tab["webSocketDebuggerUrl"])
    c.call("Page.enable")
    c.call("Network.enable")
    c.call("Page.navigate", url=url)
    time.sleep(4)  # let challenge settle / JS run
    # status via performance api + document
    res = c.call("Runtime.evaluate", expression="""
        (() => {
          const nav = performance.getEntriesByType('navigation')[0] || {};
          return JSON.stringify({
            status: nav.responseStatus || null,
            title: document.title,
            body: (document.body ? document.body.innerText : '').slice(0, 200)
          });
        })()
    """, returnByValue=True)
    out = res.get("result", {}).get("value", "{}")
    # cookies
    ck = c.call("Network.getAllCookies").get("cookies", [])
    c.close()
    return json.loads(out), ck


def main():
    urls = sys.argv[1:]
    port = free_port()
    profile = tempfile.mkdtemp(prefix="cdp-prof-")
    proc = launch_chrome(port, profile)
    try:
        if not wait_cdp(port):
            print("CDP nao subiu")
            return
        for url in urls:
            try:
                info, cookies = probe(port, url)
                cf = any(x["name"] == "cf_clearance" for x in cookies)
                print(f"{url}\n   status={info.get('status')} cf_clearance={cf} "
                      f"title={info.get('title','')[:60]!r}\n   body={info.get('body','')[:140]!r}")
            except Exception as e:
                print(f"{url}  ERRO {e}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
