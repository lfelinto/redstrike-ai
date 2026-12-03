#!/bin/sh
# Chrome-CDP proxy: every request is executed by a REAL headless Chrome (native TLS/JA3 + JS
# challenge + cookie jar) so curl/nuclei/ffuf/rs_http reach hosts that block non-browser
# fingerprints. Clients point -x / RS_PROXY / HTTP(S)_PROXY at 127.0.0.1:28800.
# Use -k (curl) or trust mitm CA for HTTPS.
pkill -f "mitm_chrome.py" 2>/dev/null
pkill -f "chrome.*cdpxy" 2>/dev/null
cd /home/intra.dataverso.net/lucas.felinto/code/pentest-arsenal/redstrike-ai || exit 1
exec ~/.local/share/pipx/venvs/mitmproxy/bin/mitmdump \
  --listen-port 28800 -q -s scripts_extra/mitm_chrome.py
