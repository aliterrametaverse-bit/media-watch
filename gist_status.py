# -*- coding: utf-8 -*-
"""Публикует хвост лога фермы в Gist (find-or-create farm_status).

Использование: python3 gist_status.py viewer.log
Нужен секрет GH_PAT с правом gist; без него — тихо выходит.
"""
import json
import os
import sys
import urllib.request

TOKEN = os.environ.get("GH_PAT", "")
if not TOKEN:
    print("GH_PAT не задан — статус не публикуем")
    sys.exit(0)

try:
    content = open(sys.argv[1], encoding="utf-8", errors="ignore").read()[-3000:]
except (IndexError, OSError):
    sys.exit(0)

H = {"Authorization": "token " + TOKEN, "Accept": "application/vnd.github+json"}


def api(path, body=None, method=None):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers=H, method=method or ("POST" if body is not None else "GET"))
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


body = {"files": {"farm_status.txt": {"content": content}}}

try:
    gists = api("/gists?per_page=100")
    gist_id = None
    for g in gists:
        if "farm_status.txt" in (g.get("files") or {}):
            gist_id = g["id"]
            break
    if gist_id:
        api("/gists/%s" % gist_id, body, method="PATCH")
        print("статус обновлён: https://gist.github.com/%s" % gist_id)
    else:
        d = api("/gists", dict(body, description="media-watch farm status"))
        print("статус создан: %s" % d.get("html_url", ""))
except Exception as e:
    print("gist недоступен: %s" % e)
