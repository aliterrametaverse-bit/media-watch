# -*- coding: utf-8 -*-
"""Зритель для GitHub Actions: крутит ролики из videos.txt в headless-CamoFox.

Отличия от ПК-версии: принимает согласие куки, если YouTube его показал.
Логи идут в stdout — видны в логах Actions.
"""
import json
import os
import random
import sys
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
FOX = "http://127.0.0.1:9377"
USER = "viewer1"
SESSION = "yt"
VIDEOS = os.path.join(BASE, "videos.txt")

MUTED = True


def api(path, body=None, timeout=30):
    url = FOX + path
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method="POST")
    else:
        req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="ignore"))
    except Exception as e:
        return {"error": str(e)}


def log(msg):
    print("%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg), flush=True)


def read_videos():
    urls = []
    try:
        with open(VIDEOS, "r", encoding="utf-8-sig") as f:
            for line in f:
                line = line.split("#")[0].strip()
                if line.startswith("http"):
                    urls.append(line)
    except FileNotFoundError:
        pass
    seen, uniq = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq


def pick_ref(snap, pattern):
    import re
    for line in snap.splitlines():
        if re.search(pattern, line):
            m = re.search(r"\[(e\d+)\]", line)
            if m:
                return m.group(1)
    return None


def server_ok():
    h = api("/health", timeout=8)
    return bool(h.get("ok"))


def engine_check():
    try:
        import subprocess
        r = subprocess.run(
            ["node", "-e",
             "import('camoufox-js/dist/pkgman.js').then(m=>console.log(m.INSTALL_DIR))"],
            capture_output=True, text=True, timeout=30)
        d = r.stdout.strip()
        exe = os.path.join(d, "camoufox-bin")
        if os.path.exists(exe):
            log("движок на месте: %s (%d байт)" % (d, os.path.getsize(exe)))
        else:
            log("[!] camoufox-bin НЕ найден в %s" % d)
    except Exception as e:
        log("[!] проверка движка не удалась: %s" % e)


def rotate():
    """Принудительная смена прокси в ротаторе (rotate.local через сам прокси)."""
    try:
        ph = urllib.request.ProxyHandler({"http": "http://127.0.0.1:18080"})
        opener = urllib.request.build_opener(ph)
        opener.open("http://rotate.local/rotate", timeout=20)
        return True
    except Exception:
        return False


def proxy_test():
    """Проверка: идёт ли трафик через ротатор прямо сейчас."""
    try:
        ph = urllib.request.ProxyHandler({"http": "http://127.0.0.1:18080"})
        opener = urllib.request.build_opener(ph)
        r = opener.open("http://www.gstatic.com/generate_204", timeout=25)
        log("прокси-тест: HTTP %s — пул живой" % getattr(r, "status", "?"))
        return True
    except Exception as e:
        log("прокси-тест провален: %s" % e)
        return False


def ensure_proxy():
    """Прогнать тест; на провале — сменить прокси и повторить (до 6 раз)."""
    for attempt in range(1, 7):
        if proxy_test():
            return True
        log("меняю прокси (попытка %d)" % attempt)
        rotate()
        time.sleep(5)
    log("[!] живого прокси в пуле не нашлось за 6 попыток")
    return False


def open_tab(url):
    tabs = api("/tabs?userId=%s&sessionKey=%s" % (USER, SESSION))
    if isinstance(tabs, dict):
        for t in tabs.get("tabs", []):
            tid = t.get("tabId")
            cur = t.get("url") or ""
            # реальный переход на новый ролик, а не пере-снапшот старого
            if tid and url not in cur:
                api("/tabs/%s/navigate" % tid, {"userId": USER, "url": url},
                    timeout=90)
                time.sleep(8)
            return tid
    d = api("/tabs", {"userId": USER, "sessionKey": SESSION, "url": url},
            timeout=150)
    if isinstance(d, dict) and d.get("tabId"):
        return d.get("tabId")
    return d if isinstance(d, dict) else {"raw": str(d)[:200]}


def snap(tab_id):
    return api("/tabs/%s/snapshot?userId=%s" % (tab_id, USER),
               timeout=30).get("snapshot", "")


def click(tab_id, pattern):
    ref = pick_ref(snap(tab_id), pattern)
    if not ref:
        return False
    d = api("/tabs/%s/click" % tab_id, {"userId": USER, "ref": ref})
    return bool(d.get("ok"))


def accept_consent(tab_id, s):
    # экран согласия куки (у датацентровых IP иногда показывается)
    for pat in (r'button "Accept all"', r'"Accept all"',
                r'button "Accept the use of restrictive cookies"',
                r'button "Agree"'):
        if pick_ref(s, pat):
            if click(tab_id, pat):
                log("согласие куки принято")
            time.sleep(4)
            return snap(tab_id)
    return s


ALIVE = os.path.join(BASE, "alive")


def beat():
    try:
        with open(ALIVE, "w") as f:
            f.write(str(time.time()))
    except OSError:
        pass


def main():
    if not server_ok():
        log("[!] CamoFox (9377) не отвечает")
        sys.exit(1)

    videos = read_videos()
    if not videos:
        log("[!] videos.txt пуст")
        sys.exit(1)
    log("роликов в списке: %d" % len(videos))
    engine_check()
    ensure_proxy()

    order = list(videos)
    idx = 0
    opens_in_session = 0
    session_end = time.time() + 60 * 60
    log("сессия #1: 60 мин")

    while True:
        beat()
        if time.time() >= session_end:
            log("перерыв 10 мин")
            for _ in range(10):
                time.sleep(60)
                beat()
            log("новая сессия: 60 мин")
            session_end = time.time() + 3600
            opens_in_session = 0

        url = order[idx % len(order)]
        log("ролик %d/%d: %s" % (idx % len(order) + 1, len(order), url))
        tab = open_tab(url)
        # open_tab возвращает строку tabId при успехе и dict с ошибкой при провале
        if isinstance(tab, str) and tab:
            tab_id = tab
        elif isinstance(tab, dict) and tab.get("tabId"):
            tab_id = tab["tabId"]
        else:
            err = json.dumps(tab, ensure_ascii=False)[:300] if isinstance(tab, dict) else "?"
            log("[!] вкладка не открылась: %s" % err)
            log("меняю прокси и повторяю через 15с")
            rotate()
            try:
                with open(os.path.join(BASE, "camofox.log"),
                          encoding="utf-8", errors="ignore") as f:
                    tail = f.read()[-800:]
                for ln in tail.splitlines()[-4:]:
                    log("server| %s" % ln)
            except OSError:
                pass
            time.sleep(15)
            continue
        idx += 1
        opens_in_session += 1

        time.sleep(12)
        s = snap(tab_id)
        s = accept_consent(tab_id, s)
        if "Video unavailable" in s or "Видео недоступно" in s:
            log("[!] ролик недоступен на этом IP — меняю прокси")
            rotate()
            time.sleep(5)
            continue
        if "not a bot" in s or "не робот" in s.lower() or "confirm you" in s.lower():
            log("[!] бот-чек YouTube на этом IP — меняю прокси")
            rotate()
            time.sleep(5)
            continue
        if pick_ref(s, r'button "Play"'):
            if click(tab_id, r'button "Play"'):
                log("Play нажат — видео пошло")
            time.sleep(5)
        if MUTED and pick_ref(s, r'"Unmute \(m\)"'):
            click(tab_id, r'"Unmute \(m\)"')
            log("звук выключен")

        r = random.random()
        if r < 0.30:
            watch = random.uniform(10, 22)
        elif r < 0.70:
            watch = random.uniform(25, 60)
        elif r < 0.90:
            watch = random.uniform(60, 120)
        else:
            watch = random.uniform(120, 200)
        log("смотрю %.0f сек" % watch)
        time.sleep(watch)

        if random.random() < 0.15:
            log("пересматриваю тот же ролик")
            idx -= 1
        elif random.random() < 0.25:
            log("гуляю по ленте...")
            time.sleep(random.uniform(20, 60))

        if opens_in_session >= 10:
            log("чистка вкладок")
            api("/stop", {"userId": USER})
            time.sleep(5)
            opens_in_session = 0


if __name__ == "__main__":
    main()
