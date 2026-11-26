# -*- coding: utf-8 -*-
"""Универсальный ротатор прокси для фермы эмуляторов.

Пул = приватные прокси (proxies_webshare.txt, с авторизацией)
    + публичные SOCKS5 (proxy_public.txt, без пароля, авто-обновление).

Публичный список подтягивается каждые REFRESH_SECONDS секунд из
monosans/proxy-list (GitHub), мёртвые прокси отбрасываются на лету.

Эмулятор подключается сюда как к HTTP-прокси (через adb reverse),
ротатор пересылает трафик через SOCKS5, меняя прокси каждые
ROTATE_SECONDS секунд.

Запуск:   python proxy_rotator.py [порт]
Принудительная ротация: curl -x http://127.0.0.1:18080 http://rotate.local/rotate
"""

import base64
import os
import socket
import select
import struct
import sys
import threading
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
LISTEN_PORT = 18080
ROTATE_SECONDS = 7200          # авто-смена прокси (2 часа; между сменами
                               # skipper дёргает /rotate по своему циклу)
REFRESH_SECONDS = 7200         # обновление публичного списка
SOCKS_TIMEOUT = 12
# Публичные прокси остаются в пуле, но перед выдаче проверяются быстрым
# пингом: бесплатные списки живые лишь на несколько процентов, и без
# проверки эмулятор получает висящую загрузку вместо просмотра.
PROBE_TIMEOUT = 6              # сколько ждём ответ прокси при проверке
PROBE_TTL = 600                # столько секунд помним результат проверки
MAX_PROBES_PER_PICK = 4        # сколько прокси перебрать при выборе одного

PRIVATE_FILE = os.path.join(BASE, "proxies_webshare.txt")
PREMIUM_FILE = os.path.join(BASE, "proxy_premium.txt")
PUBLIC_FILE = os.path.join(BASE, "proxy_public.txt")

# monosans/proxy-list: проверенные SOCKS5, обновление каждые 30 минут.
# TheSpeedX — резервный источник.
PUBLIC_URLS = [
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
]


# ------------------------------------------------------------ загрузка --

def load_private(path):
    """Приватные прокси: host:port:user:pass."""
    items = []
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            for line in f:
                line = line.split("#")[0].strip()
                parts = line.split(":")
                if len(parts) == 4:
                    items.append((parts[0], parts[1], parts[2], parts[3]))
    except FileNotFoundError:
        pass
    return items


def fetch_public_list():
    """Тянет свежий публичный список SOCKS5. Возвращает [(host, port)]."""
    for url in PUBLIC_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "farm/2"})
            raw = urllib.request.urlopen(req, timeout=30).read().decode(
                "utf-8", errors="ignore")
        except Exception as e:
            log("список %s недоступен: %s" % (url.split('/')[2], e))
            continue
        items = []
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("socks5://"):
                line = line[9:]
            if line.startswith("socks4://") or line.startswith("http://"):
                continue
            parts = line.split(":")
            if len(parts) == 2 and parts[0] and parts[1].isdigit():
                items.append((parts[0], parts[1]))
        if items:
            try:
                with open(PUBLIC_FILE, "w", encoding="utf-8") as f:
                    f.write("\n".join("%s:%s" % it for it in items))
            except OSError:
                pass
            log("публичный список обновлён: %d прокси (%s)"
                % (len(items), url.split('/')[2]))
            return items
    return []


def load_premium(path):
    """Премиум-прокси (ProxyScrape): host:port, без пароля. Приоритетные."""
    items = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.split("#")[0].strip()
                parts = line.split(":")
                if len(parts) == 2 and parts[1].isdigit():
                    items.append((parts[0], parts[1], "", ""))
    except FileNotFoundError:
        pass
    return items


def load_public(path):
    items = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                parts = line.split(":")
                if len(parts) == 2 and parts[1].isdigit():
                    items.append((parts[0], parts[1], "", ""))
    except FileNotFoundError:
        pass
    return items


# ---------------------------------------------------------------- пул --

_probe_cache = {}


def _proxy_alive(proxy):
    """Проверка «тянет ли прокси именно YouTube», а не «отвечает ли порт».

    Это разные вещи: бесплатные прокси охотно принимают SOCKS-соединение
    (и даже открывают api.ipify.org), но YouTube либо не грузит вовсе, либо
    тянет минутами. Поэтому меряем реальный запрос к youtube.com и считаем
    прокси живым, только если тот отвечает кодом 2xx/3xx.

    Результат кэшируется на PROBE_TTL секунд, чтобы не проверять один и тот
    же прокси на каждом запросе.
    """
    key = (proxy[0], proxy[1])
    now = time.time()
    hit = _probe_cache.get(key)
    if hit and now - hit[0] < PROBE_TTL:
        return hit[1]
    ok = False
    try:
        s = socks5_connect(proxy, "www.youtube.com", 443, PROBE_TIMEOUT)
        s.settimeout(PROBE_TIMEOUT)
        try:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ss = ctx.wrap_socket(s, server_hostname="www.youtube.com")
            ss.sendall(b"GET /generate_204 HTTP/1.1\r\n"
                       b"Host: www.youtube.com\r\nConnection: close\r\n\r\n")
            data = ss.recv(96)
            head = data.split(b"\r\n", 1)[0]
            code = head.split()[1] if len(head.split()) > 1 else b""
            ok = code.startswith(b"2") or code.startswith(b"3")
            ss.close()
        finally:
            s.close()
    except Exception:
        ok = False
    _probe_cache[key] = (now, ok)
    return ok


class ProxyPool:
    """Приватные + публичные прокси, ротация round-robin,
    мёртвые отбрасываются. Обновление публичной части по команде."""

    def __init__(self, private, public, rotate_seconds, premium=None):
        self.premium = list(premium or [])
        self.private = list(private)
        self.public = list(public)
        self.rotate_seconds = rotate_seconds
        self.idx = 0
        self.switched_at = 0.0
        self.dead = set()
        self.lock = threading.Lock()
        if self.all():
            self.switched_at = time.time()

    def all(self):
        return self.premium + self.private + self.public

    def current(self):
        with self.lock:
            now = time.time()
            if now - self.switched_at >= self.rotate_seconds:
                self._advance_locked()
            return self.all()[self.idx]

    def rotate(self):
        with self.lock:
            self._advance_locked()

    def mark_dead(self, proxy):
        with self.lock:
            try:
                self.dead.add(self.all().index(proxy))
                if proxy in self.public:
                    self.public.remove(proxy)
                    self.dead = {i for i in self.dead
                                 if i < len(self.private) + len(self.public)}
                    self.idx = 0
            except ValueError:
                pass
            self._advance_locked()

    def reload_public(self, new_items):
        """Замена публичной части пула свежим списком (премиум сохраняется)."""
        with self.lock:
            fresh = [(h, p, "", "") for h, p in new_items
                     if (h, p, "", "") not in self.private
                     and (h, p, "", "") not in self.premium]
            self.public = fresh
            self.dead = set()
            self.idx = 0
            self.switched_at = time.time()
        log("пул перезаряжен: премиум %d, приватных %d, публичных %d"
            % (len(self.premium), len(self.private), len(fresh)))

    def _advance_locked(self):
        n = len(self.all())
        if n == 0:
            return
        if len(self.dead) >= n:
            self.dead.clear()
        for _ in range(n):
            self.idx = (self.idx + 1) % n
            if self.idx not in self.dead:
                break
        self.switched_at = time.time()
        proxy = self.all()[self.idx]
        sys.stderr.write("[%s] ротатор: прокси #%d %s:%s\n"
                         % (time.strftime("%H:%M:%S"), self.idx + 1,
                            proxy[0], proxy[1]))
        sys.stderr.flush()

    def pick(self):
        """Выдать прокси, который реально отвечает.

        Публичные бесплатные прокси НЕ отключены: они стоят в том же круге
        и используются, как только проходят быструю проверку. Но проверка
        обязательна, потому что из сотен бесплатных живёт несколько
        процентов, а «висячий» прокси означает пустой экран в эмуляторе на
        долгие секунды. Приватные (Webshare) не проверяем каждый раз — они
        заведомо рабочие, их 10 штук и они тянут YouTube за 1-3 секунды.
        """
        with self.lock:
            allp = self.all()
            n = len(allp)
            if n == 0:
                return None
            if time.time() - self.switched_at >= self.rotate_seconds:
                self._advance_locked()
                allp = self.all()
                n = len(allp)
            probed = 0
            for _ in range(n):
                i = self.idx % n
                proxy = allp[i]
                if i in self.dead:
                    self._advance_locked()
                    allp = self.all()
                    n = len(allp)
                    continue
                is_private = i < len(self.private)
                if is_private or _proxy_alive(proxy):
                    return proxy
                probed += 1
                self.dead.add(i)
                log("публичный %s:%s не ответил за %d сек — помечаю мёртвым"
                    % (proxy[0], proxy[1], PROBE_TIMEOUT))
                if probed >= MAX_PROBES_PER_PICK:
                    break
                self._advance_locked()
                allp = self.all()
                n = len(allp)
            # Перебрали кучу прокси, живых не нашли. Сначала попробуем
            # любой приватный (они не проверяются и почти всегда тянут) —
            # иначе есть риск выдать заведомо мёртвый публичный.
            for i in range(len(self.private)):
                if i not in self.dead:
                    self.idx = i
                    return self.all()[i]
            # Приватных живых нет — отдаём текущий, пусть хотя бы
            # пробует: лучше хоть какая-то выдача, чем тишина.
            self.dead.discard(self.idx % n)
            return self.all()[self.idx % n]


# ------------------------------------------------------------ socks5 --

def socks5_connect(proxy, host, port, timeout):
    """SOCKS5-туннель к host:port. С авторизацией, если есть креды,
    без — если нет (публичные списки)."""
    phost, pport, user, pwd = proxy
    s = socket.create_connection((phost, int(pport)), timeout=timeout)
    s.settimeout(timeout)
    if user:
        s.sendall(b"\x05\x01\x02")
        r = s.recv(2)
        if len(r) < 2 or r[1] != 0x02:
            s.close()
            raise IOError("socks: сервер не принял auth")
        u = user.encode()
        p = pwd.encode()
        s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        r = s.recv(2)
        if len(r) < 2 or r[1] != 0:
            s.close()
            raise IOError("socks: неверный логин/пароль")
    else:
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
        if len(r) < 2 or r[1] != 0:
            s.close()
            raise IOError("socks: сервер требует авторизацию")
    ah = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(ah)]) + ah +
              struct.pack(">H", port))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        s.close()
        raise IOError("socks: отказ CONNECT (%s)" % (r[1:2] or b"?"))
    return s


def pipe(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 60)
            if not r:
                break
            for src in r:
                data = src.recv(65536)
                if not data:
                    return
                (b if src is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


# ------------------------------------------------------------ сервер --

def handle_client(conn, pool, log):
    try:
        conn.settimeout(30)
        first = conn.recv(65536)
        if not first:
            return
        line = first.split(b"\r\n")[0].decode("latin-1")
        tunnel = False
        host, port = None, None
        if line.startswith("CONNECT"):
            hp = line.split()[1]
            host, _, p = hp.partition(":")
            port = int(p) if p else 443
            first = None
            tunnel = True
        elif line.split(" ")[0] in ("GET", "POST", "HEAD", "PUT", "DELETE"):
            parts = line.split()[1]
            if parts.startswith("http://"):
                rest = parts[7:]
                host = rest.split("/")[0]
                port = 80
                if ":" in host:
                    host, _, p = host.partition(":")
                    port = int(p)
                if host.endswith("rotate.local"):
                    pool.rotate()
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                 b"Connection: close\r\n\r\nrotated\n")
                    return
                idx = rest.find("/")
                path = rest[idx:] if idx >= 0 else "/"
                first = first.replace(("http://" + rest.split("/")[0]).encode(),
                                      b"", 1)
            else:
                return
        else:
            return

        attempts = 0
        up = None
        while attempts < min(len(pool.all()), 12):
            proxy = pool.pick()
            attempts += 1
            try:
                up = socks5_connect(proxy, host, int(port), SOCKS_TIMEOUT)
                break
            except Exception as e:
                log("прокси %s:%s не отвечает (%s) — переключаюсь"
                    % (proxy[0], proxy[1], e))
                pool.mark_dead(proxy)
        if up is None:
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return

        if tunnel:
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        elif first:
            up.sendall(first)
        pipe(conn, up)
    except Exception as e:
        log("ошибка соединения: %s" % e)
    finally:
        try:
            conn.close()
        except OSError:
            pass


# --------------------------------------------------------- публич. пул --

def refresher(pool, log):
    """Фоновое обновление публичного списка: сразу и затем по циклу."""
    time.sleep(5)  # дать серверу подняться
    while True:
        try:
            items = fetch_public_list()
            if items:
                pool.reload_public(items)  # премиум и приватные сохраняются
        except Exception as e:
            log("ошибка обновления списка: %s" % e)
        time.sleep(REFRESH_SECONDS)


def log(msg):
    line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else LISTEN_PORT
    private = load_private(PRIVATE_FILE)
    premium = load_premium(PREMIUM_FILE)
    public = load_public(PUBLIC_FILE)
    if not private and not premium and not public:
        log("нет прокси ни в %s, ни в %s — тяну публичный список..."
            % (os.path.basename(PRIVATE_FILE), os.path.basename(PUBLIC_FILE)))
        public = fetch_public_list()
        if public:
            try:
                with open(PUBLIC_FILE, "w", encoding="utf-8") as f:
                    f.write("\n".join("%s:%s" % it for it in public))
            except OSError:
                pass
    if not private and not public:
        log("[!] прокси нет совсем — проверь интернет")
        return
    pool = ProxyPool(private, public, ROTATE_SECONDS, premium=premium)
    threading.Thread(target=refresher, args=(pool, log), daemon=True).start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    log("ротатор на 127.0.0.1:%d: премиум %d, приватных %d, публичных %d, "
        "смена каждые %gс" % (port, len(pool.premium), len(private),
                              len(public), ROTATE_SECONDS))
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_client,
                         args=(conn, pool, log), daemon=True).start()


if __name__ == "__main__":
    main()
