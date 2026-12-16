import hashlib
import json
import os
import re
import threading
import uuid
from datetime import datetime
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from datetime import timezone, timedelta
try:
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None

BASE_DIR = Path(__file__).resolve().parent
STATS_FILE = BASE_DIR / "visitas_stats.json"
LOG_FILE = BASE_DIR / "visitas_ip.log"
COMMENTS_FILE = BASE_DIR / "comentarios.json"
COMMENTS_AUDIT_JSONL = BASE_DIR / "comentarios_log.jsonl"
COMMENTS_AUDIT_TXT = BASE_DIR / "comentarios_historial.log"
PORT = int(os.environ.get("PORT", "8080"))
ADMIN_KEY = os.environ.get("ADMIN_KEY", "Miclave2027!")
LOCK = threading.Lock()
def _load_chile_tz():
    if ZoneInfo is not None:
        try:
            return ZoneInfo("America/Santiago")
        except Exception:
            pass
    # Fallback fijo UTC-3 para Chile continental si falta tzdata en Windows
    return timezone(timedelta(hours=-3))

CHILE_TZ = _load_chile_tz()
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")


def _hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def init_storage():
    with LOCK:
        if not STATS_FILE.exists():
            STATS_FILE.write_text(
                json.dumps({"total_visits": 0, "ips": {}}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        if not LOG_FILE.exists():
            LOG_FILE.write_text("", encoding="utf-8")
        if not COMMENTS_FILE.exists():
            COMMENTS_FILE.write_text("[]", encoding="utf-8")
        if not COMMENTS_AUDIT_JSONL.exists():
            COMMENTS_AUDIT_JSONL.write_text("", encoding="utf-8")
        if not COMMENTS_AUDIT_TXT.exists():
            COMMENTS_AUDIT_TXT.write_text("", encoding="utf-8")


def _append_comment_log_unlocked(
    action: str,
    comment_id: str,
    email: str,
    client_ip: str,
    previous_comment: str = "",
    new_comment: str = "",
):
    now_str = datetime.now(CHILE_TZ).strftime("%Y-%m-%d %H:%M:%S")
    record = {
        "timestamp": now_str,
        "action": action,
        "comment_id": comment_id,
        "email": email,
        "previous_comment": previous_comment,
        "new_comment": new_comment,
        "ip": client_ip,
    }
    with open(COMMENTS_AUDIT_JSONL, "a", encoding="utf-8") as jf:
        jf.write(json.dumps(record, ensure_ascii=False) + "\n")

    safe_prev = previous_comment.replace("\n", " ")
    safe_new = new_comment.replace("\n", " ")
    human_line = (
        f"[{now_str}] ACCION={action} | ID={comment_id} | EMAIL={email} | IP={client_ip}"
        f" | ANTES={safe_prev!r} | DESPUES={safe_new!r}\n"
    )
    with open(COMMENTS_AUDIT_TXT, "a", encoding="utf-8") as tf:
        tf.write(human_line)


def _sanitize_comments_unlocked(raw_items: list) -> tuple[list, bool]:
    """Ensure every comment has an id and migrate legacy entries cleanly."""
    if not isinstance(raw_items, list):
        return [], True
    changed = False
    cleaned = []
    for item in raw_items:
        if not isinstance(item, dict):
            changed = True
            continue
        entry = dict(item)
        if not entry.get("id"):
            entry["id"] = uuid.uuid4().hex[:12]
            changed = True
        cleaned.append(entry)
    return cleaned, changed


def _public_comments_list(items: list) -> list:
    public_items = []
    for c in items:
        public_items.append({
            "id": c.get("id", ""),
            "email": c.get("email", ""),
            "comment": c.get("comment", ""),
            "timestamp": c.get("timestamp", ""),
            "edited_at": c.get("edited_at"),
        })
    return public_items


def record_visit(client_ip: str, user_agent: str, path: str) -> dict:
    now_str = datetime.now(CHILE_TZ).strftime("%Y-%m-%d %H:%M:%S")
    clean_ua = (user_agent or "desconocido").replace("\n", " ").replace("\r", " ")[:120]

    with LOCK:
        try:
            stats = json.loads(STATS_FILE.read_text(encoding="utf-8"))
        except Exception:
            stats = {"total_visits": 0, "ips": {}}

        stats["total_visits"] = int(stats.get("total_visits", 0)) + 1
        ips_map = stats.get("ips", {})
        ips_map[client_ip] = int(ips_map.get(client_ip, 0)) + 1
        stats["ips"] = ips_map

        STATS_FILE.write_text(
            json.dumps(stats, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        log_line = f"[{now_str}] IP={client_ip} | TOTAL={stats['total_visits']} | IP_COUNT={ips_map[client_ip]} | RUTA={path} | UA={clean_ua}\n"
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(log_line)

        return build_summary_unlocked(stats)


def build_summary_unlocked(stats: dict) -> dict:
    ips_map = stats.get("ips", {})
    recent = []
    if LOG_FILE.exists():
        lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
        for line in reversed(lines[-25:]):
            try:
                ts_part, rest = line.split("] ", 1)
                ts = ts_part.lstrip("[")
                parts = [p.strip() for p in rest.split(" | ")]
                ip_val = next((p.split("=", 1)[1] for p in parts if p.startswith("IP=")), "?")
                ua_val = next((p.split("=", 1)[1] for p in parts if p.startswith("UA=")), "")
                recent.append({"timestamp": ts, "ip": ip_val, "user_agent": ua_val})
            except Exception:
                continue

    return {
        "total_visits": int(stats.get("total_visits", 0)),
        "unique_ips": len(ips_map),
        "ips": ips_map,
        "recent": recent,
    }


def get_summary() -> dict:
    with LOCK:
        try:
            stats = json.loads(STATS_FILE.read_text(encoding="utf-8"))
        except Exception:
            stats = {"total_visits": 0, "ips": {}}
        return build_summary_unlocked(stats)


def get_comment_audit_log(limit: int = 50) -> list:
    with LOCK:
        if not COMMENTS_AUDIT_JSONL.exists():
            return []
        lines = COMMENTS_AUDIT_JSONL.read_text(encoding="utf-8").splitlines()
        entries = []
        for line in reversed(lines[-limit:]):
            try:
                entries.append(json.loads(line))
            except Exception:
                continue
        return entries


def get_comments() -> list:
    with LOCK:
        try:
            raw = json.loads(COMMENTS_FILE.read_text(encoding="utf-8"))
        except Exception:
            raw = []
        items, changed = _sanitize_comments_unlocked(raw)
        if changed:
            COMMENTS_FILE.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
        return _public_comments_list(items)


def add_comment(email: str, comment_text: str, client_ip: str) -> tuple[bool, str, list, dict]:
    clean_email = (email or "").strip().lower()
    clean_comment = " ".join((comment_text or "").strip().split())

    if not EMAIL_RE.match(clean_email):
        return False, "Debes ingresar un correo electrónico válido.", get_comments(), {}
    if not clean_comment:
        return False, "El comentario no puede estar vacío.", get_comments(), {}
    if len(clean_comment) > 400:
        clean_comment = clean_comment[:400]

    now_str = datetime.now(CHILE_TZ).strftime("%Y-%m-%d %H:%M:%S")
    comment_id = uuid.uuid4().hex[:12]
    owner_token = uuid.uuid4().hex

    entry = {
        "id": comment_id,
        "email": clean_email,
        "comment": clean_comment,
        "timestamp": now_str,
        "edited_at": None,
        "ip": client_ip,
        "owner_hash": _hash_token(owner_token),
    }

    with LOCK:
        try:
            raw = json.loads(COMMENTS_FILE.read_text(encoding="utf-8"))
        except Exception:
            raw = []
        items, _ = _sanitize_comments_unlocked(raw)
        items.insert(0, entry)
        items = items[:200]
        COMMENTS_FILE.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
        _append_comment_log_unlocked(
            action="CREATE",
            comment_id=comment_id,
            email=clean_email,
            client_ip=client_ip,
            previous_comment="",
            new_comment=clean_comment,
        )
        return True, "OK", _public_comments_list(items), {"id": comment_id, "owner_token": owner_token}


def _is_comment_owner(entry: dict, email: str, owner_token: str) -> bool:
    clean_email = (email or "").strip().lower()
    token_hash = _hash_token(owner_token or "")
    stored_hash = entry.get("owner_hash", "")
    if stored_hash and token_hash and token_hash == stored_hash:
        return True
    if clean_email and clean_email == (entry.get("email") or "").strip().lower():
        return True
    return False


def edit_comment(comment_id: str, new_text: str, email: str, owner_token: str, client_ip: str) -> tuple[bool, str, list]:
    clean_id = (comment_id or "").strip()
    clean_comment = " ".join((new_text or "").strip().split())
    if not clean_id:
        return False, "Comentario no encontrado.", get_comments()
    if not clean_comment:
        return False, "El comentario editado no puede estar vacío.", get_comments()
    if len(clean_comment) > 400:
        clean_comment = clean_comment[:400]

    now_str = datetime.now(CHILE_TZ).strftime("%Y-%m-%d %H:%M:%S")

    with LOCK:
        try:
            raw = json.loads(COMMENTS_FILE.read_text(encoding="utf-8"))
        except Exception:
            raw = []
        items, _ = _sanitize_comments_unlocked(raw)

        target_idx = next((i for i, c in enumerate(items) if c.get("id") == clean_id), -1)
        if target_idx == -1:
            return False, "El comentario ya no existe.", _public_comments_list(items)

        target = items[target_idx]
        if not _is_comment_owner(target, email, owner_token):
            return False, "Solo puedes editar tus propios comentarios (verifica tu correo).", _public_comments_list(items)

        old_text = target.get("comment", "")
        owner_email = target.get("email", (email or "").strip().lower())
        target["comment"] = clean_comment
        target["edited_at"] = now_str
        items[target_idx] = target

        COMMENTS_FILE.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
        _append_comment_log_unlocked(
            action="EDIT",
            comment_id=clean_id,
            email=owner_email,
            client_ip=client_ip,
            previous_comment=old_text,
            new_comment=clean_comment,
        )
        return True, "OK", _public_comments_list(items)


def delete_comment(comment_id: str, email: str, owner_token: str, client_ip: str) -> tuple[bool, str, list]:
    clean_id = (comment_id or "").strip()
    if not clean_id:
        return False, "Comentario no encontrado.", get_comments()

    with LOCK:
        try:
            raw = json.loads(COMMENTS_FILE.read_text(encoding="utf-8"))
        except Exception:
            raw = []
        items, _ = _sanitize_comments_unlocked(raw)

        target_idx = next((i for i, c in enumerate(items) if c.get("id") == clean_id), -1)
        if target_idx == -1:
            return False, "El comentario ya no existe.", _public_comments_list(items)

        target = items[target_idx]
        if not _is_comment_owner(target, email, owner_token):
            return False, "Solo puedes eliminar tus propios comentarios (verifica tu correo).", _public_comments_list(items)

        old_text = target.get("comment", "")
        owner_email = target.get("email", (email or "").strip().lower())
        del items[target_idx]

        COMMENTS_FILE.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
        _append_comment_log_unlocked(
            action="DELETE",
            comment_id=clean_id,
            email=owner_email,
            client_ip=client_ip,
            previous_comment=old_text,
            new_comment="",
        )
        return True, "OK", _public_comments_list(items)


class WeatherVisitHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE_DIR), **kwargs)

    def get_real_ip(self) -> str:
        cf_ip = self.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def send_json(self, payload: dict, status: int = 200):
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        try:
            data = json.loads(body)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/visit":
            ip = self.get_real_ip()
            ua = self.headers.get("User-Agent", "")
            summary = record_visit(ip, ua, "/")
            self.send_json(summary, 200)
            return
        if parsed.path == "/api/comments":
            payload = self._read_json_body()
            ip = self.get_real_ip()
            ok, msg, items, created_meta = add_comment(payload.get("email", ""), payload.get("comment", ""), ip)
            if not ok:
                self.send_json({"error": msg, "comments": items}, 400)
            else:
                self.send_json({"ok": True, "comments": items, **created_meta}, 200)
            return
        if parsed.path == "/api/comments/edit":
            payload = self._read_json_body()
            ip = self.get_real_ip()
            ok, msg, items = edit_comment(
                payload.get("id", ""),
                payload.get("comment", ""),
                payload.get("email", ""),
                payload.get("owner_token", ""),
                ip,
            )
            if not ok:
                self.send_json({"error": msg, "comments": items}, 403 if "Solo puedes" in msg else 400)
            else:
                self.send_json({"ok": True, "comments": items}, 200)
            return
        if parsed.path == "/api/comments/delete":
            payload = self._read_json_body()
            ip = self.get_real_ip()
            ok, msg, items = delete_comment(
                payload.get("id", ""),
                payload.get("email", ""),
                payload.get("owner_token", ""),
                ip,
            )
            if not ok:
                self.send_json({"error": msg, "comments": items}, 403 if "Solo puedes" in msg else 400)
            else:
                self.send_json({"ok": True, "comments": items}, 200)
            return
        self.send_json({"error": "Not found"}, 404)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/visits":
            provided_key = self.headers.get("X-Admin-Key", "")
            if provided_key != ADMIN_KEY:
                self.send_json({"error": "Acceso restringido"}, 401)
                return
            summary = get_summary()
            summary["comments_log"] = get_comment_audit_log(50)
            self.send_json(summary, 200)
            return
        if parsed.path == "/api/comments":
            self.send_json({"comments": get_comments()}, 200)
            return

        if parsed.path in ("/", "/index.html"):
            ip = self.get_real_ip()
            ua = self.headers.get("User-Agent", "")
            record_visit(ip, ua, parsed.path)

        super().do_GET()

    def log_message(self, format, *args):
        msg = format % args
        if "/api/visits" in msg or "/api/comments" in msg:
            return
        print(f"[HTTP] {msg}")


if __name__ == "__main__":
    init_storage()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), WeatherVisitHandler)
    print(f"Servidor activo en http://localhost:{PORT}")
    print(f"Guardando visitas en: {STATS_FILE}")
    print(f"Guardando log de IPs en: {LOG_FILE}")
    print(f"Guardando comentarios en: {COMMENTS_FILE}")
    print(f"Guardando log de comentarios en: {COMMENTS_AUDIT_TXT} / {COMMENTS_AUDIT_JSONL}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
        server.server_close()
