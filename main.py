"""
1Panel WAF Agent - FastAPI
零侵入: 直接读写 WAF 配置文件 + SQLite 日志，不修改 1Panel
"""
from fastapi import FastAPI, Request, HTTPException, Query
from fastapi.responses import JSONResponse
from contextlib import closing
from pathlib import Path
import asyncio, os, sqlite3, json, subprocess, time

from config import *
from autoban import (
    apply_autoban_config,
    apply_jail_waf_ban,
    apply_jail_waf_unban,
    fail2ban_jail_status,
    fail2ban_status,
    generate_custom_filter_files,
    generate_fail2ban_files,
    installed_filter_names,
    load_autoban_config,
    detect_default_logpaths,
    main_jail_generated,
    missing_jail_filters,
    restart_fail2ban,
    test_filter_definition,
    validate_autoban_config,
)

app = FastAPI(title="WAF Agent")

def _is_agent_path(path: str) -> bool:
    return path == "/agent/health" or path.startswith("/agent/")

def require_auth(request: Request):
    path = request.url.path
    if path == "/":
        return
    if not _is_agent_path(path) and not path.startswith("/api/"):
        raise HTTPException(404, detail="Not Found")
    if getattr(request.state, "agent_ok", False):
        return
    if path == "/agent/health" or path.startswith("/agent/") or path.startswith("/api/"):
        token = bearer_from_request(request.headers.get("authorization"))
        if not verify_agent_token(token):
            raise HTTPException(401, detail="Agent Token 无效")

@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    if path.startswith("/agent/api/"):
        token = bearer_from_request(request.headers.get("authorization"))
        if not verify_agent_token(token):
            return JSONResponse({"error": True, "message": "Agent Token 无效"}, 401)
        request.scope["path"] = path[len("/agent"):]
        request.state.agent_ok = True
        path = request.scope["path"]
    try:
        require_auth(request)
    except HTTPException as e:
        return JSONResponse({"error": True, "message": e.detail}, e.status_code)
    return await call_next(request)

@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        return JSONResponse({"error": True, "message": exc.detail}, exc.status_code)
    return JSONResponse({"error": True, "message": str(exc) or "Internal Server Error"}, 500)

@app.get("/agent/health")
async def agent_health():
    return {"ok": True, "role": "agent"}

@app.get("/")
async def index():
    return {"ok": True, "role": "agent", "message": "WAF Agent 仅提供 /agent 接口，总控在 CF-Monitor"}

# ── API: 仪表盘 ───────────────────────────────────
@app.get("/api/dashboard")
async def dashboard():
    data = {}
    # WAF 每日统计
    try:
        db = sqlite3.connect(f"file:{WAF_DB}/waf_stat.db?mode=ro", uri=True)
        configure_sqlite(db)
        rows = db.execute("SELECT * FROM waf_stat ORDER BY day DESC LIMIT 30").fetchall()
        data["waf_stat"] = [dict(r) for r in rows]
        db.close()
    except: data["waf_stat"] = []

    # 跨库查询
    db = db_connect(["ip", "ru", "ur", "is2", "rs"])
    rows = db.execute("""
        SELECT s.*, l.value as rule_name FROM rs.rule_stats s
        LEFT JOIN ru.rules l ON l.id=s.resource_id ORDER BY s.date DESC LIMIT 20
    """).fetchall()
    data["rule_stats"] = [dict(r) for r in rows]

    rows = db.execute("""
        SELECT s.*, i.value as ip FROM is2.ip_stats s
        LEFT JOIN ip.ips i ON i.id=s.resource_id
        WHERE s.date=(SELECT MAX(date) FROM is2.ip_stats) ORDER BY s.count DESC LIMIT 10
    """).fetchall()
    data["top_ips"] = [dict(r) for r in rows]

    rows = db.execute("""
        SELECT a.id, a.localtime, a.is_block, i.value as ip, r.value as rule, u.value as uri
        FROM attack_logs a
        LEFT JOIN ip.ips i ON i.id=a.ip_id LEFT JOIN ru.rules r ON r.id=a.rule_id
        LEFT JOIN ur.uris u ON u.id=a.uri_id ORDER BY a.id DESC LIMIT 5
    """).fetchall()
    data["recent"] = [dict(r) for r in rows]
    db.close()

    global_conf = waf_read_json(os.path.join(WAF_CONF, "global.json"))
    data["waf_state"] = global_conf.get("waf", {}).get("state", "off") if global_conf else "off"
    data["waf_mode"] = global_conf.get("waf", {}).get("mode", "?") if global_conf else "?"
    return data

def _logs_sql(where="", limit=20, offset=0):
    return f"""
        SELECT i.value as ip,
               COUNT(*) as count,
               MIN(a.localtime) as first_seen,
               MAX(a.localtime) as last_seen,
               MAX(a.is_block) as is_block,
               MAX(a.id) as last_id,
               GROUP_CONCAT(r.value) as rule,
               GROUP_CONCAT(u.value) as uri
        FROM attack_logs a
        LEFT JOIN ip.ips i ON i.id=a.ip_id
        LEFT JOIN ru.rules r ON r.id=a.rule_id
        LEFT JOIN ur.uris u ON u.id=a.uri_id
        {where}
        GROUP BY i.value
        ORDER BY COUNT(*) DESC
        LIMIT {int(limit)} OFFSET {int(offset)}
    """


def _logs_count_sql(where=""):
    return f"""
        SELECT COUNT(*) FROM (
            SELECT i.value
            FROM attack_logs a
            LEFT JOIN ip.ips i ON i.id=a.ip_id
            LEFT JOIN ru.rules r ON r.id=a.rule_id
            LEFT JOIN ur.uris u ON u.id=a.uri_id
            {where}
            GROUP BY i.value
        )
    """


def _aggregate_attack_logs(rows):
    grouped = {}
    for row in rows:
        ip = row.get("ip") or ""
        item = grouped.setdefault(ip, {
            "ip": ip,
            "count": 0,
            "first_seen": row.get("localtime") or "",
            "last_seen": row.get("localtime") or "",
            "is_block": 0,
            "rules": set(),
            "uris": set(),
            "hosts": set(),
        })
        item["count"] += 1
        localtime = row.get("localtime") or ""
        if localtime and (not item["first_seen"] or localtime < item["first_seen"]):
            item["first_seen"] = localtime
        if localtime and localtime > item["last_seen"]:
            item["last_seen"] = localtime
        item["is_block"] = max(item["is_block"], int(row.get("is_block") or 0))
        if row.get("rule"):
            item["rules"].add(row["rule"])
        if row.get("uri"):
            item["uris"].add(row["uri"])
        if row.get("host"):
            item["hosts"].add(row["host"])
    data = []
    for item in grouped.values():
        data.append({
            "ip": item["ip"],
            "count": item["count"],
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
            "is_block": item["is_block"],
            "rule": ", ".join(sorted(item["rules"])),
            "uri": ", ".join(sorted(item["uris"])[:3]),
            "host": ", ".join(sorted(item["hosts"])[:3]),
        })
    data.sort(key=lambda row: (-row["count"], row["last_seen"] or ""), reverse=False)
    return data


# ── API: 攻击日志 ─────────────────────────────────
@app.get("/api/logs_history")
def logs_history(page: int = Query(1, ge=1), limit: int = Query(20, ge=1, le=100)):
    # The startup task owns periodic expiration. History reads only these three databases.
    root = Path(WAF_DB).resolve()
    try:
        with closing(sqlite3.connect((root / "attack_logs.db").as_uri() + "?mode=ro", uri=True)) as db:
            configure_sqlite(db)
            db.execute("ATTACH DATABASE ? AS ip", ((root / "ips.db").as_uri() + "?mode=ro",))
            db.execute("ATTACH DATABASE ? AS ru", ((root / "rules.db").as_uri() + "?mode=ro",))
            db.execute("PRAGMA query_only = ON")
            db.execute("BEGIN")  # Count and page read the same snapshot.
            total = db.execute("""
                SELECT COUNT(*) FROM (
                    SELECT i.value FROM attack_logs a LEFT JOIN ip.ips i ON i.id = a.ip_id
                    GROUP BY i.value
                )
            """).fetchone()[0]
            pages = max(1, (total + limit - 1) // limit)
            page = min(page, pages)
            rows = db.execute("""
                SELECT i.value AS ip, COUNT(*) AS count, GROUP_CONCAT(r.value) AS rule,
                       MIN(a.localtime) AS first_seen, MAX(a.localtime) AS last_seen
                FROM attack_logs a
                LEFT JOIN ip.ips i ON i.id = a.ip_id
                LEFT JOIN ru.rules r ON r.id = a.rule_id
                GROUP BY i.value
                ORDER BY COUNT(*) DESC, i.value COLLATE BINARY ASC
                LIMIT ? OFFSET ?
            """, (limit, (page - 1) * limit)).fetchall()
    except sqlite3.Error:
        return JSONResponse({"error": True, "message": "Unable to read WAF log history"}, 500)
    data = [dict(row) for row in rows]
    for row in data:
        rules = (part.strip() for part in (row["rule"] or "").split(","))
        row["rule"] = ", ".join(sorted({part for part in rules if part}))
    return {"total": total, "page": page, "limit": limit, "pages": pages, "data": data}


@app.get("/api/logs")
async def logs(page: int = 1, limit: int = 20, search: str = ""):
    try:
        _cleanup_expired_temporary_bans()
    except Exception:
        pass
    try:
        db = db_connect(["ip", "ru", "ur"])
        where = ""
        if search:
            q = str(search).replace("'", "''")
            where = f"WHERE i.value LIKE '%{q}%' OR r.value LIKE '%{q}%' OR u.value LIKE '%{q}%'"
        total = db.execute(_logs_count_sql(where)).fetchone()[0]
        rows = db.execute(_logs_sql(where, limit, (page - 1) * limit)).fetchall()
        data = [dict(r) for r in rows]
        db.close()
    except Exception as exc:
        return JSONResponse({"error": True, "message": f"读取攻击日志失败: {exc}"}, 500)
    for row in data:
        if row.get("rule"):
            row["rule"] = ", ".join(dict.fromkeys(part.strip() for part in str(row["rule"]).split(",") if part.strip()))
        if row.get("uri"):
            row["uri"] = ", ".join(dict.fromkeys(part.strip() for part in str(row["uri"]).split(",") if part.strip()))
        row["first_time"] = row.get("first_seen") or ""
        row["last_time"] = row.get("last_seen") or ""
    try:
        rules = _read_blacklist_file("ipBlack")
        bantime = max(1, int(load_autoban_config().get("bantime", 3600)))
    except Exception:
        rules = []
        bantime = 3600
    for row in data:
        states = _ip_ban_states(rules, row.get("ip"))
        row["is_temporary_banned"] = states["temporary"]
        row["is_permanent_banned"] = states["permanent"]
        row["is_banned"] = states["temporary"] or states["permanent"]
    return {"total": total, "page": page, "limit": limit, "pages": max(1, (total + limit - 1) // limit), "bantime": bantime, "data": data}

# ── API: 日志详情 ─────────────────────────────────
@app.get("/api/log_detail")
async def log_detail(id: int):
    # 先查主表（5个attach）
    db = db_connect(["ip", "ru", "ur", "rq", "mv", "ho", "rt"])
    row = db.execute(f"""
        SELECT a.*, i.value as ip, r.value as rule, u.value as uri, req.value as req_uri,
               m.value as match_val, h.value as host, rt2.value as rule_type,
               a.nginx_log_id
        FROM attack_logs a
        LEFT JOIN ip.ips i ON i.id=a.ip_id LEFT JOIN ru.rules r ON r.id=a.rule_id
        LEFT JOIN ur.uris u ON u.id=a.uri_id LEFT JOIN rq.req_uris req ON req.id=a.req_uri_id
        LEFT JOIN mv.match_values m ON m.id=a.match_value_id LEFT JOIN ho.hosts h ON h.id=a.host_id
        LEFT JOIN rt.rule_types rt2 ON rt2.id=a.rule_type_id
        WHERE a.id={id}
    """).fetchone()
    if not row: raise HTTPException(404, "日志不存在")
    d = dict(row)
    nid = d.pop("nginx_log_id", 0)
    db.close()

    # 单独查 nginx_log + user_agent
    if nid:
        nl_db = sqlite3.connect(f"file:{WAF_DB}/nginx_logs.db?mode=ro", uri=True)
        configure_sqlite(nl_db)
        nl_db.execute(f"ATTACH DATABASE '{WAF_DB}/user_agents.db' AS ua")
        nl_row = nl_db.execute(f"""
            SELECT nl.nginx_log, nl.status_code, nl.remote_port, ua2.value as user_agent
            FROM nginx_logs nl LEFT JOIN ua.user_agents ua2 ON ua2.id=nl.ua_id
            WHERE nl.id={nid}
        """).fetchone()
        if nl_row:
            d.update({k: nl_row[k] for k in nl_row.keys()})
        nl_db.close()

    # 提取方法
    log = d.get("nginx_log", "")
    if log:
        import re; m = re.match(r'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\b', log)
        if m: d["method"] = m.group(1)
    return d

# ── API: 封锁记录 ─────────────────────────────────
@app.get("/api/blocks")
async def blocks(page: int = 1, limit: int = 20):
    _cleanup_expired_temporary_bans()
    db = sqlite3.connect(f"file:{WAF_DB}/block_ips.db?mode=ro", uri=True)
    configure_sqlite(db)
    db.execute(f"ATTACH DATABASE '{WAF_DB}/ips.db' AS ips")
    total = db.execute("SELECT COUNT(*) FROM block_ips").fetchone()[0]
    rows = db.execute(f"SELECT b.*, i.value as ip FROM block_ips b LEFT JOIN ips.ips i ON i.id=b.ip_id ORDER BY b.id DESC LIMIT {limit} OFFSET {(page-1)*limit}").fetchall()
    db.close()
    return {"total": total, "page": page, "limit": limit, "pages": max(1, (total+limit-1)//limit), "data": [dict(r) for r in rows]}

@app.post("/api/unblock")
async def unblock(request: Request):
    body = await request.json()
    db = sqlite3.connect(f"{WAF_DB}/block_ips.db")
    db.execute(f"ATTACH DATABASE '{WAF_DB}/ips.db' AS ips")
    row = db.execute(
        "SELECT i.value FROM block_ips b LEFT JOIN ips.ips i ON i.id=b.ip_id WHERE b.id=?",
        (body["id"],),
    ).fetchone()
    db.execute("DELETE FROM block_ips WHERE id=?", (body["id"],))
    db.commit(); db.close()
    changed = _remove_ip_ban_type(row[0], "temporary", block_id=body["id"]) if row and row[0] else False
    result = nginx_reload() if changed else {}
    return {**{"ok": True, "message": "已解除临时封禁"}, **result}


def _block_ip_sql():
    return "INSERT INTO block_ips (ip_id, is_block, blocking_time, attack_log_id, create_date) VALUES (?, 1, ?, ?, datetime('now', 'localtime'))"


@app.post("/api/log_ban")
async def log_ban(request: Request):
    body = await request.json()
    ip = str(body.get("ip", "")).strip()
    log_id = int(body.get("log_id") or 0)
    banned = bool(body.get("banned", True))
    ban_type = body.get("ban_type", "temporary")
    if not ip:
        raise HTTPException(400, "日志没有有效 IP")
    if ban_type not in ("temporary", "permanent"):
        raise HTTPException(400, "无效的封禁类型")

    rules = _read_blacklist_file("ipBlack")
    is_temporary = ban_type == "temporary"
    matching_temporary_block_ids = [
        _temporary_rule_block_id(rule) for rule in rules
        if _ip_rule_value(rule) == ip and _is_temporary_ip_rule(rule)
    ]
    matching_temporary_block_ids = [block_id for block_id in matching_temporary_block_ids if block_id]
    rules = [
        rule for rule in rules
        if not (_ip_rule_value(rule) == ip and _is_temporary_ip_rule(rule) == is_temporary)
    ]
    bantime = max(1, int(load_autoban_config().get("bantime", 3600)))
    temporary_block_id = None
    if is_temporary:
        db = sqlite3.connect(f"{WAF_DB}/ips.db")
        row = db.execute("SELECT id FROM ips WHERE value=?", (ip,)).fetchone()
        db.close()
        if not row:
            raise HTTPException(404, "IP 索引不存在")
        ip_id = row[0]
        db = sqlite3.connect(f"{WAF_DB}/block_ips.db")
        temporary_block_id = matching_temporary_block_ids[0] if matching_temporary_block_ids else None
        if matching_temporary_block_ids:
            placeholders = ",".join("?" for _ in matching_temporary_block_ids)
            db.execute(f"DELETE FROM block_ips WHERE id IN ({placeholders})", tuple(matching_temporary_block_ids))
        if banned:
            cursor = db.execute(_block_ip_sql(), (ip_id, bantime, log_id))
            temporary_block_id = cursor.lastrowid
        db.commit(); db.close()

    if banned:
        rule = _make_temporary_ip_rule(ip, int(time.time()) + bantime, temporary_block_id) if is_temporary else _make_ip_rule(ip)
        rules.append(rule)
    _write_blacklist_file("ipBlack", rules)

    label = "临时封禁" if is_temporary else "永久黑名单"
    action = "已启用" if banned else "已解除"
    return {**{"ok": True, "message": f"{label}{action}: {ip}"}, **nginx_reload()}

def _attack_map_sql():
    return """
        SELECT i.value as ip, COUNT(a.id) as count, MAX(a.localtime) as last_time
        FROM ip.ips i JOIN attack_logs a ON a.ip_id=i.id GROUP BY i.id ORDER BY count DESC LIMIT 200
    """

# ── API: 拦截地图 ─────────────────────────────────
@app.get("/api/map")
async def attack_map():
    db = db_connect(["ip"])
    rows = db.execute(_attack_map_sql()).fetchall()
    db.close()
    # 批量 GeoIP
    ips = [r["ip"] for r in rows]
    geo_data = {}
    import urllib.request
    for chunk in [ips[i:i+100] for i in range(0, len(ips), 100)]:
        try:
            req = urllib.request.Request("http://ip-api.com/batch", data=json.dumps([{"query": ip} for ip in chunk]).encode(),
                headers={"Content-Type": "application/json"})
            resp = json.loads(urllib.request.urlopen(req, timeout=10).read())
            for item in resp:
                if item.get("status") == "success":
                    geo_data[item["query"]] = item
        except: pass
    points = []
    for r in rows:
        g = geo_data.get(r["ip"])
        if g:
            points.append({"ip": r["ip"], "lat": g["lat"], "lon": g["lon"], "country": g["country"],
                "countryCode": g.get("countryCode", ""), "region": g.get("regionName", ""), "city": g.get("city",""), "count": r["count"], "last_time": r["last_time"]})
    return {"points": points}

# ── API: 地理位置封禁 ─────────────────────────────
@app.get("/api/geo_config")
async def geo_get():
    g = waf_read_json(os.path.join(WAF_CONF, "global.json"))
    return g.get("geoRestrict", {}) if g else {}

@app.post("/api/geo_config")
async def geo_set(request: Request):
    body = await request.json()
    g = waf_read_json(os.path.join(WAF_CONF, "global.json"))
    if not g: raise HTTPException(500, "无法读取配置")
    g["geoRestrict"]["state"] = body.get("state", "off")
    g["geoRestrict"]["action"] = body.get("action", "deny")
    g["geoRestrict"]["rules"] = body.get("rules", [])
    waf_write_json(os.path.join(WAF_CONF, "global.json"), g)
    return {**{"ok": True, "message": "已保存"}, **nginx_reload()}

# ── API: 规则汇总 ─────────────────────────────────
@app.get("/api/rules")
async def rules_get():
    g = waf_read_json(os.path.join(WAF_CONF, "global.json"))
    rules = {}
    for k in RULE_KEYS:
        if k in g: rules[k] = g[k]
    rules["waf"] = g.get("waf", {})
    rules["cdn"] = g.get("cdn", {})
    return rules

# ── API: 规则开关 ─────────────────────────────────
@app.post("/api/rule_toggle")
async def rule_toggle(request: Request):
    body = await request.json()
    g = waf_read_json(os.path.join(WAF_CONF, "global.json"))
    if not g or body["rule"] not in g: raise HTTPException(404, "规则不存在")
    g[body["rule"]]["state"] = body["state"]
    waf_write_json(os.path.join(WAF_CONF, "global.json"), g)
    return {**{"ok": True, "message": "已更新"}, **nginx_reload()}

# ── API: CC 防护配置 ──────────────────────────────
@app.post("/api/cc_config")
async def cc_config(request: Request):
    body = await request.json()
    g = waf_read_json(os.path.join(WAF_CONF, "global.json"))
    if not g: raise HTTPException(500, "无法读取配置")
    for k in ["state","threshold","duration","ipBlockTime"]:
        if k in body: g["cc"][k] = int(body[k]) if k != "state" else body[k]
    waf_write_json(os.path.join(WAF_CONF, "global.json"), g)
    return {**{"ok": True, "message": "已保存"}, **nginx_reload()}

# ── API: IP 黑/白名单 ─────────────────────────────
def _read_blacklist_file(name):
    """读取 ipBlack/ipWhite.json，兼容 1Panel 对象规则和早期字符串规则。"""
    data = waf_read_json(os.path.join(WAF_RULES, f"{name}.json"))
    if data is None: return []
    rules = data if isinstance(data, list) else data.get("rules", []) if isinstance(data, dict) else []
    return [_normalize_ip_rule(r) for r in rules if _normalize_ip_rule(r)]

def _write_blacklist_file(name, rules):
    """写入 1Panel 原生规则格式: {rules:[{type, ipv4/ipv6/ipGroup/ipStart/ipEnd}]}。"""
    waf_write_json(os.path.join(WAF_RULES, f"{name}.json"), {"rules": rules})

def _normalize_ip_rule(rule):
    if isinstance(rule, str):
        return _make_ip_rule(rule)
    if not isinstance(rule, dict):
        return None
    typ = rule.get("type")
    if typ == "ipv4" and rule.get("ipv4"):
        return _complete_ip_rule({**rule, "type": "ipv4", "ipv4": rule["ipv4"].strip()})
    if typ == "ipv6" and rule.get("ipv6"):
        return _complete_ip_rule({**rule, "type": "ipv6", "ipv6": rule["ipv6"].strip()})
    if typ == "ipArr" and rule.get("ipStart") and rule.get("ipEnd"):
        return _complete_ip_rule({**rule, "type": "ipArr", "ipStart": rule["ipStart"].strip(), "ipEnd": rule["ipEnd"].strip()})
    if typ == "ipGroup" and rule.get("ipGroup"):
        return _complete_ip_rule({**rule, "type": "ipGroup", "ipGroup": rule["ipGroup"].strip()})
    for key in ("ipv4", "ipv6", "ipGroup"):
        if rule.get(key):
            return _make_ip_rule(rule[key])
    return None

def _make_ip_rule(value):
    value = str(value).strip()
    if not value: return None
    if "-" in value:
        start, end = [x.strip() for x in value.split("-", 1)]
        return _complete_ip_rule({"type": "ipArr", "ipStart": start, "ipEnd": end})
    if ":" in value:
        return _complete_ip_rule({"type": "ipv6", "ipv6": value}) if "/" not in value else _complete_ip_rule({"type": "ipGroup", "ipGroup": value})
    if "/" in value:
        return _complete_ip_rule({"type": "ipGroup", "ipGroup": value})
    return _complete_ip_rule({"type": "ipv4", "ipv4": value})

def _complete_ip_rule(rule):
    full = {
        "name": rule.get("name", ""),
        "state": rule.get("state") or "on",
        "type": rule.get("type", "ipv4"),
        "ipv4": rule.get("ipv4", ""),
        "ipv6": rule.get("ipv6", ""),
        "ipStart": rule.get("ipStart", ""),
        "ipEnd": rule.get("ipEnd", ""),
        "ipGroup": rule.get("ipGroup", ""),
        "description": rule.get("description", ""),
    }
    return full

def _ip_rule_value(rule):
    rule = _normalize_ip_rule(rule)
    if not rule: return ""
    if rule["type"] in ("ipv4", "ipv6"): return rule[rule["type"]]
    if rule["type"] == "ipGroup": return rule["ipGroup"]
    if rule["type"] == "ipArr": return f'{rule["ipStart"]}-{rule["ipEnd"]}'
    return ""


def _make_temporary_ip_rule(ip, expires_at, block_id=None):
    rule = _make_ip_rule(ip)
    rule["name"] = "waf-panel-temporary"
    suffix = f" block_id={int(block_id)}" if block_id else ""
    rule["description"] = f"temporary-ban expires_at={int(expires_at)}{suffix}"
    return rule


def _is_temporary_ip_rule(rule):
    return isinstance(rule, dict) and rule.get("name") == "waf-panel-temporary"


def _temporary_rule_expiry(rule):
    if not _is_temporary_ip_rule(rule): return 0
    marker = "expires_at="
    description = rule.get("description", "")
    try:
        return int(description.split(marker, 1)[1].split()[0])
    except (IndexError, ValueError):
        return 0


def _temporary_rule_block_id(rule):
    if not _is_temporary_ip_rule(rule): return 0
    marker = "block_id="
    description = rule.get("description", "")
    try:
        return int(description.split(marker, 1)[1].split()[0])
    except (IndexError, ValueError):
        return 0


def _ip_ban_states(rules, ip):
    matching = [rule for rule in rules if _ip_rule_value(rule) == ip and rule.get("state", "on") != "off"]
    return {
        "temporary": any(_is_temporary_ip_rule(rule) for rule in matching),
        "permanent": any(not _is_temporary_ip_rule(rule) for rule in matching),
    }


def _filter_expired_temporary_rules(rules, now=None):
    now = int(time.time()) if now is None else int(now)
    expired_ips = {
        _ip_rule_value(rule) for rule in rules
        if _is_temporary_ip_rule(rule) and _temporary_rule_expiry(rule) <= now
    }
    kept = [
        rule for rule in rules
        if not (_is_temporary_ip_rule(rule) and _temporary_rule_expiry(rule) <= now)
    ]
    return kept, expired_ips


def _remove_ip_ban_type(ip, ban_type, block_id=None):
    temporary = ban_type == "temporary"
    rules = _read_blacklist_file("ipBlack")
    kept = [
        rule for rule in rules
        if not (
            _ip_rule_value(rule) == ip
            and _is_temporary_ip_rule(rule) == temporary
            and (not temporary or block_id is None or _temporary_rule_block_id(rule) == int(block_id))
        )
    ]
    if len(kept) == len(rules): return False
    _write_blacklist_file("ipBlack", kept)
    return True


def _cleanup_expired_temporary_bans():
    rules = _read_blacklist_file("ipBlack")
    expired_rules = [
        rule for rule in rules
        if _is_temporary_ip_rule(rule) and _temporary_rule_expiry(rule) <= int(time.time())
    ]
    kept, expired_ips = _filter_expired_temporary_rules(rules)
    if not expired_ips: return False
    _write_blacklist_file("ipBlack", kept)
    block_ids = [_temporary_rule_block_id(rule) for rule in expired_rules]
    block_ids = [block_id for block_id in block_ids if block_id]
    if block_ids:
        db = sqlite3.connect(f"{WAF_DB}/block_ips.db")
        placeholders = ",".join("?" for _ in block_ids)
        db.execute(f"DELETE FROM block_ips WHERE id IN ({placeholders})", tuple(block_ids))
        db.commit(); db.close()
    nginx_reload()
    return True


async def _temporary_ban_cleanup_loop():
    while True:
        await asyncio.sleep(30)
        try:
            _cleanup_expired_temporary_bans()
        except Exception:
            pass


@app.on_event("startup")
async def start_temporary_ban_cleanup():
    asyncio.create_task(_temporary_ban_cleanup_loop())


def _set_ip_rule_state(name, ip, state, temporary=None):
    data = _read_blacklist_file(name)
    changed = False
    for rule in data:
        type_matches = temporary is None or _is_temporary_ip_rule(rule) == temporary
        if _ip_rule_value(rule) == ip and type_matches:
            rule["state"] = "on" if state == "on" else "off"
            changed = True
    if changed:
        _write_blacklist_file(name, data)
    return changed

@app.get("/api/blacklist")
async def blacklist_get():
    black_rules = [rule for rule in _read_blacklist_file("ipBlack") if not _is_temporary_ip_rule(rule)]
    return {
        "ipBlack": black_rules,
        "ipWhite": _read_blacklist_file("ipWhite"),
    }

@app.post("/api/blacklist_add")
async def blacklist_add(request: Request):
    body = await request.json()
    ip = body["ip"].strip()
    rule = _make_ip_rule(ip)
    if not rule: raise HTTPException(400, "IP 不能为空")
    lst = "ipWhite" if body.get("type") == "white" else "ipBlack"
    data = _read_blacklist_file(lst)
    values = {_ip_rule_value(x) for x in data if lst != "ipBlack" or not _is_temporary_ip_rule(x)}
    if _ip_rule_value(rule) not in values:
        data.append(rule); _write_blacklist_file(lst, data)
    return {**{"ok": True, "message": f"已添加 {ip}"}, **nginx_reload()}

@app.post("/api/blacklist_remove")
async def blacklist_remove(request: Request):
    body = await request.json()
    ip = body["ip"].strip()
    lst = "ipWhite" if body.get("type") == "white" else "ipBlack"
    data = [
        rule for rule in _read_blacklist_file(lst)
        if not (_ip_rule_value(rule) == ip and (lst != "ipBlack" or not _is_temporary_ip_rule(rule)))
    ]
    _write_blacklist_file(lst, data)
    return {**{"ok": True, "message": f"已移除 {ip}"}, **nginx_reload()}

@app.post("/api/blacklist_state")
async def blacklist_state(request: Request):
    body = await request.json()
    ip = body["ip"].strip()
    state = "on" if body.get("state") == "on" else "off"
    lst = "ipWhite" if body.get("type") == "white" else "ipBlack"
    if not _set_ip_rule_state(lst, ip, state, temporary=False if lst == "ipBlack" else None):
        raise HTTPException(404, "规则不存在")
    return {**{"ok": True, "message": "状态已更新"}, **nginx_reload()}

# ── API: ASN 查询 ─────────────────────────────────
@app.get("/api/asn_lookup")
async def asn_lookup(asn: str):
    """根据 ASN 查询 IP 范围（使用 RIPE stat API）"""
    asn_num = asn.strip().upper().replace("AS", "")
    if not asn_num.isdigit(): raise HTTPException(400, "无效的 ASN 格式，例如: AS4134 或 4134")
    try:
        import urllib.request
        # RIPE stat API - 免费、不限速
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn_num}"
        req = urllib.request.Request(url, headers={"User-Agent": "WAF-Panel/1.0"})
        resp = json.loads(urllib.request.urlopen(req, timeout=15).read())
        prefixes = []
        for p in resp.get("data", {}).get("prefixes", []):
            prefixes.append({"prefix": p["prefix"], "description": ""})
        # 获取 ASN 名称
        url2 = f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn_num}"
        req2 = urllib.request.Request(url2, headers={"User-Agent": "WAF-Panel/1.0"})
        try:
            resp2 = json.loads(urllib.request.urlopen(req2, timeout=10).read())
            name = resp2.get("data", {}).get("holder", f"AS{asn_num}")
        except: name = f"AS{asn_num}"
        return {"asn": f"AS{asn_num}", "name": name, "prefixes": prefixes, "count": len(prefixes)}
    except Exception as e:
        raise HTTPException(500, f"ASN 查询失败: {str(e)}")

@app.post("/api/asn_block")
async def asn_block(request: Request):
    """将 ASN 的所有 IP 范围加入黑名单"""
    body = await request.json()
    prefixes = body.get("prefixes", [])
    added = 0
    data = _read_blacklist_file("ipBlack")
    values = {_ip_rule_value(x) for x in data}
    for p in prefixes:
        prefix = p["prefix"] if isinstance(p, dict) else str(p)
        rule = _make_ip_rule(prefix)
        if rule and _ip_rule_value(rule) not in values:
            data.append(rule)
            values.add(_ip_rule_value(rule))
            added += 1
    _write_blacklist_file("ipBlack", data)
    return {**{"ok": True, "message": f"已添加 {added} 个 IP 范围", "added": added}, **nginx_reload()}

# ── API: 拦截页面管理 ─────────────────────────────
@app.get("/api/pages")
async def pages_list():
    pages = []
    for f in os.listdir(WAF_DEFAULT):
        if f.endswith(".html"):
            p = os.path.join(WAF_DEFAULT, f)
            pages.append({"name": f, "size": os.path.getsize(p), "mtime": os.path.getmtime(p)})
    return {"pages": pages}

@app.get("/api/page_get")
async def page_get(name: str):
    path = os.path.join(WAF_DEFAULT, os.path.basename(name))
    if not os.path.exists(path): raise HTTPException(404, "文件不存在")
    with open(path) as f: return {"name": name, "content": f.read()}

@app.post("/api/page_save")
async def page_save(request: Request):
    body = await request.json()
    path = os.path.join(WAF_DEFAULT, os.path.basename(body["name"]))
    if not os.path.exists(path): raise HTTPException(404, "文件不存在")
    with open(path, 'w') as f: f.write(body["content"])
    return {**{"ok": True, "message": "已保存"}, **nginx_reload()}

# ── API: 自动封禁 / fail2ban 联动 ──────────────────
@app.get("/api/autoban_config")
async def autoban_config_get():
    cfg = load_autoban_config()
    status = fail2ban_status(cfg.get("jail_name"))
    return {"config": cfg, "missing_filters": missing_jail_filters(cfg), "status": status, "detected_logpaths": detect_default_logpaths(), "main_jail_generated": main_jail_generated()}

@app.get("/api/autoban_detect_logpaths")
async def autoban_detect_logpaths():
    paths = detect_default_logpaths()
    return {"ok": True, "detected_logpaths": paths}

@app.post("/api/autoban_config")
async def autoban_config_set(request: Request):
    body = await request.json()
    try:
        cfg = apply_autoban_config(body)
    except RuntimeError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True, "message": "已保存自动封禁配置", "config": cfg}

@app.get("/api/autoban/catalog")
@app.get("/api/autoban_catalog")
async def autoban_catalog():
    cfg = load_autoban_config()
    owned = {item["name"]: item for item in cfg["custom_filters"]}
    references = {}
    for jail in cfg["jails"]:
        references.setdefault(jail["filter"], []).append(jail["name"])
    names = sorted(set(installed_filter_names()) | set(owned))
    return {
        "filters": [
            {
                "name": name,
                "owner": "panel" if name in owned else "system",
                "used_by": sorted(references.get(name, [])),
                **({"definition": owned[name]} if name in owned else {}),
            }
            for name in names
        ]
    }


@app.post("/api/autoban/validate")
@app.post("/api/autoban_validate")
async def autoban_validate(request: Request):
    body = await request.json()
    previous = load_autoban_config()
    try:
        cfg = validate_autoban_config(body, panel_owned={item["name"] for item in previous["custom_filters"]})
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True, "config": cfg, "message": "草稿校验通过"}


@app.post("/api/autoban/preview")
@app.post("/api/autoban_preview")
async def autoban_preview(request: Request):
    body = await request.json()
    previous = load_autoban_config()
    try:
        cfg = validate_autoban_config(body, panel_owned={item["name"] for item in previous["custom_filters"]})
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, str(exc))
    files = generate_fail2ban_files(cfg)
    return {"ok": True, "jail_local": files["managed_jails"], "filters": generate_custom_filter_files(cfg)}


@app.get("/api/autoban/jails/{name}/status")
@app.get("/api/autoban_jails/{name}/status")
async def autoban_jail_status(name: str):
    cfg = load_autoban_config()
    managed = {cfg["jail_name"]} | {jail["name"] for jail in cfg["jails"]}
    if name not in managed:
        raise HTTPException(404, "Jail 不受本面板管理")
    return fail2ban_jail_status(name)


@app.post("/api/autoban/filters/test")
@app.post("/api/autoban_filter_test")
async def autoban_filter_test(request: Request):
    body = await request.json()
    try:
        return test_filter_definition(body.get("filter") or {}, str(body.get("sample") or ""))
    except (OSError, TypeError, ValueError) as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/autoban_restart")
async def autoban_restart():
    return restart_fail2ban()

@app.get("/api/autoban_status")
async def autoban_status():
    cfg = load_autoban_config()
    return fail2ban_status(cfg.get("jail_name"))

@app.post("/api/autoban_ban")
async def autoban_ban(request: Request):
    body = await request.json()
    ip = body.get("ip", "").strip()
    if not ip: raise HTTPException(400, "IP 不能为空")
    cfg = load_autoban_config()
    jail = cfg.get("jail_name", "waf-panel-autoban")
    merged = apply_jail_waf_ban(ip)
    if not merged.get("ok"):
        raise HTTPException(500, merged.get("message") or "写入临时封禁失败")
    out = subprocess.run(["fail2ban-client", "set", jail, "banip", ip], capture_output=True, text=True)
    return {
        "ok": True,
        "message": f"已临时封禁: {ip}",
        "output": (out.stdout + out.stderr).strip(),
        "fail2ban_ok": out.returncode == 0,
        "waf": merged,
    }

@app.post("/api/autoban_unban")
async def autoban_unban(request: Request):
    body = await request.json()
    ip = body.get("ip", "").strip()
    if not ip: raise HTTPException(400, "IP 不能为空")
    cfg = load_autoban_config()
    jail = cfg.get("jail_name", "waf-panel-autoban")
    merged = apply_jail_waf_unban(ip)
    if not merged.get("ok"):
        raise HTTPException(500, merged.get("message") or "解除临时封禁失败")
    out = subprocess.run(["fail2ban-client", "set", jail, "unbanip", ip], capture_output=True, text=True)
    return {
        "ok": True,
        "message": f"已解除临时封禁: {ip}",
        "output": (out.stdout + out.stderr).strip(),
        "fail2ban_ok": out.returncode == 0,
        "waf": merged,
    }

# ── API: Nginx 重载 ───────────────────────────────
@app.post("/api/reload")
async def reload():
    return nginx_reload()
