"""Local-demo security telemetry. Never stores request bodies or credentials."""
import hashlib
import json
import threading
import time
from collections import OrderedDict, deque
from . import db

_lock = threading.Lock()
_attempts = OrderedDict()

def schema(conn):
    conn.execute('CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY, category TEXT NOT NULL, simulated INTEGER NOT NULL, created_at TEXT NOT NULL)')
    conn.execute('CREATE TABLE IF NOT EXISTS audit_integrity (audit_id INTEGER PRIMARY KEY, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL)')

def digest(row, previous):
    return hashlib.sha256((previous + json.dumps(dict(row), sort_keys=True, separators=(',', ':'))).encode()).hexdigest()

def seal(conn):
    schema(conn)
    last = conn.execute('SELECT * FROM audit_integrity ORDER BY audit_id DESC LIMIT 1').fetchone()
    previous = last['entry_hash'] if last else '0' * 64
    for row in conn.execute('SELECT * FROM audit_events WHERE id>? ORDER BY id', (last['audit_id'] if last else 0,)).fetchall():
        current = digest(row, previous)
        conn.execute('INSERT INTO audit_integrity VALUES (?,?,?)', (row['id'], previous, current))
        previous = current

def verify(conn):
    schema(conn)
    previous = '0' * 64
    rows = conn.execute('SELECT * FROM audit_events ORDER BY id').fetchall()
    links = conn.execute('SELECT * FROM audit_integrity ORDER BY audit_id').fetchall()
    valid = len(rows) == len(links)
    for row, link in zip(rows, links):
        current = digest(row, previous)
        valid = valid and row['id'] == link['audit_id'] and link['previous_hash'] == previous and link['entry_hash'] == current
        previous = current
    return dict(valid=bool(valid), entries=len(rows), scope='Local hash chain; not an external or signed integrity anchor')

def event(category, simulated=False):
    with db.connect() as conn:
        schema(conn)
        conn.execute('INSERT INTO security_events(category,simulated,created_at) VALUES (?,?,?)', (category, int(simulated), db.now()))
        conn.execute('DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 1000)')

def login_allowed(client):
    """20 attempts/minute/client; bounded process-local state, including failures."""
    key = hashlib.sha256(client.encode()).hexdigest()
    now = time.monotonic()
    with _lock:
        attempts = _attempts.pop(key, deque())
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()
        allowed = len(attempts) < 20
        if allowed:
            attempts.append(now)
        _attempts[key] = attempts
        while len(_attempts) > 4096:
            _attempts.popitem(last=False)
        return allowed
