"""Single writer, durable SQLite, idempotent inserts and integrity checks."""
import os,sqlite3,json
from pathlib import Path
from uuid import uuid4
from .schemas import Observation,canonical,digest,utcnow,strict_json
MAX_ROWS=2000
MAX_PAGES=8192 # 4096 bytes per page = 32 MiB, excluding transient rollback journal
MAX_EVENT=4096
class Store:
    def __init__(self,path,*,limit=MAX_ROWS,binding="lab"):
        self.path=Path(path);self.limit=limit
        if not 1<=limit<=MAX_ROWS:raise ValueError("Bad row limit")
        self.conn=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=DELETE");self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA page_size=4096")
        if self.conn.execute("PRAGMA page_size").fetchone()[0]!=4096:raise ValueError("Unexpected page size")
        self.conn.execute(f"PRAGMA max_page_count={MAX_PAGES}")
        if self.conn.execute("PRAGMA page_count").fetchone()[0]>MAX_PAGES:raise ValueError("Database exceeds bound")
        self.conn.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.conn.execute("CREATE TABLE IF NOT EXISTS events (origin TEXT NOT NULL,event_id TEXT NOT NULL,body TEXT NOT NULL,sha256 TEXT NOT NULL,PRIMARY KEY(origin,event_id))")
        self.conn.execute("INSERT OR IGNORE INTO metadata VALUES ('store_id',?)",(str(uuid4()),))
        self.conn.execute("INSERT OR IGNORE INTO metadata VALUES ('binding',?)",(binding,))
        if self.conn.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0]!=binding:raise ValueError("Database belongs to different plan")
        if self.conn.execute("PRAGMA integrity_check").fetchone()!=("ok",):raise ValueError("SQLite integrity check failed")
        self.read_all()
    @property
    def store_id(self):return self.conn.execute("SELECT value FROM metadata WHERE key='store_id'").fetchone()[0]
    def put(self,events):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            count=self.conn.execute("SELECT count(*) FROM events").fetchone()[0];new=0
            for e in events:
                body=canonical(e.model_dump(mode="json"));h=e.hash
                if len(body.encode())>MAX_EVENT:raise ValueError("Observation exceeds bound")
                prev=self.conn.execute("SELECT body,sha256 FROM events WHERE origin=? AND event_id=?",(e.origin,e.event_id)).fetchone()
                if prev is not None:
                    if prev!=(body,h):raise ValueError("Conflicting duplicate observation")
                    continue
                if count+new>=self.limit:raise ValueError("Store capacity reached; export and review")
                self.conn.execute("INSERT INTO events VALUES (?,?,?,?)",(e.origin,e.event_id,body,h));new+=1
            self.conn.execute("COMMIT");return new
        except BaseException:
            self.conn.execute("ROLLBACK");raise
    def read_all(self):
        rows=self.conn.execute("SELECT origin,event_id,body,sha256 FROM events ORDER BY origin,event_id LIMIT ?",(self.limit+1,)).fetchall()
        if len(rows)>self.limit:raise ValueError("Store exceeds configured cap")
        out=[]
        for origin,event_id,body,h in rows:
            if len(body.encode())>MAX_EVENT:raise ValueError("Stored body exceeds bound")
            e=Observation.model_validate_json(body,strict=True)
            if (e.origin,e.event_id,e.hash)!=(origin,event_id,h) or canonical(e.model_dump(mode="json"))!=body:raise ValueError("Evidence integrity failure")
            out.append(e)
        return out
    def close(self):self.conn.close()
def write_snapshot(path,payload):
    path=Path(path);raw=canonical({"payload":payload,"sha256":digest(payload)})
    if len(raw.encode())>12*1024*1024:raise ValueError("Snapshot exceeds bound")
    tmp=path.with_suffix(".tmp")
    with tmp.open("w",encoding="utf-8") as f:
        f.write(raw+"\n");f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    fd=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
def verify_snapshot(raw):
    if len(raw.encode())>12*1024*1024:raise ValueError("Snapshot oversized")
    x=strict_json(raw.encode(),12*1024*1024)
    if set(x)!={"payload","sha256"} or digest(x["payload"])!=x["sha256"]:raise ValueError("Snapshot digest mismatch")
    return x["payload"]
