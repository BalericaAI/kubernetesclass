"""Durable at-most-one logical provider invocation per role; fail closed after ambiguous crash."""
import sqlite3
from pathlib import Path
from .contracts import Assessment,ROLES,canonical
from .catalog import validate_selection,prompt
class Ledger:
    def __init__(self,path,spec):
        self.path=Path(path);self.spec=spec
        with self.conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS bindings (run_id TEXT PRIMARY KEY, binding TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS calls (run_id TEXT, role TEXT, output TEXT, PRIMARY KEY(run_id,role))")
            c.execute("INSERT OR IGNORE INTO bindings VALUES (?,?)",(spec.run_id,spec.binding))
            if c.execute("SELECT binding FROM bindings WHERE run_id=?",(spec.run_id,)).fetchone()[0]!=spec.binding:raise ValueError("Run ID already bound to another input/provider")
    def conn(self):
        from contextlib import contextmanager
        @contextmanager
        def session():
            db=sqlite3.connect(self.path,timeout=5)
            try:
                with db:yield db
            finally:db.close()
        return session()
    def get(self,role):
        with self.conn() as c:row=c.execute("SELECT output FROM calls WHERE run_id=? AND role=?",(self.spec.run_id,role)).fetchone()
        if row is None:return None
        return Assessment(role=role,status="interrupted",choices=[]) if row[0] is None else Assessment.model_validate_json(row[0])
    def complete(self,role,provider,previous):
        if role not in ROLES:raise ValueError("unknown role")
        with self.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("SELECT output FROM calls WHERE run_id=? AND role=?",(self.spec.run_id,role)).fetchone()
            if row is not None:return Assessment(role=role,status="interrupted",choices=[]) if row[0] is None else Assessment.model_validate_json(row[0])
            # Commit the reservation BEFORE an external call. Never retry an ambiguous result.
            c.execute("INSERT INTO calls VALUES (?,?,NULL)",(self.spec.run_id,role))
        try:
            result=provider.complete(prompt(role,self.spec.evidence,previous))
        except Exception:
            a=Assessment(role=role,status="provider_unavailable",choices=[])
        else:
            try:a=Assessment(role=role,status="ok",choices=validate_selection(role,self.spec.evidence,result).choices)
            except (ValueError,TypeError):a=Assessment(role=role,status="invalid_output",choices=[])
        with self.conn() as c:
            c.execute("UPDATE calls SET output=? WHERE run_id=? AND role=? AND output IS NULL",(a.model_dump_json(),self.spec.run_id,role))
        return a
    def count(self):
        with self.conn() as c:return c.execute("SELECT COUNT(*) FROM calls WHERE run_id=?",(self.spec.run_id,)).fetchone()[0]
