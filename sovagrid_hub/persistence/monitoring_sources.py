# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Revisioned, unique bindings to an installation-trusted metrics source."""

from ..detailed_monitoring import DetailedMonitoringError


def migrate_monitoring_sources(db):
    db.execute("""CREATE TABLE IF NOT EXISTS detailed_monitoring_bindings(
        server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        source_id TEXT, target TEXT, source_fingerprint TEXT,
        CHECK((source_id IS NULL AND target IS NULL AND source_fingerprint IS NULL)
           OR (source_id IS NOT NULL AND target IS NOT NULL AND source_fingerprint IS NOT NULL)),
        UNIQUE(source_id,target))""")


class MonitoringSourcesStore:
    @staticmethod
    def _monitoring_binding_row(db, server_id):
        if db.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone() is None:
            raise DetailedMonitoringError(404, "Server not found")
        row = db.execute("""SELECT revision,source_id,target,source_fingerprint
            FROM detailed_monitoring_bindings WHERE server_id=?""", (server_id,)).fetchone()
        return (dict(row) if row else
                {"revision": 0, "source_id": None, "target": None, "source_fingerprint": None})

    def detailed_monitoring_binding(self, server_id, session_token=None):
        with self.connection() as db:
            db.execute("BEGIN")
            if session_token is not None:
                self._require_unrestricted_admin(db, session_token)
            return self._monitoring_binding_row(db, server_id)

    def save_detailed_monitoring_binding(self, server_id, revision, source_id, target,
                                         source_fingerprint, *, session_token):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            actor = self._require_unrestricted_admin(db, session_token)
            current = self._monitoring_binding_row(db, server_id)
            if current["revision"] != revision:
                raise DetailedMonitoringError(409, "Monitoring binding changed")
            if source_id is not None and db.execute("""SELECT 1 FROM detailed_monitoring_bindings
                WHERE source_id=? AND target=? AND server_id<>?""", (source_id, target, server_id)).fetchone():
                raise DetailedMonitoringError(409, "Monitoring target is already bound")
            next_revision = revision + 1
            db.execute("""INSERT INTO detailed_monitoring_bindings VALUES (?,?,?,?,?)
                ON CONFLICT(server_id) DO UPDATE SET revision=excluded.revision,
                source_id=excluded.source_id,target=excluded.target,
                source_fingerprint=excluded.source_fingerprint""",
                       (server_id, next_revision, source_id, target, source_fingerprint))
            self._audit_account(db, actor, "detailed_monitoring_binding_changed", server_id,
                                details={"source_id": source_id, "revision": next_revision})
            return {"revision": next_revision, "source_id": source_id,
                    "target": target, "source_fingerprint": source_fingerprint}
