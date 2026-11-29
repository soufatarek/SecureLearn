"""Postgres row-level security (RLS) session context.

RLS policies on submissions, quiz_attempts and messages read the GUC
``app.current_user_id`` through the SQL function ``app_current_user_id()``
(created in core migration 0001). The web tier sets it per request in
DatabaseUserContextMiddleware; Celery tasks and management commands that touch
those tables as a user must wrap work in ``rls_user(user_id)``.

If the GUC is empty, the policies match no rows for lms_app (fail closed).
Migrations run as the table owner (lms_migrate), to which RLS does not apply.
"""

from __future__ import annotations

import contextlib

from django.db import DatabaseError, connections

GUC_NAME = "app.current_user_id"


def _is_postgres(alias: str = "default") -> bool:
    return connections[alias].vendor == "postgresql"


def set_rls_user(user_id, alias: str = "default") -> None:
    if not _is_postgres(alias):
        return
    with connections[alias].cursor() as cursor:
        cursor.execute("SELECT set_config(%s, %s, false)", [GUC_NAME, str(user_id) if user_id else ""])


def clear_rls_user(alias: str = "default") -> None:
    if not _is_postgres(alias):
        return
    conn = connections[alias]
    if conn.connection is None:  # nothing opened, nothing to clear
        return
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT set_config(%s, '', false)", [GUC_NAME])
    except DatabaseError:
        # Connection unusable (e.g. aborted transaction): dropping it also drops the GUC.
        conn.close()


@contextlib.contextmanager
def rls_user(user_id, alias: str = "default"):
    set_rls_user(user_id, alias)
    try:
        yield
    finally:
        clear_rls_user(alias)
