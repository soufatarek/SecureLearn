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
import logging

from django.db import Error, connections

GUC_NAME = "app.current_user_id"
logger = logging.getLogger(__name__)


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
    if conn.in_atomic_block:
        # A session-level set_config inside a transaction is undone by ROLLBACK, so the clear may not stick.
        logger.warning("clear_rls_user called inside an atomic block; a rollback can restore the previous RLS user")
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT set_config(%s, '', false)", [GUC_NAME])
    except Error:
        # Connection unusable (aborted transaction, closed by the server): dropping it also drops the GUC. Error, not
        # only DatabaseError: InterfaceError (connection already closed) is a sibling class.
        conn.close()


@contextlib.contextmanager
def rls_user(user_id, alias: str = "default"):
    set_rls_user(user_id, alias)
    try:
        yield
    finally:
        clear_rls_user(alias)
