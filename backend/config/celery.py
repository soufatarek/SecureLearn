import os

from celery import Celery
from celery.signals import task_postrun, task_prerun

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.prod")

app = Celery("securelearn")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()  # finds apps/<app>/tasks.py


def clear_rls_user_signal(**_kwargs):
    """DB connections persist across tasks (CONN_MAX_AGE), so one task's RLS user must never reach the next."""
    from apps.core.db import clear_rls_user

    clear_rls_user()


task_prerun.connect(clear_rls_user_signal, weak=False, dispatch_uid="securelearn.clear_rls_user.prerun")
task_postrun.connect(clear_rls_user_signal, weak=False, dispatch_uid="securelearn.clear_rls_user.postrun")
