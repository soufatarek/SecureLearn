import logging

from django.apps import AppConfig


class CoreConfig(AppConfig):
    name = "apps.core"
    label = "core"
    verbose_name = "Core (shared security foundation)"

    def ready(self):
        from . import checks  # noqa: F401  (registers system checks)

        checks.log_security_opt_outs(logging.getLogger("securelearn.security"))
