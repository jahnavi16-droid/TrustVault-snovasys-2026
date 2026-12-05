from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver
from .models import AuditLog
from .services import record_audit


@receiver(user_logged_in)
def on_user_logged_in(sender, request, user, **kwargs):
    record_audit(actor=user, action=AuditLog.Action.LOGIN)
