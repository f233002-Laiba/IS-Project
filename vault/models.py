import uuid

from django.conf import settings
from django.db import models


class Document(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    filename = models.CharField(max_length=255)
    size = models.PositiveIntegerField()
    storage_id = models.UUIDField(unique=True)
    key_version = models.PositiveIntegerField(default=1)
    binds_storage_id = models.BooleanField(default=False)
    created = models.DateTimeField(auto_now_add=True)
    modified = models.DateTimeField(auto_now=True)


class Grant(models.Model):
    VIEWER = "viewer"
    EDITOR = "editor"
    ROLES = [(VIEWER, "Viewer"), (EDITOR, "Editor")]

    document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="grants")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=6, choices=ROLES)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["document", "user"], name="one_grant_per_recipient"),
            models.CheckConstraint(condition=models.Q(role__in=["viewer", "editor"]), name="valid_grant_role"),
        ]
