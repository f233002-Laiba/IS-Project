from hashlib import sha256
from pathlib import PurePath
import uuid

from cryptography.exceptions import InvalidTag
from django.contrib import messages
from django.contrib.auth import get_user_model, views as auth_views
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import SetPasswordForm, UserCreationForm
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q
from django.dispatch import receiver
from django.http import Http404, HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import path
from django.utils.http import content_disposition_header
from django.views.decorators.http import require_POST

from .models import Document, Grant
from .security import MAX_FILE, audit, blob_path, read_blob, verified_events, write_blob


@receiver(user_logged_in)
def log_sign_in(sender, request, user, **kwargs):
    audit("sign-in", user.pk)


@receiver(user_login_failed)
def log_failed_sign_in(sender, credentials, request, **kwargs):
    username = str(credentials.get("username") or "")[:150]
    source_ip = request.META.get("REMOTE_ADDR", "")[:64] if request else ""
    audit("sign-in", outcome="failed", username=username, source_ip=source_ip)


class ThrottledLoginView(auth_views.LoginView):
    """Cap login submissions per peer for the single-process prototype."""

    def post(self, request, *args, **kwargs):
        peer = request.META.get("REMOTE_ADDR", "unknown")
        cache_key = "vault-login:" + sha256(peer.encode()).hexdigest()
        if cache.add(cache_key, 1, timeout=300):
            attempts = 1
        else:
            try:
                attempts = cache.incr(cache_key)
            except ValueError:
                cache.add(cache_key, 1, timeout=300)
                attempts = 1
        if attempts > 10:
            return HttpResponse("Too many sign-in attempts. Try again shortly.", status=429,
                                headers={"Retry-After": "300"})
        return super().post(request, *args, **kwargs)


@receiver(user_logged_out)
def log_sign_out(sender, request, user, **kwargs):
    if user:
        audit("sign-out", user.pk)


def allowed_document(user, document_id, action):
    document = Document.objects.filter(pk=document_id).first()
    if document:
        if document.owner_id == user.pk:
            return document
        role = document.grants.filter(user=user).values_list("role", flat=True).first()
        if role in (Grant.VIEWER, Grant.EDITOR) and action in ("view", "download"):
            return document
        if role == Grant.EDITOR and action == "replace":
            return document
    audit(action, user.pk, document_id, "denied")
    raise Http404("Document unavailable")


def accepted_file(request):
    upload = request.FILES.get("file")
    if upload is None or not 0 < upload.size <= MAX_FILE:
        messages.error(request, "Choose one non-empty file up to 5 MiB.")
        return None
    return upload


@login_required
def home(request):
    documents = Document.objects.filter(
        Q(owner=request.user) | Q(grants__user=request.user),
    ).distinct().order_by("-modified")
    return render(request, "vault.html", {"page": "home", "documents": documents})


@login_required
@require_POST
def upload(request):
    file = accepted_file(request)
    if file is None:
        return redirect("home")
    document_id = uuid.uuid4()
    storage_id = write_blob(document_id, file)
    try:
        Document.objects.create(id=document_id, owner=request.user, storage_id=storage_id,
                                binds_storage_id=True,
                                filename=PurePath(file.name).name, size=file.size)
    except Exception:
        blob_path(storage_id).unlink(missing_ok=True)
        raise
    audit("upload", request.user.pk, document_id)
    return redirect("detail", document_id)


@login_required
def detail(request, document_id):
    document = allowed_document(request.user, document_id, "view")
    is_owner = document.owner_id == request.user.pk
    grants = document.grants.select_related("user") if is_owner else []
    can_edit = is_owner or document.grants.filter(user=request.user, role=Grant.EDITOR).exists()
    return render(request, "vault.html", {
        "page": "detail", "document": document, "is_owner": is_owner,
        "can_edit": can_edit, "grants": grants,
    })


@login_required
def download(request, document_id):
    document = allowed_document(request.user, document_id, "download")
    try:
        data = read_blob(document)
    except (InvalidTag, ValueError, OSError):
        audit("integrity-check", request.user.pk, document_id, "failed")
        return HttpResponse("Document verification failed.", status=409)
    audit("download", request.user.pk, document_id)
    response = HttpResponse(data, content_type="application/octet-stream")
    response["Content-Disposition"] = content_disposition_header(True, document.filename)
    response["Cache-Control"] = "no-store"
    return response


@login_required
@require_POST
def replace(request, document_id):
    new_storage = None
    try:
        with transaction.atomic():
            document = allowed_document(request.user, document_id, "replace")
            file = accepted_file(request)
            if file is None:
                return redirect("detail", document_id)
            previous_storage = document.storage_id
            new_storage = write_blob(document_id, file)
            document.storage_id = new_storage
            document.key_version = 1
            document.binds_storage_id = True
            document.filename = PurePath(file.name).name
            document.size = file.size
            document.save(update_fields=["storage_id", "key_version", "binds_storage_id", "filename", "size", "modified"])
            transaction.on_commit(lambda: blob_path(previous_storage).unlink(missing_ok=True), robust=True)
    except Exception:
        if new_storage:
            blob_path(new_storage).unlink(missing_ok=True)
        raise
    audit("replace", request.user.pk, document_id)
    return redirect("detail", document_id)


@login_required
@require_POST
def delete(request, document_id):
    with transaction.atomic():
        document = allowed_document(request.user, document_id, "delete")
        storage_id = document.storage_id
        document.delete()
        transaction.on_commit(lambda: blob_path(storage_id).unlink(missing_ok=True), robust=True)
    audit("delete", request.user.pk, document_id)
    return redirect("home")


@login_required
@require_POST
def share(request, document_id):
    with transaction.atomic():
        document = allowed_document(request.user, document_id, "share")
        recipient = get_user_model().objects.filter(
            username=request.POST.get("username"), is_active=True,
        ).exclude(pk=request.user.pk).first()
        role = request.POST.get("role")
        if recipient is None or role not in (Grant.VIEWER, Grant.EDITOR):
            messages.error(request, "Choose an existing recipient and a valid role.")
            return redirect("detail", document_id)
        Grant.objects.update_or_create(document=document, user=recipient, defaults={"role": role})
    audit(f"grant-{role}", request.user.pk, document_id, recipient=recipient.pk)
    return redirect("detail", document_id)


@login_required
@require_POST
def revoke(request, document_id, recipient):
    with transaction.atomic():
        document = allowed_document(request.user, document_id, "revoke")
        removed, _ = Grant.objects.filter(document=document, user_id=recipient).delete()
    audit("revoke", request.user.pk, document_id, "success" if removed else "absent", recipient)
    return redirect("detail", document_id)


@login_required
def accounts(request):
    if not request.user.is_staff:
        audit("account-management", request.user.pk, outcome="denied")
        return HttpResponseForbidden()
    form = UserCreationForm(request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        audit("account-create", request.user.pk, recipient=user.pk)
        messages.success(request, f"Created account {user.username}.")
        return redirect("accounts")
    users = get_user_model().objects.filter(is_staff=False, is_superuser=False).order_by("username")
    return render(request, "vault.html", {"page": "accounts", "form": form, "managed_users": users})


@login_required
def reset_account_password(request, user_id):
    if not request.user.is_staff:
        return HttpResponseForbidden()
    user = get_object_or_404(get_user_model(), pk=user_id, is_staff=False, is_superuser=False)
    form = SetPasswordForm(user, request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        form.save()
        audit("account-password-reset", request.user.pk, recipient=user.pk)
        messages.success(request, f"Password reset for {user.username}.")
        return redirect("accounts")
    return render(request, "vault.html", {"page": "password", "form": form,
                                         "password_heading": f"Reset password for {user.username}"})


@login_required
@require_POST
def deactivate_account(request, user_id):
    if not request.user.is_staff:
        return HttpResponseForbidden()
    user = get_object_or_404(get_user_model(), pk=user_id, is_staff=False, is_superuser=False)
    if user.is_active:
        user.is_active = False
        user.set_unusable_password()
        user.save(update_fields=["is_active", "password"])
        audit("account-deactivate", request.user.pk, recipient=user.pk)
        messages.success(request, f"Deactivated {user.username}.")
    return redirect("accounts")


@login_required
def audit_review(request):
    if not request.user.is_staff:
        audit("audit-review", request.user.pk, outcome="denied")
        return HttpResponseForbidden()
    audit("audit-review", request.user.pk)
    try:
        events = verified_events()
    except (ValueError, OSError):
        return HttpResponse("Audit verification failed.", status=409)
    filters = {
        field: request.GET[field].strip()
        for field in ("actor", "document", "outcome", "utc") if request.GET.get(field, "").strip()
    }
    events = [
        event for event in reversed(events)
        if all(str(event[field]).startswith(value) if field == "utc" else str(event[field]) == value
               for field, value in filters.items())
    ]
    return render(request, "vault.html", {"page": "audit", "events": events})


urlpatterns = [
    path("", home, name="home"),
    path("login/", ThrottledLoginView.as_view(template_name="vault.html", extra_context={"page": "login"})),
    path("password/change/", auth_views.PasswordChangeView.as_view(
        template_name="vault.html", extra_context={"page": "password"}, success_url="/",
    ), name="password-change"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("upload/", upload, name="upload"),
    path("documents/<uuid:document_id>/", detail, name="detail"),
    path("documents/<uuid:document_id>/download/", download, name="download"),
    path("documents/<uuid:document_id>/replace/", replace, name="replace"),
    path("documents/<uuid:document_id>/delete/", delete, name="delete"),
    path("documents/<uuid:document_id>/share/", share, name="share"),
    path("documents/<uuid:document_id>/revoke/<int:recipient>/", revoke, name="revoke"),
    path("accounts/", accounts, name="accounts"),
    path("accounts/<int:user_id>/reset-password/", reset_account_password, name="account-reset"),
    path("accounts/<int:user_id>/deactivate/", deactivate_account, name="account-deactivate"),
    path("audit/", audit_review, name="audit"),
]
