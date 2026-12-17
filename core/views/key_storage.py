"""AWS KMS connection settings (Super Admins only)."""

import re

from django import forms
from django.contrib import messages
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views import View

from core.models import AppSettings, AuditLog, CertificateAuthority, KeyBackendType
from core.permissions import SuperAdminRequiredMixin
from core.signing import SigningError
from core.signing.aws_kms import AwsKmsBackend, KmsConfig, managed_by_environment
from core.utils import get_client_ip

INPUT = 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg'


class KmsSettingsForm(forms.Form):
    """Where AWS KMS is and how to sign in to it. The stored secret is never shown."""

    region = forms.CharField(
        max_length=50, label="AWS region",
        widget=forms.TextInput(attrs={'class': INPUT, 'placeholder': 'us-east-1'}),
    )
    access_key_id = forms.CharField(
        required=False, max_length=128, label="Access key ID",
        widget=forms.TextInput(attrs={'class': INPUT, 'autocomplete': 'off'}),
    )
    secret_access_key = forms.CharField(
        required=False, max_length=255, label="Secret access key",
        widget=forms.PasswordInput(attrs={'class': INPUT, 'autocomplete': 'new-password'}),
    )

    def __init__(self, *args, stored: AppSettings, **kwargs):
        self.stored = stored
        kwargs.setdefault('initial', {
            'region': stored.kms_region, 'access_key_id': stored.kms_access_key_id,
        })
        super().__init__(*args, **kwargs)
        if stored.kms_secret_access_key_encrypted:
            self.fields['secret_access_key'].widget.attrs['placeholder'] = 'Leave blank to keep existing key'

    def clean_region(self):
        region = self.cleaned_data['region'].lower()
        if not re.fullmatch(r'[a-z]{2,}(-[a-z]+)+-[0-9]{1,2}', region):
            raise forms.ValidationError("Enter a region code such as us-east-1.")
        return region

    def clean_access_key_id(self):
        key_id = self.cleaned_data['access_key_id']
        if key_id and not re.fullmatch(r'[A-Z0-9]{16,128}', key_id):
            raise forms.ValidationError("That is not an AWS access key ID.")
        if key_id.startswith('ASIA'):
            raise forms.ValidationError(
                "This is a temporary key, which would stop working when it expires. "
                "Use a long-lived key (starting AKIA) or an AWS role."
            )
        return key_id

    def clean(self):
        data = super().clean()
        key_id, secret = data.get('access_key_id', ''), data.get('secret_access_key', '')
        if secret and not key_id and 'access_key_id' not in self.errors:
            self.add_error('access_key_id', "Enter the access key ID that goes with the secret.")
        elif key_id and not secret:
            # The stored secret belongs to the stored ID and no other.
            if key_id == self.stored.kms_access_key_id:
                try:
                    secret = self.stored.get_kms_secret_access_key()
                except Exception:
                    secret = ''
            if not secret:
                self.add_error('secret_access_key', "Enter the secret access key for this access key ID.")
        if not self.errors:
            self.config = KmsConfig(data['region'], key_id, secret)
        return data


def find_problems(config: KmsConfig) -> list[str]:
    """Try out KMS settings, including against every CA that already depends on them."""
    cas = list(
        CertificateAuthority.objects.filter(key_backend=KeyBackendType.AWS_KMS).exclude(key_reference='')
    )
    if not config.region:
        return [f"{ca.name} keeps its key in AWS KMS and will stop signing." for ca in cas]

    backend = AwsKmsBackend(config)
    try:
        backend.check()
    except SigningError as exc:
        # Asking about each key as well would only repeat this error, slowly.
        return [exc.message] + [f"{ca.name} may stop signing." for ca in cas]

    problems = []
    for ca in cas:
        try:
            backend.resolve(ca.key_reference)
        except SigningError as exc:
            problems.append(f"{ca.name} will stop signing. {exc.message}")
    return problems


class KeyStorageView(SuperAdminRequiredMixin, View):
    """Save or turn off the AWS KMS connection."""

    http_method_names = ['get', 'post']

    def get(self, request):
        # Reached by logging back in after a session expired mid-save.
        return redirect('core:settings')

    def post(self, request):
        if managed_by_environment():
            messages.error(request, "AWS KMS is set in the server's environment and can only be changed there.")
            return redirect('core:settings')

        stored = AppSettings.get()
        turning_off = request.POST.get('action') == 'disable'
        if turning_off:
            form, config = KmsSettingsForm(stored=stored), KmsConfig()
        else:
            form = KmsSettingsForm(request.POST, stored=stored)
            if not form.is_valid():
                return self.show(request, form)
            config = form.config

        problems = find_problems(config)
        confirmed = request.POST.get('confirm') == 'on'
        if problems and not confirmed:
            return self.show(request, form, kms_problems=problems, kms_turning_off=turning_off)

        self.save(request, config, problems)
        if turning_off:
            messages.success(request, "AWS KMS turned off.")
        elif problems:
            messages.warning(request, "AWS KMS settings saved, but they are not fully working yet.")
        else:
            messages.success(request, "AWS KMS connected. You can now choose it when you create a CA.")
        return redirect('core:settings')

    def show(self, request, form, **extra):
        from .settings import settings_context
        return render(request, 'settings/index.html', {
            **settings_context(request), 'kms_form': form, **extra,
        })

    @transaction.atomic
    def save(self, request, config, problems):
        stored = AppSettings.objects.select_for_update().get(pk=1)
        try:
            old_secret = stored.get_kms_secret_access_key()
        except Exception:
            old_secret = None
        details = {
            'store': KeyBackendType.AWS_KMS.value,
            'old_region': stored.kms_region,
            'new_region': config.region,
            'old_access_key_id': stored.kms_access_key_id,
            'new_access_key_id': config.access_key_id,
            'secret_changed': old_secret != config.secret_access_key,
            'saved_despite_problems': bool(problems),
        }
        stored.kms_region = config.region
        stored.kms_access_key_id = config.access_key_id
        stored.set_kms_secret_access_key(config.secret_access_key)
        stored.save(update_fields=[
            'kms_region', 'kms_access_key_id', 'kms_secret_access_key_encrypted', 'updated_at',
        ])
        AuditLog.log(
            action=AuditLog.Action.KEY_STORAGE_CHANGED,
            resource_type='settings',
            resource_name='AWS KMS',
            user=request.user,
            details=details,
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )


class KeyStorageTestView(SuperAdminRequiredMixin, View):
    """Try out AWS KMS settings without saving them."""

    http_method_names = ['post']

    def post(self, request):
        if managed_by_environment():
            return JsonResponse({'ok': False, 'problems': ["AWS KMS is set in the server's environment."]})
        form = KmsSettingsForm(request.POST, stored=AppSettings.get())
        if form.is_valid():
            problems = find_problems(form.config)
        else:
            problems = [error for errors in form.errors.values() for error in errors]
        return JsonResponse({'ok': not problems, 'problems': problems})
