"""The page where administrators turn ACME on, hand out enrollment keys and see the clients."""

from datetime import timedelta

from django import forms
from django.contrib import messages
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View

from core.models import AuditLog, CertificateAuthority
from core.permissions import AdminOrSuperAdminRequiredMixin
from core.utils import get_client_ip

from . import policy
from .models import Account, EnrollmentKey, Issuer

INPUT = 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg'
# Public CAs stop at 398 days, and clients renew long before. More than this is a mistake.
MAX_VALIDITY_DAYS = 398
MAX_PATTERNS = 50


def audit(request, action, resource_type, resource_id, name, **details):
    AuditLog.log(
        action=action, resource_type=resource_type, resource_id=resource_id, resource_name=name,
        user=request.user, details=details,
        ip_address=get_client_ip(request), user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
    )


def directory_url(request, ca_id) -> str:
    return request.build_absolute_uri(reverse('acme:directory', args=[ca_id]))


class KeyForm(forms.Form):
    name = forms.CharField(
        max_length=255, label="Name",
        help_text="What will use it, such as Web servers. Shown in the audit log.",
        widget=forms.TextInput(attrs={'class': INPUT}),
    )
    issuer = forms.ModelChoiceField(
        queryset=Issuer.objects.none(), label="Certificate authority", empty_label=None,
        widget=forms.Select(attrs={'class': INPUT}),
    )
    allowed_names = forms.CharField(
        label="Names it may get certificates for",
        help_text="One per line. Use an exact name such as www.example.com, or *.corp.example.com for "
                  "every name under corp.example.com, wildcard certificates included.",
        widget=forms.Textarea(attrs={'class': INPUT + ' font-mono text-sm', 'rows': 4}),
    )
    expires_in_days = forms.IntegerField(
        required=False, min_value=1, max_value=3650, label="Stops working after (days)",
        help_text="Optional. Clients registered with it stop working too.",
        widget=forms.NumberInput(attrs={'class': INPUT}),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['issuer'].queryset = Issuer.objects.filter(enabled=True).select_related('ca')
        self.fields['issuer'].label_from_instance = lambda issuer: issuer.ca.name

    def clean_allowed_names(self):
        patterns = []
        for line in self.cleaned_data['allowed_names'].replace(',', '\n').splitlines():
            if not line.strip():
                continue
            try:
                pattern = policy.normalise_pattern(line)
            except policy.InvalidName as exc:
                raise forms.ValidationError(str(exc))
            if pattern not in patterns:
                patterns.append(pattern)
        if not patterns:
            raise forms.ValidationError("Enter at least one name.")
        if len(patterns) > MAX_PATTERNS:
            raise forms.ValidationError(f"Enter at most {MAX_PATTERNS} names.")
        return patterns


class ManageView(AdminOrSuperAdminRequiredMixin, View):
    def get(self, request):
        issuers = {issuer.ca_id: issuer for issuer in Issuer.objects.all()}
        authorities = []
        for ca in CertificateAuthority.objects.select_related('parent').order_by('name'):
            issuer = issuers.get(ca.id)
            if not ca.can_sign and issuer is None:
                continue
            authorities.append({
                'ca': ca, 'issuer': issuer, 'enabled': bool(issuer and issuer.enabled),
                'validity_days': issuer.validity_days if issuer else 90,
                'directory': directory_url(request, ca.id),
            })
        return render(request, 'acme/manage.html', {
            'authorities': authorities,
            'any_enabled': any(row['enabled'] for row in authorities),
            'keys': EnrollmentKey.objects.select_related('issuer__ca', 'created_by').annotate(clients=Count('accounts')),
            'clients': Account.objects.select_related('key', 'issuer__ca').annotate(
                certificates=Count('orders__certificate', distinct=True),
            )[:200],
            'max_validity_days': MAX_VALIDITY_DAYS,
        })


class IssuerUpdateView(AdminOrSuperAdminRequiredMixin, View):
    def post(self, request, ca_id):
        ca = get_object_or_404(CertificateAuthority, pk=ca_id)
        enabled = request.POST.get('enabled') == 'on'
        try:
            validity_days = int(request.POST.get('validity_days', ''))
        except ValueError:
            validity_days = 0
        if not 1 <= validity_days <= MAX_VALIDITY_DAYS:
            messages.error(request, f"Certificates can be valid for 1 to {MAX_VALIDITY_DAYS} days.")
            return redirect('acme:manage')
        if enabled and not ca.can_sign:
            messages.error(request, f"{ca.name} cannot sign certificates, so ACME cannot be turned on for it.")
            return redirect('acme:manage')

        issuer, _ = Issuer.objects.get_or_create(ca=ca)
        before = {'enabled': issuer.enabled, 'validity_days': issuer.validity_days}
        issuer.enabled, issuer.validity_days = enabled, validity_days
        issuer.save()
        after = {'enabled': enabled, 'validity_days': validity_days}
        if after != before:
            audit(
                request, AuditLog.Action.ACME_SETTINGS_CHANGED, 'certificate_authority', ca.id, ca.name,
                before=before, after=after,
            )
        if enabled and not before['enabled']:
            messages.success(request, f"ACME is on for {ca.name}. Create an enrollment key for your clients next.")
        elif before['enabled'] and not enabled:
            messages.success(request, f"ACME is off for {ca.name}. Its clients can no longer get or renew certificates.")
        else:
            messages.success(request, f"Saved the ACME settings for {ca.name}.")
        return redirect('acme:manage')


class KeyCreateView(AdminOrSuperAdminRequiredMixin, View):
    template_name = 'acme/key_form.html'

    def get(self, request):
        form = KeyForm()
        if not form.fields['issuer'].queryset.exists():
            messages.error(request, "Turn ACME on for a certificate authority first.")
            return redirect('acme:manage')
        return render(request, self.template_name, {'form': form})

    def post(self, request):
        form = KeyForm(request.POST)
        if not form.is_valid():
            return render(request, self.template_name, {'form': form})
        data = form.cleaned_data
        days = data['expires_in_days']
        key, secret = EnrollmentKey.generate(
            issuer=data['issuer'], name=data['name'], allowed_names=data['allowed_names'], created_by=request.user,
            expires_at=timezone.now() + timedelta(days=days) if days else None,
        )
        audit(
            request, AuditLog.Action.ACME_KEY_CREATED, 'acme_enrollment_key', key.id, key.name,
            certificate_authority=key.issuer.ca.name, allowed_names=key.allowed_names,
            expires_at=key.expires_at.isoformat() if key.expires_at else None,
        )
        first = key.allowed_names[0]
        ca = key.issuer.ca
        # Shown once: only this response ever contains the secret.
        return render(request, 'acme/key_created.html', {
            'key': key, 'secret': secret, 'directory': directory_url(request, ca.id),
            'example': 'server' + first[1:] if first.startswith('*.') else first,
            'root': ca.get_chain()[-1],
        })


class KeyRevokeView(AdminOrSuperAdminRequiredMixin, View):
    def post(self, request, pk):
        key = get_object_or_404(EnrollmentKey, pk=pk)
        if key.is_active:
            key.is_active = False
            key.save(update_fields=['is_active'])
            audit(
                request, AuditLog.Action.ACME_KEY_REVOKED, 'acme_enrollment_key', key.id, key.name,
                clients=key.accounts.count(),
            )
        messages.success(
            request, f"Revoked '{key.name}'. Its clients can no longer get or renew certificates. "
                     "The certificates they already have stay valid until you revoke them."
        )
        return redirect('acme:manage')


class ClientRevokeView(AdminOrSuperAdminRequiredMixin, View):
    def post(self, request, pk):
        account = get_object_or_404(Account.objects.select_related('key'), pk=pk)
        if account.status == Account.Status.VALID:
            account.status = Account.Status.REVOKED
            account.save(update_fields=['status'])
            audit(
                request, AuditLog.Action.ACME_ACCOUNT_DEACTIVATED, 'acme_account', account.id, account.key.name,
                by='an administrator', address=account.created_ip,
            )
        messages.success(request, "That client can no longer get or renew certificates.")
        return redirect('acme:manage')
