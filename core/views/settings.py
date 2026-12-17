from django import forms
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect, render
from django.views import View

from core.models import AppSettings
from core.permissions import AdminOrSuperAdminRequiredMixin
from core.signing import SigningError, available_backends
from core.signing.aws_kms import managed_by_environment

from .key_storage import KmsSettingsForm


class AppSettingsForm(forms.ModelForm):
    """Form for application settings."""

    # Add password fields that don't show encrypted values
    smtp_password = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={
            'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            'placeholder': 'Leave blank to keep existing password'
        }),
        help_text="SMTP password"
    )
    sendgrid_api_key = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={
            'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            'placeholder': 'Leave blank to keep existing key'
        }),
        help_text="SendGrid API key"
    )
    mailgun_api_key = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={
            'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            'placeholder': 'Leave blank to keep existing key'
        }),
        help_text="Mailgun API key"
    )
    ses_access_key_id = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={
            'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            'placeholder': 'Leave blank to keep existing key'
        }),
        help_text="AWS Access Key ID"
    )
    ses_secret_access_key = forms.CharField(
        required=False,
        widget=forms.PasswordInput(attrs={
            'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            'placeholder': 'Leave blank to keep existing key'
        }),
        help_text="AWS Secret Access Key"
    )

    class Meta:
        model = AppSettings
        fields = [
            # Email fields
            'email_enabled',
            'email_backend',
            'email_from_address',
            'email_from_name',
            # SMTP
            'smtp_host',
            'smtp_port',
            'smtp_username',
            'smtp_use_tls',
            'smtp_use_ssl',
            # Mailgun
            'mailgun_domain',
            'mailgun_region',
            # AWS SES
            'ses_region',
            # Notification toggles
            'notify_on_request_submitted',
            'notify_on_request_approved',
            'notify_on_request_rejected',
            'notify_on_certificate_revoked',
            'notify_expiration_warnings',
        ]
        widgets = {
            'email_backend': forms.Select(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            }),
            'email_from_address': forms.EmailInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
                'placeholder': 'pki@example.com'
            }),
            'email_from_name': forms.TextInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            }),
            'smtp_host': forms.TextInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
                'placeholder': 'smtp.example.com'
            }),
            'smtp_port': forms.NumberInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            }),
            'smtp_username': forms.TextInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
            }),
            'mailgun_domain': forms.TextInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
                'placeholder': 'mg.example.com'
            }),
            'ses_region': forms.TextInput(attrs={
                'class': 'form-input mt-1 block w-full px-3 py-2 border border-slate-300 rounded-lg',
                'placeholder': 'us-east-1'
            }),
        }

    def save(self, commit=True):
        instance = super().save(commit=False)

        # Handle encrypted fields only if new values provided
        if self.cleaned_data.get('smtp_password'):
            instance.set_smtp_password(self.cleaned_data['smtp_password'])
        if self.cleaned_data.get('sendgrid_api_key'):
            instance.set_sendgrid_api_key(self.cleaned_data['sendgrid_api_key'])
        if self.cleaned_data.get('mailgun_api_key'):
            instance.set_mailgun_api_key(self.cleaned_data['mailgun_api_key'])
        if self.cleaned_data.get('ses_access_key_id'):
            instance.set_ses_access_key_id(self.cleaned_data['ses_access_key_id'])
        if self.cleaned_data.get('ses_secret_access_key'):
            instance.set_ses_secret_access_key(self.cleaned_data['ses_secret_access_key'])

        if commit:
            instance.save()
        return instance


def key_store_status() -> list[dict]:
    """Connection status of each configured HSM or KMS, for the settings page."""
    stores = []
    for backend in available_backends():
        error = ''
        try:
            backend.check()
        except SigningError as exc:
            error = exc.message
        stores.append({'label': backend.label, 'error': error})
    return stores


def settings_context(request) -> dict:
    """Everything the settings page needs. Only Super Admins get the AWS KMS form."""
    settings_obj = AppSettings.get()
    context = {
        'form': AppSettingsForm(instance=settings_obj),
        'settings': settings_obj,
        'key_stores': key_store_status(),
        'kms_managed_by_environment': managed_by_environment(),
        'version': settings.VERSION,
    }
    if request.user.profile.role == 'super_admin' and not managed_by_environment():
        context['kms_form'] = KmsSettingsForm(stored=settings_obj)
    return context


class SettingsView(AdminOrSuperAdminRequiredMixin, View):
    """View for managing application settings (Administrators and Super Admins only)."""

    template_name = 'settings/index.html'

    def get(self, request):
        return render(request, self.template_name, settings_context(request))

    def post(self, request):
        settings_obj = AppSettings.get()
        form = AppSettingsForm(request.POST, instance=settings_obj)

        if form.is_valid():
            form.save()
            messages.success(request, "Settings saved successfully.")

            return redirect('core:settings')

        return render(request, self.template_name, {**settings_context(request), 'form': form})


class SendTestEmailView(AdminOrSuperAdminRequiredMixin, View):
    """Send a test email to verify email configuration (Administrators and Super Admins only)."""

    def post(self, request):
        if not request.user.profile.can_manage_settings():
            raise PermissionDenied("You don't have permission to send test emails.")

        recipient = request.POST.get('recipient')
        if not recipient:
            messages.error(request, "Please provide a recipient email address.")
            return redirect('core:settings')

        try:
            from core.services.email import get_email_service
            email_service = get_email_service()

            if not email_service:
                messages.error(request, "Email notifications are disabled. Enable them first.")
                return redirect('core:settings')

            success = email_service.send_test_email(recipient)

            if success:
                messages.success(request, f"Test email sent successfully to {recipient}")
            else:
                messages.error(request, "Failed to send test email. Check logs for details.")

        except Exception as e:
            messages.error(request, f"Error sending test email: {str(e)}")

        return redirect('core:settings')
