import json
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    PrivateFormat,
    load_pem_private_key,
    pkcs12,
)
from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.debug import sensitive_post_parameters
from django.views.generic import DetailView, ListView

from core.models import (
    AuditLog,
    CAStatus,
    Certificate,
    CertificateAuthority,
    CertificateProfile,
    CertificateStatus,
    CertificateType,
    KeyAlgorithm,
    RevocationReason,
)
from core.permissions import (
    CanManageCertificatesMixin,
    get_certificates_for_user,
    user_is_read_only,
)
from core.signing import SigningError, issuer
from core.utils import get_client_ip


def get_signing_cas():
    """Get CAs that can sign certificates (have private key and are active)."""
    return CertificateAuthority.objects.filter(
        status=CAStatus.ACTIVE,
    ).with_private_key().order_by('ca_type', 'name')


class CertificateCreateForm(forms.Form):
    """Form for creating a new certificate."""

    GENERATION_CHOICES = [
        ('generate', 'Generate key pair on server'),
        ('csr', 'Sign existing CSR'),
    ]

    # CA selection
    signing_ca = forms.UUIDField(
        help_text="Select which CA will sign this certificate"
    )

    generation_method = forms.ChoiceField(
        choices=GENERATION_CHOICES,
        initial='generate',
        widget=forms.RadioSelect,
        help_text="How to generate the certificate"
    )

    # Certificate type
    certificate_type = forms.ChoiceField(
        choices=CertificateType.choices,
        initial=CertificateType.SERVER_TLS,
        help_text="Type of certificate to issue"
    )

    # Subject information
    common_name = forms.CharField(
        max_length=255,
        help_text="The primary hostname or identifier (e.g., 'www.example.com')"
    )
    organization = forms.CharField(
        max_length=255,
        required=False,
        help_text="Organization name (optional, inherits from CA if blank)"
    )

    # SANs
    san_dns_names = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 3}),
        help_text="Additional DNS names, one per line"
    )
    san_ip_addresses = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 2}),
        help_text="IP addresses, one per line"
    )

    # Key configuration (for server-side generation)
    key_algorithm = forms.ChoiceField(
        choices=KeyAlgorithm.choices,
        initial=KeyAlgorithm.RSA,
        required=False,
    )
    key_size = forms.ChoiceField(
        choices=[
            (2048, 'RSA 2048-bit (Recommended)'),
            (4096, 'RSA 4096-bit'),
            (256, 'ECDSA P-256'),
            (384, 'ECDSA P-384'),
        ],
        initial=2048,
        required=False,
    )

    # Validity
    validity_days = forms.IntegerField(
        min_value=1,
        max_value=825,  # Maximum per CA/Browser Forum guidelines
        initial=365,
        help_text="Certificate validity in days (max 825)"
    )

    # CSR (for CSR-based generation)
    csr_pem = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 10, 'placeholder': '-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----'}),
        help_text="Paste your PEM-encoded CSR here"
    )

    def clean_san_dns_names(self):
        value = self.cleaned_data.get('san_dns_names', '')
        if not value.strip():
            return []
        return [line.strip() for line in value.split('\n') if line.strip()]

    def clean_san_ip_addresses(self):
        value = self.cleaned_data.get('san_ip_addresses', '')
        if not value.strip():
            return []
        return [line.strip() for line in value.split('\n') if line.strip()]

    def clean(self):
        cleaned_data = super().clean()
        method = cleaned_data.get('generation_method')

        if method == 'csr':
            csr = cleaned_data.get('csr_pem', '').strip()
            if not csr:
                self.add_error('csr_pem', 'CSR is required when signing an existing CSR')
            elif '-----BEGIN CERTIFICATE REQUEST-----' not in csr:
                self.add_error('csr_pem', 'Invalid CSR format. Must be PEM-encoded.')

        return cleaned_data


class CertificateListView(LoginRequiredMixin, ListView):
    """List all certificates (filtered by role)."""

    model = Certificate
    template_name = 'certificates/list.html'
    context_object_name = 'certificates'
    paginate_by = 25

    def get_queryset(self):
        # Get certificates visible to this user (role-based filtering)
        queryset = get_certificates_for_user(self.request.user).select_related('ca', 'created_by')

        # Filter archived certificates (exclude by default)
        show_archived = self.request.GET.get('show_archived', '').lower() == 'true'
        if not show_archived:
            queryset = queryset.filter(is_archived=False)

        # Filter by status
        status = self.request.GET.get('status')
        if status in [s.value for s in CertificateStatus]:
            queryset = queryset.filter(status=status)

        # Filter by type
        cert_type = self.request.GET.get('type')
        if cert_type in [t.value for t in CertificateType]:
            queryset = queryset.filter(type=cert_type)

        # Search
        search = self.request.GET.get('search', '').strip()
        if search:
            queryset = queryset.filter(common_name__icontains=search)

        return queryset

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context['statuses'] = CertificateStatus.choices
        context['types'] = CertificateType.choices
        context['current_status'] = self.request.GET.get('status', '')
        context['current_type'] = self.request.GET.get('type', '')
        context['search'] = self.request.GET.get('search', '')
        context['show_archived'] = self.request.GET.get('show_archived', '').lower() == 'true'
        return context


class CertificateCreateView(CanManageCertificatesMixin, View):
    """Create a new certificate (Certificate Managers and above only)."""

    template_name = 'certificates/create.html'

    def get(self, request):
        signing_cas = get_signing_cas()
        if not signing_cas.exists():
            messages.warning(request, "No Certificate Authority available for signing. Please set up a CA first.")
            return redirect('core:ca_setup')

        # Default to first available CA (prefer intermediates over root)
        default_ca = signing_cas.filter(ca_type='intermediate').first() or signing_cas.first()

        form = CertificateCreateForm(initial={
            'organization': default_ca.organization,
            'signing_ca': default_ca.id,
        })

        # Get all profiles for the dropdown
        profiles = CertificateProfile.objects.all()

        return render(request, self.template_name, {
            'form': form,
            'signing_cas': signing_cas,
            'selected_ca': default_ca,
            'profiles': profiles,
        })

    def post(self, request):
        signing_cas = get_signing_cas()
        if not signing_cas.exists():
            return redirect('core:ca_setup')

        form = CertificateCreateForm(request.POST)

        if form.is_valid():
            try:
                # Get the selected CA
                ca = get_object_or_404(
                    CertificateAuthority,
                    pk=form.cleaned_data['signing_ca']
                )

                # Verify the CA can sign
                if not ca.can_sign:
                    messages.error(request, "Selected CA cannot sign certificates.")
                    return render(request, self.template_name, {
                        'form': form,
                        'signing_cas': signing_cas,
                        'selected_ca': ca,
                    })


                # Prepare hosts list
                hosts = [form.cleaned_data['common_name']]
                hosts.extend(form.cleaned_data['san_dns_names'])
                hosts.extend(form.cleaned_data['san_ip_addresses'])

                subject = issuer.build_subject(
                    form.cleaned_data['common_name'],
                    form.cleaned_data['organization'] or ca.organization,
                )

                method = form.cleaned_data['generation_method']
                private_key = None
                csr = None

                if method == 'generate':
                    # Generate key pair
                    key = issuer.generate_private_key(
                        form.cleaned_data['key_algorithm'], int(form.cleaned_data['key_size'])
                    )
                    private_key = issuer.private_key_to_pem(key)
                    csr = issuer.create_csr(key, subject, hosts)
                else:
                    # Use provided CSR
                    csr = form.cleaned_data['csr_pem']

                # Sign the CSR
                # Determine profile based on certificate type
                cert_type = form.cleaned_data['certificate_type']
                profile_mapping = {
                    CertificateType.SERVER_TLS: 'server_tls',
                    CertificateType.CLIENT_AUTH: 'client_auth',
                    CertificateType.EMAIL_PROTECTION: 'email_protection',
                    CertificateType.DOCUMENT_SIGNING: 'document_signing',
                    CertificateType.USER_AUTHENTICATION: 'user_authentication',
                }
                profile = profile_mapping.get(cert_type, 'server_tls')

                certificate_pem = issuer.sign_csr(
                    ca,
                    csr,
                    profile=profile,
                    validity=timedelta(days=form.cleaned_data['validity_days']),
                    hosts=hosts,
                    ocsp_url=ca.ocsp_responder_url or None,
                )

                # Create certificate record
                certificate = Certificate(
                    ca=ca,
                    type=form.cleaned_data['certificate_type'],
                    common_name=form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'] or ca.organization,
                    san_dns_names=form.cleaned_data['san_dns_names'],
                    san_ip_addresses=form.cleaned_data['san_ip_addresses'],
                    key_algorithm=form.cleaned_data.get('key_algorithm', KeyAlgorithm.RSA),
                    key_size=int(form.cleaned_data.get('key_size', 2048)),
                    validity_days=form.cleaned_data['validity_days'],
                    certificate_pem=certificate_pem,
                    csr_pem=csr if method == 'csr' else '',
                    status=CertificateStatus.ACTIVE,
                    not_before=timezone.now(),
                    not_after=timezone.now() + timedelta(days=form.cleaned_data['validity_days']),
                    created_by=request.user,
                )

                if private_key:
                    certificate.set_private_key(private_key)

                # Parse certificate for serial number and exact dates
                try:
                    from cryptography import x509
                    cert = x509.load_pem_x509_certificate(certificate_pem.encode())
                    certificate.serial_number = format(cert.serial_number, 'x')
                    certificate.not_before = cert.not_valid_before_utc
                    certificate.not_after = cert.not_valid_after_utc
                except Exception:
                    pass

                certificate.save()

                # Log the certificate issuance
                AuditLog.log(
                    action=AuditLog.Action.CERT_ISSUED,
                    resource_type='certificate',
                    resource_id=certificate.id,
                    resource_name=certificate.common_name,
                    user=request.user,
                    details={
                        'type': certificate.type,
                        'generation_method': method,
                        'validity_days': certificate.validity_days,
                        'san_dns_names': certificate.san_dns_names,
                        'san_ip_addresses': certificate.san_ip_addresses,
                        'signing_ca': ca.name,
                        'signing_ca_id': str(ca.id),
                    },
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                )

                messages.success(request, f"Certificate for '{certificate.common_name}' issued successfully!")
                return redirect('core:certificate_detail', pk=certificate.pk)

            except SigningError as e:
                messages.error(request, f"Signing error: {e.message}")
            except Exception as e:
                messages.error(request, f"An error occurred: {str(e)}")

        return render(request, self.template_name, {
            'form': form,
            'signing_cas': signing_cas,
            'selected_ca': signing_cas.first(),
        })


class CertificateDetailView(LoginRequiredMixin, DetailView):
    """View certificate details (scoped to the certificates the user may see)."""

    model = Certificate
    template_name = 'certificates/detail.html'
    context_object_name = 'certificate'

    def get_queryset(self):
        # Role-based scoping: Certificate Requesters only see their own certificates.
        return get_certificates_for_user(self.request.user).select_related('ca', 'created_by')


class CertificateRevokeView(CanManageCertificatesMixin, View):
    """Revoke a certificate (Certificate Managers and above only)."""

    template_name = 'certificates/revoke.html'

    def get(self, request, pk):
        certificate = get_object_or_404(Certificate, pk=pk)

        if certificate.status == CertificateStatus.REVOKED:
            messages.warning(request, "This certificate is already revoked.")
            return redirect('core:certificate_detail', pk=pk)

        return render(request, self.template_name, {
            'certificate': certificate,
            'reasons': RevocationReason.choices,
        })

    def post(self, request, pk):
        certificate = get_object_or_404(Certificate, pk=pk)

        if certificate.status == CertificateStatus.REVOKED:
            messages.warning(request, "This certificate is already revoked.")
            return redirect('core:certificate_detail', pk=pk)

        reason = request.POST.get('reason', RevocationReason.UNSPECIFIED)

        # Revoke the certificate
        certificate.revoke(reason=reason)

        # Refresh CRL to include the newly revoked certificate
        try:
            certificate.ca.refresh_crl(force=True)
        except Exception:
            # CRL refresh failure shouldn't block revocation
            pass

        # Log the revocation
        AuditLog.log(
            action=AuditLog.Action.CERT_REVOKED,
            resource_type='certificate',
            resource_id=certificate.id,
            resource_name=certificate.common_name,
            user=request.user,
            details={
                'reason': reason,
                'serial_number': certificate.serial_number,
            },
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )

        # Send notification to certificate owner
        try:
            from core.services.email import send_notification
            import logging

            send_notification(
                to_user=certificate.created_by,
                notification_type='certificate_revoked',
                context={
                    'subject': f'Certificate Revoked: {certificate.common_name}',
                    'certificate': certificate,
                    'revoker': request.user,
                    'reason': certificate.get_revocation_reason_display(),
                }
            )
        except Exception as e:
            logger = logging.getLogger(__name__)
            logger.error(f"Failed to send certificate revoked notification: {e}")

        messages.success(request, f"Certificate '{certificate.common_name}' has been revoked.")
        return redirect('core:certificate_detail', pk=pk)


class CertificateArchiveView(CanManageCertificatesMixin, View):
    """Archive a revoked certificate (Certificate Managers and above only)."""

    def post(self, request, pk):
        certificate = get_object_or_404(Certificate, pk=pk)

        # Check if certificate is already archived
        if certificate.is_archived:
            messages.warning(request, "This certificate is already archived.")
            return redirect('core:certificate_detail', pk=pk)

        # Archive the certificate
        try:
            certificate.archive(user=request.user)
        except ValueError as e:
            messages.error(request, str(e))
            return redirect('core:certificate_detail', pk=pk)

        # Log the archive action
        AuditLog.log(
            action=AuditLog.Action.CERT_ARCHIVED,
            resource_type='certificate',
            resource_id=certificate.id,
            resource_name=certificate.common_name,
            user=request.user,
            details={
                'serial_number': certificate.serial_number,
            },
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )

        messages.success(request, f"Certificate '{certificate.common_name}' has been archived.")
        return redirect('core:certificate_list')


class CertificateUnarchiveView(CanManageCertificatesMixin, View):
    """Unarchive a certificate (Certificate Managers and above only)."""

    def post(self, request, pk):
        certificate = get_object_or_404(Certificate, pk=pk)

        # Check if certificate is archived
        if not certificate.is_archived:
            messages.warning(request, "This certificate is not archived.")
            return redirect('core:certificate_detail', pk=pk)

        # Unarchive the certificate
        certificate.unarchive()

        # Log the unarchive action
        AuditLog.log(
            action=AuditLog.Action.CERT_UNARCHIVED,
            resource_type='certificate',
            resource_id=certificate.id,
            resource_name=certificate.common_name,
            user=request.user,
            details={
                'serial_number': certificate.serial_number,
            },
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )

        messages.success(request, f"Certificate '{certificate.common_name}' has been unarchived.")
        return redirect('core:certificate_detail', pk=pk)


class CertificateRenewView(CanManageCertificatesMixin, View):
    """Renew a certificate (Certificate Managers and above only)."""

    template_name = 'certificates/renew.html'

    def get(self, request, pk):
        # Get the certificate to renew
        old_certificate = get_object_or_404(Certificate, pk=pk)

        # Check if CA is still available and can sign
        if not old_certificate.ca.can_sign:
            messages.error(request, "The issuing CA is no longer available or cannot sign certificates.")
            return redirect('core:certificate_detail', pk=pk)

        # Check if renewing more than 30 days early
        early_renewal_warning = False
        if old_certificate.days_until_expiry and old_certificate.days_until_expiry > 30:
            early_renewal_warning = True

        # Pre-fill form with certificate data
        form = CertificateCreateForm(initial={
            'signing_ca': old_certificate.ca.id,
            'generation_method': 'generate',  # Default to generate new key
            'certificate_type': old_certificate.type,
            'common_name': old_certificate.common_name,
            'organization': old_certificate.organization,
            # The form has no email field; addresses entered here are recognised as such.
            'san_dns_names': '\n'.join(
                dict.fromkeys(old_certificate.san_dns_names + old_certificate.san_email_addresses)
            ),
            'san_ip_addresses': '\n'.join(old_certificate.san_ip_addresses),
            'key_algorithm': old_certificate.key_algorithm,
            'key_size': old_certificate.key_size,
            'validity_days': old_certificate.validity_days,
        })

        return render(request, self.template_name, {
            'form': form,
            'old_certificate': old_certificate,
            'early_renewal_warning': early_renewal_warning,
            'can_reuse_key': old_certificate.has_private_key,
        })

    def post(self, request, pk):
        old_certificate = get_object_or_404(Certificate, pk=pk)

        # Check if CA can sign
        if not old_certificate.ca.can_sign:
            messages.error(request, "The issuing CA is no longer available or cannot sign certificates.")
            return redirect('core:certificate_detail', pk=pk)

        form = CertificateCreateForm(request.POST)

        if form.is_valid():
            try:
                ca = old_certificate.ca

                # Prepare hosts list
                hosts = [form.cleaned_data['common_name']]
                hosts.extend(form.cleaned_data['san_dns_names'])
                hosts.extend(form.cleaned_data['san_ip_addresses'])

                subject = issuer.build_subject(
                    form.cleaned_data['common_name'],
                    form.cleaned_data['organization'] or ca.organization,
                )

                # Check if user wants to reuse key
                reuse_key = request.POST.get('reuse_key') == 'true'
                revoke_old = request.POST.get('revoke_old', 'true') == 'true'

                private_key = None
                csr = None

                if reuse_key and old_certificate.has_private_key:
                    # Reuse existing private key - generate new CSR with it
                    private_key = old_certificate.get_private_key()
                    loaded_key = load_pem_private_key(private_key.encode(), password=None)
                    csr = issuer.create_csr(loaded_key, subject)
                else:
                    # Generate new key pair
                    key = issuer.generate_private_key(
                        form.cleaned_data['key_algorithm'], int(form.cleaned_data['key_size'])
                    )
                    private_key = issuer.private_key_to_pem(key)
                    csr = issuer.create_csr(key, subject, hosts)

                # Sign the CSR
                # Determine profile based on certificate type
                cert_type = form.cleaned_data['certificate_type']
                profile_mapping = {
                    CertificateType.SERVER_TLS: 'server_tls',
                    CertificateType.CLIENT_AUTH: 'client_auth',
                    CertificateType.EMAIL_PROTECTION: 'email_protection',
                    CertificateType.DOCUMENT_SIGNING: 'document_signing',
                    CertificateType.USER_AUTHENTICATION: 'user_authentication',
                }
                profile = profile_mapping.get(cert_type, 'server_tls')

                certificate_pem = issuer.sign_csr(
                    ca,
                    csr,
                    profile=profile,
                    validity=timedelta(days=form.cleaned_data['validity_days']),
                    hosts=hosts,
                    ocsp_url=ca.ocsp_responder_url or None,
                )

                # Create new certificate record
                new_certificate = Certificate(
                    ca=ca,
                    type=form.cleaned_data['certificate_type'],
                    common_name=form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'] or ca.organization,
                    san_dns_names=form.cleaned_data['san_dns_names'],
                    san_ip_addresses=form.cleaned_data['san_ip_addresses'],
                    key_algorithm=form.cleaned_data.get('key_algorithm', KeyAlgorithm.RSA),
                    key_size=int(form.cleaned_data.get('key_size', 2048)),
                    validity_days=form.cleaned_data['validity_days'],
                    certificate_pem=certificate_pem,
                    status=CertificateStatus.ACTIVE,
                    not_before=timezone.now(),
                    not_after=timezone.now() + timedelta(days=form.cleaned_data['validity_days']),
                    created_by=request.user,
                    renewed_from=old_certificate,  # Link to old certificate
                )

                if private_key:
                    new_certificate.set_private_key(private_key)

                # Parse certificate for serial number and exact dates
                try:
                    cert = x509.load_pem_x509_certificate(certificate_pem.encode())
                    new_certificate.serial_number = format(cert.serial_number, 'x')
                    new_certificate.not_before = cert.not_valid_before_utc
                    new_certificate.not_after = cert.not_valid_after_utc
                except Exception:
                    pass

                new_certificate.save()

                # Revoke old certificate if requested
                if revoke_old and old_certificate.status == CertificateStatus.ACTIVE:
                    old_certificate.revoke(reason=RevocationReason.SUPERSEDED)

                    # Refresh CRL
                    try:
                        ca.refresh_crl(force=True)
                    except Exception:
                        pass

                # Log the renewal
                AuditLog.log(
                    action=AuditLog.Action.CERT_RENEWED,
                    resource_type='certificate',
                    resource_id=new_certificate.id,
                    resource_name=new_certificate.common_name,
                    user=request.user,
                    details={
                        'renewed_from_serial': old_certificate.serial_number,
                        'renewed_from_id': str(old_certificate.id),
                        'reused_key': reuse_key,
                        'revoked_old': revoke_old,
                        'validity_days': new_certificate.validity_days,
                    },
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                )

                if revoke_old and old_certificate.status == CertificateStatus.REVOKED:
                    messages.success(request, "Certificate renewed successfully! Old certificate has been revoked.")
                else:
                    messages.success(request, "Certificate renewed successfully!")

                return redirect('core:certificate_detail', pk=new_certificate.pk)

            except SigningError as e:
                messages.error(request, f"Signing error: {e.message}")
            except Exception as e:
                messages.error(request, f"An error occurred: {str(e)}")

        return render(request, self.template_name, {
            'form': form,
            'old_certificate': old_certificate,
            'can_reuse_key': old_certificate.has_private_key,
        })


class CertificateDownloadView(LoginRequiredMixin, View):
    """Download certificate files."""

    # File types whose output contains the certificate's private key.
    PRIVATE_KEY_FILE_TYPES = {'key', 'bundle-pem'}

    def get(self, request, pk, file_type):
        # Role-based scoping: Certificate Requesters can only reach their own certificates.
        certificate = get_object_or_404(
            get_certificates_for_user(request.user), pk=pk
        )

        # Read-only users (Auditors) may view/download public material but never private keys.
        if file_type in self.PRIVATE_KEY_FILE_TYPES and user_is_read_only(request.user):
            messages.error(request, "You do not have permission to download private key material.")
            return redirect('core:certificate_detail', pk=pk)

        # Log the download
        AuditLog.log(
            action=AuditLog.Action.CERT_DOWNLOADED,
            resource_type='certificate',
            resource_id=certificate.id,
            resource_name=certificate.common_name,
            user=request.user,
            details={'file_type': file_type},
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )

        filename_base = certificate.common_name.replace(' ', '_').replace('*', 'wildcard')

        if file_type == 'cert':
            content = certificate.certificate_pem
            filename = f"{filename_base}.crt"
            content_type = 'application/x-pem-file'
        elif file_type == 'key':
            if not certificate.has_private_key:
                messages.error(request, "Private key not available for this certificate.")
                return redirect('core:certificate_detail', pk=pk)
            content = certificate.get_private_key()
            filename = f"{filename_base}.key"
            content_type = 'application/x-pem-file'
        elif file_type == 'chain':
            # Full certificate chain: cert → intermediate(s) → root
            content = certificate.get_chain_pem()
            filename = f"{filename_base}-fullchain.crt"
            content_type = 'application/x-pem-file'
        elif file_type == 'ca':
            # Full CA chain from signing CA to root
            content = certificate.ca.get_chain_pem()
            filename = "ca-chain.crt"
            content_type = 'application/x-pem-file'
        elif file_type == 'bundle-nginx':
            # Nginx format: cert + intermediates (no root)
            # Nginx expects: cert first, then intermediate chain
            if not certificate.has_private_key:
                messages.error(request, "Bundle requires private key. Use CSR-based download instead.")
                return redirect('core:certificate_detail', pk=pk)

            content = certificate.get_server_chain_pem()
            filename = f"{filename_base}-nginx-bundle.crt"
            content_type = 'application/x-pem-file'
        elif file_type == 'bundle-apache':
            # Apache format: separate cert and chain files bundled together
            if not certificate.has_private_key:
                messages.error(request, "Bundle requires private key. Use CSR-based download instead.")
                return redirect('core:certificate_detail', pk=pk)

            # Apache format is same as nginx (cert + intermediates)
            content = certificate.get_server_chain_pem()
            filename = f"{filename_base}-apache-bundle.crt"
            content_type = 'application/x-pem-file'
        elif file_type == 'bundle-pem':
            # Combined PEM bundle: key + cert + chain (all-in-one file)
            # Useful for HAProxy, some load balancers
            if not certificate.has_private_key:
                messages.error(request, "Bundle requires private key. Use CSR-based download instead.")
                return redirect('core:certificate_detail', pk=pk)

            content = '\n'.join([certificate.get_private_key(), certificate.get_server_chain_pem()])
            filename = f"{filename_base}-bundle.pem"
            content_type = 'application/x-pem-file'
        else:
            messages.error(request, "Invalid file type.")
            return redirect('core:certificate_detail', pk=pk)

        response = HttpResponse(content, content_type=content_type)
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response


class Pkcs12Form(forms.Form):
    """The password that protects a downloaded PKCS#12 file."""

    MODERN, COMPATIBLE = 'modern', 'compatible'

    password = forms.CharField(
        min_length=12, max_length=128, strip=False, widget=forms.PasswordInput,
        help_text="At least 12 characters. Pemly does not keep it, so save it somewhere safe.",
    )
    confirm_password = forms.CharField(max_length=128, strip=False, widget=forms.PasswordInput)
    encryption = forms.ChoiceField(
        label="Where will you use it?",
        choices=[
            (MODERN, 'Current Windows, Linux, Java or Firefox (strongest encryption)'),
            (COMPATIBLE, 'Mac, iPhone or older Windows (older encryption)'),
        ],
        help_text="If a device says the password is wrong when it is not, use the second option.",
    )

    def clean_password(self):
        password = self.cleaned_data['password']
        # Programs disagree on how to encode anything else, and then reject the password.
        if not (password.isascii() and password.isprintable()):
            raise forms.ValidationError("Use only unaccented letters, digits, spaces and symbols.")
        return password

    def clean(self):
        data = super().clean()
        if 'password' in data and data['password'] != data.get('confirm_password'):
            self.add_error('confirm_password', "The passwords do not match.")
        return data

    def encryption_algorithm(self):
        password = self.cleaned_data['password'].encode()
        if self.cleaned_data['encryption'] == self.MODERN:
            return BestAvailableEncryption(password)
        # The only combination macOS can import. It rejects AES, and a SHA-256 MAC.
        return (
            PrivateFormat.PKCS12.encryption_builder()
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password)
        )


@method_decorator(sensitive_post_parameters('password', 'confirm_password'), name='dispatch')
class CertificatePkcs12View(LoginRequiredMixin, View):
    """Download a certificate, its key and its CA chain as a password-protected PKCS#12 file."""

    template_name = 'certificates/pkcs12.html'

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        # Same limits as CertificateDownloadView: own certificates only for Requesters,
        # and no private keys for read-only users.
        self.certificate = get_object_or_404(get_certificates_for_user(request.user), pk=kwargs['pk'])
        problem = None
        if user_is_read_only(request.user):
            problem = "You do not have permission to download private key material."
        elif not self.certificate.has_private_key:
            problem = "PKCS#12 bundle requires private key."
        if problem:
            messages.error(request, problem)
            return redirect('core:certificate_detail', pk=self.certificate.pk)
        return super().dispatch(request, *args, **kwargs)

    def show(self, request, form):
        return render(request, self.template_name, {'certificate': self.certificate, 'form': form})

    def get(self, request, pk):
        return self.show(request, Pkcs12Form())

    def post(self, request, pk):
        form = Pkcs12Form(request.POST)
        if not form.is_valid():
            return self.show(request, form)

        certificate = self.certificate
        content = pkcs12.serialize_key_and_certificates(
            name=certificate.common_name.encode(),
            key=load_pem_private_key(certificate.get_private_key().encode(), password=None),
            cert=x509.load_pem_x509_certificate(certificate.certificate_pem.encode()),
            # The full chain, root included
            cas=[
                x509.load_pem_x509_certificate(ca.certificate_pem.encode())
                for ca in certificate.ca.get_chain()
            ],
            encryption_algorithm=form.encryption_algorithm(),
        )
        AuditLog.log(
            action=AuditLog.Action.CERT_DOWNLOADED,
            resource_type='certificate',
            resource_id=certificate.id,
            resource_name=certificate.common_name,
            user=request.user,
            details={'file_type': 'bundle-pkcs12', 'encryption': form.cleaned_data['encryption']},
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )
        filename = certificate.common_name.replace(' ', '_').replace('*', 'wildcard') + '.p12'
        response = HttpResponse(content, content_type='application/x-pkcs12')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response


class CSRParseView(LoginRequiredMixin, View):
    """Parse a CSR and return subject information as JSON."""

    def post(self, request):
        try:
            data = json.loads(request.body)
            csr_pem = data.get('csr', '')

            if not csr_pem:
                return JsonResponse({'error': 'No CSR provided'}, status=400)

            # Parse the CSR
            csr = x509.load_pem_x509_csr(csr_pem.encode())

            # Extract subject attributes
            subject = csr.subject
            result = {
                'common_name': '',
                'organization': '',
                'organizational_unit': '',
                'country': '',
                'state': '',
                'locality': '',
                'dns_names': [],
                'ip_addresses': [],
            }

            # Get subject components
            for attr in subject:
                if attr.oid == x509.oid.NameOID.COMMON_NAME:
                    result['common_name'] = attr.value
                elif attr.oid == x509.oid.NameOID.ORGANIZATION_NAME:
                    result['organization'] = attr.value
                elif attr.oid == x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME:
                    result['organizational_unit'] = attr.value
                elif attr.oid == x509.oid.NameOID.COUNTRY_NAME:
                    result['country'] = attr.value
                elif attr.oid == x509.oid.NameOID.STATE_OR_PROVINCE_NAME:
                    result['state'] = attr.value
                elif attr.oid == x509.oid.NameOID.LOCALITY_NAME:
                    result['locality'] = attr.value

            # Extract SANs if present
            try:
                san_ext = csr.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                )
                for name in san_ext.value:
                    if isinstance(name, x509.DNSName):
                        result['dns_names'].append(name.value)
                    elif isinstance(name, x509.IPAddress):
                        result['ip_addresses'].append(str(name.value))
            except x509.ExtensionNotFound:
                pass

            return JsonResponse(result)

        except ValueError as e:
            return JsonResponse({'error': f'Invalid CSR: {e}'}, status=400)
        except Exception as e:
            return JsonResponse({'error': str(e)}, status=400)
