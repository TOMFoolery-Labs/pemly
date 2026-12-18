from datetime import timedelta

from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View
from django.views.generic import DetailView, ListView

from core.models import (
    AuditLog,
    CertificateAuthority,
    CAStatus,
    CAType,
    KeyAlgorithm,
)
from core.permissions import AdminOrSuperAdminRequiredMixin, SuperAdminRequiredMixin
from core.signing import DATABASE, SigningError, backend_choices, get_backend, issuer, provision_ca_key
from core.utils import get_client_ip


class KeyStorageMixin(forms.Form):
    """Where a new CA's private key should live."""

    key_backend = forms.ChoiceField(required=False, label="Key Storage")
    key_reference = forms.CharField(
        required=False,
        max_length=2048,
        label="Existing Key",
        help_text="Leave empty to generate a new key. To use one that already exists, enter its "
                  "key ID (HSM) or ARN (KMS); its own algorithm and size then apply."
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['key_backend'].choices = backend_choices()

    @property
    def has_external_storage(self) -> bool:
        return len(self.fields['key_backend'].choices) > 1

    def clean(self):
        cleaned_data = super().clean()
        cleaned_data['key_backend'] = cleaned_data.get('key_backend') or DATABASE
        reference = (cleaned_data.get('key_reference') or '').strip()
        cleaned_data['key_reference'] = reference
        if reference and cleaned_data['key_backend'] == DATABASE:
            self.add_error('key_reference', "Choose an HSM or KMS to use an existing key")
        return cleaned_data

    def provision_key(self):
        """Create or look up the key described by this form."""
        return provision_ca_key(
            self.cleaned_data['key_algorithm'],
            int(self.cleaned_data['key_size']),
            label=self.cleaned_data['name'],
            backend=self.cleaned_data['key_backend'],
            reference=self.cleaned_data['key_reference'],
        )


class CASetupForm(KeyStorageMixin):
    """Form for setting up the Certificate Authority."""

    name = forms.CharField(
        max_length=255,
        help_text="A friendly name for your CA (e.g., 'My Organization Root CA')"
    )
    common_name = forms.CharField(
        max_length=255,
        help_text="The CN for the CA certificate (e.g., 'My Organization Root CA')"
    )
    organization = forms.CharField(
        max_length=255,
        help_text="Your organization name"
    )
    organizational_unit = forms.CharField(
        max_length=255,
        required=False,
        help_text="Department or unit (optional)"
    )
    country = forms.CharField(
        max_length=2,
        help_text="Two-letter country code (e.g., 'US')"
    )
    state = forms.CharField(
        max_length=255,
        help_text="State or province"
    )
    locality = forms.CharField(
        max_length=255,
        help_text="City or locality"
    )
    key_algorithm = forms.ChoiceField(
        choices=KeyAlgorithm.choices,
        initial=KeyAlgorithm.RSA,
        help_text="Key algorithm to use"
    )
    key_size = forms.ChoiceField(
        choices=[
            (2048, 'RSA 2048-bit'),
            (4096, 'RSA 4096-bit (Recommended)'),
            (256, 'ECDSA P-256'),
            (384, 'ECDSA P-384'),
        ],
        initial=4096,
        help_text="Key size"
    )
    validity_years = forms.IntegerField(
        min_value=1,
        max_value=30,
        initial=10,
        help_text="How long the CA certificate should be valid"
    )


class CASetupView(AdminOrSuperAdminRequiredMixin, View):
    """View for initial CA setup wizard."""

    template_name = 'ca/setup.html'

    def get(self, request):
        form = CASetupForm()
        return render(request, self.template_name, {'form': form})

    def post(self, request):
        form = CASetupForm(request.POST)

        if form.is_valid():
            try:
                ca_key = form.provision_key()
                subject = issuer.build_subject(
                    form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'],
                    organizational_unit=form.cleaned_data['organizational_unit'],
                    country=form.cleaned_data['country'],
                    state=form.cleaned_data['state'],
                    locality=form.cleaned_data['locality'],
                )
                certificate_pem = issuer.create_root_certificate(
                    ca_key.private_key,
                    subject,
                    timedelta(days=365 * form.cleaned_data['validity_years']),
                )

                # Create CA record
                ca = CertificateAuthority(
                    name=form.cleaned_data['name'],
                    common_name=form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'],
                    organizational_unit=form.cleaned_data['organizational_unit'],
                    country=form.cleaned_data['country'],
                    state=form.cleaned_data['state'],
                    locality=form.cleaned_data['locality'],
                    validity_years=form.cleaned_data['validity_years'],
                    certificate_pem=certificate_pem,
                    is_active=True,
                    not_before=timezone.now(),
                    not_after=timezone.now() + timedelta(days=365 * form.cleaned_data['validity_years']),
                    created_by=request.user,
                )
                ca.attach_key(ca_key)
                ca.save()

                # Parse serial number from certificate if possible
                try:
                    from cryptography import x509
                    cert = x509.load_pem_x509_certificate(certificate_pem.encode())
                    ca.serial_number = format(cert.serial_number, 'x')
                    ca.not_before = cert.not_valid_before_utc
                    ca.not_after = cert.not_valid_after_utc
                    ca.save()
                except Exception:
                    pass  # Serial number extraction is optional

                # Log the CA creation
                AuditLog.log(
                    action=AuditLog.Action.CA_CREATED,
                    resource_type='certificate_authority',
                    resource_id=ca.id,
                    resource_name=ca.name,
                    user=request.user,
                    details={
                        'common_name': ca.common_name,
                        'organization': ca.organization,
                        'key_algorithm': ca.key_algorithm,
                        'key_size': ca.key_size,
                        'key_backend': ca.key_backend,
                        'validity_years': ca.validity_years,
                    },
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                )

                messages.success(request, f"Certificate Authority '{ca.name}' created successfully!")
                return redirect('core:dashboard')

            except SigningError as e:
                messages.error(request, f"Signing error: {e.message}")
            except ValueError as e:
                messages.error(request, str(e))
            except Exception as e:
                messages.error(request, f"An error occurred: {str(e)}")

        return render(request, self.template_name, {'form': form})


class CADetailView(LoginRequiredMixin, DetailView):
    """View for displaying CA details."""

    model = CertificateAuthority
    template_name = 'ca/detail.html'
    context_object_name = 'ca'

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        ca = self.object
        if ca:
            context['certificate_count'] = ca.certificates.count()
            context['active_count'] = ca.certificates.filter(status='active').count()
            context['child_cas'] = ca.children.all()
            context['has_active_children'] = ca.children.filter(status=CAStatus.ACTIVE).exists()
        return context


class CADownloadView(LoginRequiredMixin, View):
    """Download CA certificate or chain."""

    def get(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        # Check if chain download requested
        download_chain = request.GET.get('chain') == '1'

        # Log the download
        AuditLog.log(
            action=AuditLog.Action.CERT_DOWNLOADED,
            resource_type='certificate_authority',
            resource_id=ca.id,
            resource_name=ca.name,
            user=request.user,
            details={'file_type': 'ca_chain' if download_chain else 'ca_certificate'},
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )

        if download_chain:
            # Download full chain from this CA up to root
            content = ca.get_chain_pem()
            filename = ca.name.replace(' ', '_').replace('/', '-') + '_chain.crt'
        else:
            # Download just this CA's certificate
            content = ca.certificate_pem
            filename = ca.name.replace(' ', '_').replace('/', '-') + '.crt'

        response = HttpResponse(content, content_type='application/x-pem-file')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response


class CRLView(View):
    """
    Public endpoint to serve the Certificate Revocation List.

    No authentication required - CRLs are public by design.
    Returns DER-encoded CRL with standard content-type.
    """

    def get(self, request, pk=None):
        if pk:
            ca = get_object_or_404(CertificateAuthority, pk=pk)
        else:
            ca = CertificateAuthority.objects.filter(is_active=True).first()

        if not ca:
            return HttpResponse("No CA configured", status=404)

        try:
            # Refresh CRL if cache is invalid
            if not ca.crl_cache_valid:
                ca.refresh_crl()

            # Prefer DER format (standard for CRL distribution)
            if ca.crl_der:
                response = HttpResponse(
                    bytes(ca.crl_der),
                    content_type='application/pkix-crl'
                )
                response['Content-Disposition'] = 'inline; filename="ca.crl"'
            else:
                # Fall back to PEM if DER not available
                response = HttpResponse(
                    ca.crl_pem,
                    content_type='application/x-pem-file'
                )
                response['Content-Disposition'] = 'inline; filename="ca.crl"'

            # Cache headers
            response['Cache-Control'] = 'public, max-age=3600'  # 1 hour client cache
            return response

        except Exception as e:
            return HttpResponse(f"Error generating CRL: {e}", status=503)


class CAListView(LoginRequiredMixin, ListView):
    """List all CAs showing hierarchy."""
    model = CertificateAuthority
    template_name = 'ca/list.html'
    context_object_name = 'cas'

    def get_queryset(self):
        return CertificateAuthority.objects.select_related(
            'parent', 'created_by'
        ).order_by('ca_type', 'name')

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        # Build tree structure for template
        root_cas = self.get_queryset().filter(parent__isnull=True)
        context['ca_tree'] = self._build_tree(root_cas)
        return context

    def _build_tree(self, cas):
        """Recursively build CA hierarchy tree."""
        tree = []
        for ca in cas:
            node = {
                'ca': ca,
                'children': self._build_tree(ca.children.all())
            }
            tree.append(node)
        return tree


class IntermediateCAForm(KeyStorageMixin):
    """Form for creating an intermediate CA."""

    name = forms.CharField(
        max_length=255,
        help_text="A friendly name for this intermediate CA"
    )
    common_name = forms.CharField(
        max_length=255,
        help_text="The CN for the intermediate CA certificate"
    )
    organization = forms.CharField(
        max_length=255,
        help_text="Your organization name"
    )
    organizational_unit = forms.CharField(
        max_length=255,
        required=False,
        help_text="Department or unit (optional)"
    )
    country = forms.CharField(
        max_length=2,
        help_text="Two-letter country code"
    )
    state = forms.CharField(
        max_length=255,
        help_text="State or province"
    )
    locality = forms.CharField(
        max_length=255,
        help_text="City or locality"
    )
    key_algorithm = forms.ChoiceField(
        choices=KeyAlgorithm.choices,
        initial=KeyAlgorithm.RSA,
        help_text="Key algorithm to use"
    )
    key_size = forms.ChoiceField(
        choices=[
            (2048, 'RSA 2048-bit'),
            (4096, 'RSA 4096-bit (Recommended)'),
            (256, 'ECDSA P-256'),
            (384, 'ECDSA P-384'),
        ],
        initial=4096,
        help_text="Key size"
    )
    validity_years = forms.IntegerField(
        min_value=1,
        max_value=20,
        initial=5,
        help_text="How long the intermediate CA certificate should be valid"
    )
    path_length = forms.IntegerField(
        min_value=0,
        max_value=5,
        initial=0,
        help_text="Maximum chain depth below this CA (0 = can only sign end-entity certificates)"
    )


class IntermediateCACreateView(AdminOrSuperAdminRequiredMixin, View):
    """Create an intermediate CA signed directly by parent."""

    template_name = 'ca/create_intermediate.html'

    def get(self, request, pk):
        parent_ca = get_object_or_404(CertificateAuthority, pk=pk)
        if not parent_ca.can_sign:
            messages.error(request, "Parent CA cannot sign (air-gapped, expired, or no private key)")
            return redirect('core:ca_detail', pk=pk)

        # Pre-populate form with parent's values
        initial = {
            'organization': parent_ca.organization,
            'organizational_unit': parent_ca.organizational_unit,
            'country': parent_ca.country,
            'state': parent_ca.state,
            'locality': parent_ca.locality,
            'key_algorithm': parent_ca.key_algorithm,
        }
        form = IntermediateCAForm(initial=initial)
        return render(request, self.template_name, {'form': form, 'parent_ca': parent_ca})

    def post(self, request, pk):
        parent_ca = get_object_or_404(CertificateAuthority, pk=pk)
        if not parent_ca.can_sign:
            messages.error(request, "Parent CA cannot sign")
            return redirect('core:ca_detail', pk=pk)

        form = IntermediateCAForm(request.POST)
        if form.is_valid():
            try:
                ca_key = form.provision_key()
                subject = issuer.build_subject(
                    form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'],
                    organizational_unit=form.cleaned_data['organizational_unit'],
                    country=form.cleaned_data['country'],
                    state=form.cleaned_data['state'],
                    locality=form.cleaned_data['locality'],
                )
                csr = issuer.create_csr(ca_key.private_key, subject)

                # Sign the CSR with the parent CA
                certificate_pem = issuer.sign_intermediate(
                    parent_ca,
                    csr,
                    path_length=form.cleaned_data['path_length'],
                    validity=timedelta(days=365 * form.cleaned_data['validity_years']),
                )

                # Create the intermediate CA record
                intermediate_ca = CertificateAuthority(
                    name=form.cleaned_data['name'],
                    common_name=form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'],
                    organizational_unit=form.cleaned_data['organizational_unit'],
                    country=form.cleaned_data['country'],
                    state=form.cleaned_data['state'],
                    locality=form.cleaned_data['locality'],
                    ca_type=CAType.INTERMEDIATE,
                    parent=parent_ca,
                    status=CAStatus.ACTIVE,
                    path_length=form.cleaned_data['path_length'],
                    validity_years=form.cleaned_data['validity_years'],
                    certificate_pem=certificate_pem,
                    csr_pem=csr,
                    is_active=True,
                    created_by=request.user,
                )
                intermediate_ca.attach_key(ca_key)

                # Parse certificate for dates and serial
                try:
                    from cryptography import x509
                    cert = x509.load_pem_x509_certificate(certificate_pem.encode())
                    intermediate_ca.serial_number = format(cert.serial_number, 'x')
                    intermediate_ca.not_before = cert.not_valid_before_utc
                    intermediate_ca.not_after = cert.not_valid_after_utc
                except Exception:
                    intermediate_ca.not_before = timezone.now()
                    intermediate_ca.not_after = timezone.now() + timedelta(
                        days=365 * form.cleaned_data['validity_years']
                    )

                intermediate_ca.save()

                # Log creation
                AuditLog.log(
                    action=AuditLog.Action.INTERMEDIATE_CA_CREATED,
                    resource_type='certificate_authority',
                    resource_id=intermediate_ca.id,
                    resource_name=intermediate_ca.name,
                    user=request.user,
                    details={
                        'common_name': intermediate_ca.common_name,
                        'parent_ca_name': parent_ca.name,
                        'parent_ca_id': str(parent_ca.id),
                        'path_length': intermediate_ca.path_length,
                        'key_backend': intermediate_ca.key_backend,
                        'validity_years': intermediate_ca.validity_years,
                    },
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                )

                messages.success(
                    request,
                    f"Intermediate CA '{intermediate_ca.name}' created successfully!"
                )
                return redirect('core:ca_list')

            except SigningError as e:
                messages.error(request, f"Signing error: {e.message}")
            except Exception as e:
                messages.error(request, f"An error occurred: {str(e)}")

        return render(request, self.template_name, {'form': form, 'parent_ca': parent_ca})


class CAKeyExportView(AdminOrSuperAdminRequiredMixin, View):
    """Export CA private key for offline storage."""

    def get(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        if not ca.has_exportable_key:
            messages.error(request, "No exportable private key (the CA may be air-gapped, or its key held in an HSM or KMS)")
            return redirect('core:ca_detail', pk=pk)

        # Log the export
        AuditLog.log(
            action=AuditLog.Action.CA_KEY_EXPORTED,
            resource_type='certificate_authority',
            resource_id=ca.id,
            resource_name=ca.name,
            user=request.user,
            details={'action': 'private_key_export'},
            ip_address=get_client_ip(request),
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )

        private_key = ca.get_private_key()
        filename = ca.name.replace(' ', '_').replace('/', '-') + '_private_key.pem'
        response = HttpResponse(private_key, content_type='application/x-pem-file')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response


class CAKeyRemoveView(AdminOrSuperAdminRequiredMixin, View):
    """Permanently remove CA private key from database (air-gap)."""

    template_name = 'ca/remove_key.html'

    def get(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        if not ca.has_exportable_key:
            messages.error(request, "No private key to remove")
            return redirect('core:ca_detail', pk=pk)

        # For root CAs, check that at least one intermediate exists
        if ca.is_root and not ca.children.filter(status=CAStatus.ACTIVE).exists():
            messages.warning(
                request,
                "You should create at least one intermediate CA before air-gapping the root CA."
            )

        return render(request, self.template_name, {'ca': ca})

    def post(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        if not ca.has_exportable_key:
            messages.error(request, "No private key to remove")
            return redirect('core:ca_detail', pk=pk)

        # Confirmation check - user must type CA name
        confirmation = request.POST.get('confirm', '')
        if confirmation != ca.name:
            messages.error(request, "Confirmation failed. Please type the CA name exactly.")
            return render(request, self.template_name, {'ca': ca})

        try:
            # Remove the private key
            ca.remove_private_key(request.user)

            # Log the removal
            AuditLog.log(
                action=AuditLog.Action.CA_KEY_REMOVED,
                resource_type='certificate_authority',
                resource_id=ca.id,
                resource_name=ca.name,
                user=request.user,
                details={'action': 'air_gap'},
                ip_address=get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
            )

            messages.success(
                request,
                f"Private key removed from '{ca.name}'. The CA is now air-gapped."
            )
            return redirect('core:ca_list')

        except ValueError as e:
            messages.error(request, str(e))
            return render(request, self.template_name, {'ca': ca})


class CAKeyRestoreView(AdminOrSuperAdminRequiredMixin, View):
    """Temporarily restore an air-gapped CA's private key."""

    template_name = 'ca/restore_key.html'

    def get(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        if not ca.is_air_gapped:
            messages.error(request, "This CA is not air-gapped")
            return redirect('core:ca_detail', pk=pk)

        return render(request, self.template_name, {'ca': ca})

    def post(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        if not ca.is_air_gapped:
            messages.error(request, "This CA is not air-gapped")
            return redirect('core:ca_detail', pk=pk)

        private_key_pem = request.POST.get('private_key_pem', '').strip()
        if not private_key_pem:
            messages.error(request, "Please provide the private key")
            return render(request, self.template_name, {'ca': ca})

        try:
            # Restore the private key (validates it matches the certificate)
            ca.restore_private_key(private_key_pem, request.user)

            # Log the restoration
            AuditLog.log(
                action=AuditLog.Action.CA_KEY_RESTORED,
                resource_type='certificate_authority',
                resource_id=ca.id,
                resource_name=ca.name,
                user=request.user,
                details={'action': 'key_restore'},
                ip_address=get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
            )

            messages.success(
                request,
                f"Private key restored for '{ca.name}'. The CA can now sign certificates."
            )
            return redirect('core:ca_list')

        except ValueError as e:
            messages.error(request, str(e))
            return render(request, self.template_name, {'ca': ca})


class IntermediateCACSRView(AdminOrSuperAdminRequiredMixin, View):
    """Generate CSR for an intermediate CA to be signed offline (Administrators and Super Admins only)."""

    template_name = 'ca/create_intermediate_csr.html'

    def get(self, request, pk):
        parent_ca = get_object_or_404(CertificateAuthority, pk=pk)
        # Pre-populate form with parent's values
        initial = {
            'organization': parent_ca.organization,
            'organizational_unit': parent_ca.organizational_unit,
            'country': parent_ca.country,
            'state': parent_ca.state,
            'locality': parent_ca.locality,
            'key_algorithm': parent_ca.key_algorithm,
        }
        form = IntermediateCAForm(initial=initial)
        return render(request, self.template_name, {'form': form, 'parent_ca': parent_ca})

    def post(self, request, pk):
        parent_ca = get_object_or_404(CertificateAuthority, pk=pk)
        form = IntermediateCAForm(request.POST)

        if form.is_valid():
            try:
                ca_key = form.provision_key()
                subject = issuer.build_subject(
                    form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'],
                    organizational_unit=form.cleaned_data['organizational_unit'],
                    country=form.cleaned_data['country'],
                    state=form.cleaned_data['state'],
                    locality=form.cleaned_data['locality'],
                )
                csr = issuer.create_csr(ca_key.private_key, subject)

                # Create pending CA record
                pending_ca = CertificateAuthority(
                    name=form.cleaned_data['name'],
                    common_name=form.cleaned_data['common_name'],
                    organization=form.cleaned_data['organization'],
                    organizational_unit=form.cleaned_data['organizational_unit'],
                    country=form.cleaned_data['country'],
                    state=form.cleaned_data['state'],
                    locality=form.cleaned_data['locality'],
                    ca_type=CAType.INTERMEDIATE,
                    parent=parent_ca,
                    status=CAStatus.PENDING,
                    path_length=form.cleaned_data['path_length'],
                    validity_years=form.cleaned_data['validity_years'],
                    csr_pem=csr,
                    is_active=False,  # Not active until certificate is imported
                    created_by=request.user,
                )
                pending_ca.attach_key(ca_key)
                pending_ca.save()

                # Log CSR generation
                AuditLog.log(
                    action=AuditLog.Action.CA_CSR_GENERATED,
                    resource_type='certificate_authority',
                    resource_id=pending_ca.id,
                    resource_name=pending_ca.name,
                    user=request.user,
                    details={
                        'common_name': pending_ca.common_name,
                        'parent_ca_name': parent_ca.name,
                        'status': 'pending',
                        'key_backend': pending_ca.key_backend,
                    },
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                )

                # Return CSR for download
                filename = pending_ca.name.replace(' ', '_').replace('/', '-') + '.csr'
                response = HttpResponse(csr, content_type='application/pkcs10')
                response['Content-Disposition'] = f'attachment; filename="{filename}"'

                messages.info(
                    request,
                    f"CSR generated for '{pending_ca.name}'. Sign it with the parent CA's key and "
                    f"import the certificate."
                )
                return response

            except SigningError as e:
                messages.error(request, f"Signing error: {e.message}")
            except Exception as e:
                messages.error(request, f"An error occurred: {str(e)}")

        return render(request, self.template_name, {'form': form, 'parent_ca': parent_ca})


class IntermediateCAImportView(AdminOrSuperAdminRequiredMixin, View):
    """Import an externally-signed certificate for a pending intermediate CA (Administrators and Super Admins only)."""

    template_name = 'ca/import_certificate.html'

    def get(self, request, pk):
        pending_ca = get_object_or_404(
            CertificateAuthority, pk=pk, status=CAStatus.PENDING
        )
        return render(request, self.template_name, {'ca': pending_ca})

    def post(self, request, pk):
        pending_ca = get_object_or_404(
            CertificateAuthority, pk=pk, status=CAStatus.PENDING
        )

        certificate_pem = request.POST.get('certificate_pem', '').strip()
        if not certificate_pem:
            messages.error(request, "Please provide the signed certificate")
            return render(request, self.template_name, {'ca': pending_ca})

        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            # Parse the uploaded certificate
            cert = x509.load_pem_x509_certificate(certificate_pem.encode())

            # Validate that the certificate's public key matches our CSR
            csr = x509.load_pem_x509_csr(pending_ca.csr_pem.encode())
            cert_pub = cert.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            csr_pub = csr.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

            if cert_pub != csr_pub:
                messages.error(
                    request,
                    "Certificate public key does not match the CSR. "
                    "Please ensure you're uploading the correct certificate."
                )
                return render(request, self.template_name, {'ca': pending_ca})

            # Validate the certificate chains to the parent
            if pending_ca.parent:
                parent_cert = x509.load_pem_x509_certificate(
                    pending_ca.parent.certificate_pem.encode()
                )
                if cert.issuer != parent_cert.subject:
                    messages.error(
                        request,
                        "Certificate was not signed by the expected parent CA."
                    )
                    return render(request, self.template_name, {'ca': pending_ca})

            # Update the CA record
            pending_ca.certificate_pem = certificate_pem
            pending_ca.serial_number = format(cert.serial_number, 'x')
            pending_ca.not_before = cert.not_valid_before_utc
            pending_ca.not_after = cert.not_valid_after_utc
            pending_ca.status = CAStatus.ACTIVE
            pending_ca.is_active = True
            pending_ca.save()

            # Log certificate import
            AuditLog.log(
                action=AuditLog.Action.CA_CERT_IMPORTED,
                resource_type='certificate_authority',
                resource_id=pending_ca.id,
                resource_name=pending_ca.name,
                user=request.user,
                details={
                    'serial_number': pending_ca.serial_number,
                    'not_before': str(pending_ca.not_before),
                    'not_after': str(pending_ca.not_after),
                },
                ip_address=get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
            )

            messages.success(
                request,
                f"Certificate imported successfully. '{pending_ca.name}' is now active."
            )
            return redirect('core:ca_list')

        except ValueError as e:
            messages.error(request, f"Invalid certificate: {e}")
        except Exception as e:
            messages.error(request, f"Error processing certificate: {e}")

        return render(request, self.template_name, {'ca': pending_ca})


def builtin_ocsp_url(request, ca) -> str:
    """This server's own responder. Plain HTTP: responses are signed, and clients expect it."""
    return f"http://{request.get_host()}{reverse('core:ocsp_responder', args=[ca.pk])}"


class OCSPConfigForm(forms.Form):
    """Form for configuring OCSP responder settings."""

    ocsp_responder_url = forms.URLField(
        required=False,
        help_text="Leave empty to keep OCSP out of certificates. Use another address only if "
                  "something else answers for this CA, such as a proxy in front of Pemly."
    )


class OCSPConfigView(AdminOrSuperAdminRequiredMixin, View):
    """View for configuring OCSP responder settings (Administrators and Super Admins only)."""

    template_name = 'ca/ocsp_config.html'

    def get(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)
        form = OCSPConfigForm(initial={
            'ocsp_responder_url': ca.ocsp_responder_url,
        })
        return render(request, self.template_name, self.context(request, ca, form))

    def context(self, request, ca, form):
        return {'ca': ca, 'form': form, 'builtin_url': builtin_ocsp_url(request, ca)}

    def post(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)
        form = OCSPConfigForm(request.POST)

        if form.is_valid():
            ca.ocsp_responder_url = form.cleaned_data['ocsp_responder_url']
            ca.save(update_fields=['ocsp_responder_url'])

            if not ca.ocsp_responder_url:
                messages.warning(request, "Saved with no address, so certificates from this CA carry no OCSP address.")
            elif not ca.has_ocsp_responder:
                messages.warning(
                    request, "Saved, but certificates will not carry the address until you generate "
                             "the OCSP signing certificate."
                )
            else:
                messages.success(request, "Certificates issued by this CA from now on carry that OCSP address.")
            return redirect('core:ca_ocsp_config', pk=pk)

        return render(request, self.template_name, self.context(request, ca, form))


class OCSPGenerateCertView(AdminOrSuperAdminRequiredMixin, View):
    """View for generating or regenerating the OCSP signing certificate (Administrators and Super Admins only)."""

    def post(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        if not ca.can_sign:
            messages.error(
                request,
                "CA cannot sign certificates (missing key, expired, or air-gapped)"
            )
            return redirect('core:ca_ocsp_config', pk=pk)

        try:
            from core.services.ocsp import create_ocsp_signing_certificate

            # Generate OCSP signing certificate
            result = create_ocsp_signing_certificate(
                ca=ca,
                validity_days=365,  # 1 year
                key_algorithm=ca.key_algorithm,
                key_size=ca.key_size if ca.key_algorithm == 'rsa' else 256
            )

            # Save the OCSP signing certificate and key
            ca.ocsp_certificate_pem = result['certificate']
            ca.set_ocsp_private_key(result['private_key'])

            # Parse certificate for serial and dates
            try:
                from cryptography import x509
                cert = x509.load_pem_x509_certificate(result['certificate'].encode())
                ca.ocsp_serial_number = format(cert.serial_number, 'x')
                ca.ocsp_not_before = cert.not_valid_before_utc
                ca.ocsp_not_after = cert.not_valid_after_utc
            except Exception:
                ca.ocsp_not_before = timezone.now()
                ca.ocsp_not_after = timezone.now() + timedelta(days=365)

            # Without an address nothing is added to certificates, so the signing certificate
            # alone would do nothing. Use this server's own responder unless one was chosen.
            address_added = not ca.ocsp_responder_url
            if address_added:
                ca.ocsp_responder_url = builtin_ocsp_url(request, ca)

            ca.save()

            # Log the action
            AuditLog.log(
                action=AuditLog.Action.CA_UPDATED,
                resource_type='certificate_authority',
                resource_id=ca.id,
                resource_name=ca.name,
                user=request.user,
                details={'action': 'ocsp_certificate_generated', 'ocsp_responder_url': ca.ocsp_responder_url},
                ip_address=get_client_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
            )

            if address_added:
                messages.success(
                    request,
                    "OCSP is on. Certificates issued by this CA from now on carry the address "
                    f"{ca.ocsp_responder_url}"
                )
            else:
                messages.success(request, "OCSP signing certificate generated successfully.")

        except Exception as e:
            messages.error(request, f"Failed to generate OCSP certificate: {e}")

        return redirect('core:ca_ocsp_config', pk=pk)


class CADeleteView(SuperAdminRequiredMixin, View):
    """Permanently delete a Certificate Authority and all its certificates."""

    template_name = 'ca/delete.html'

    def get(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        # Get counts for display
        child_cas = ca.children.all()
        certificates_count = ca.certificates.count()
        pending_requests_count = ca.pending_requests.count()

        context = {
            'ca': ca,
            'child_cas': child_cas,
            'certificates_count': certificates_count,
            'pending_requests_count': pending_requests_count,
            'can_delete': not child_cas.exists(),
            'can_delete_key': ca.can_delete_external_key,
        }
        return render(request, self.template_name, context)

    def post(self, request, pk):
        ca = get_object_or_404(CertificateAuthority, pk=pk)

        # Cannot delete if has child CAs
        if ca.children.exists():
            messages.error(
                request,
                "Cannot delete this CA because it has child CAs. Delete child CAs first."
            )
            return redirect('core:ca_delete', pk=pk)

        # Confirmation check - user must type CA name
        confirmation = request.POST.get('confirm', '')
        if confirmation != ca.name:
            messages.error(request, "Confirmation failed. Please type the CA name exactly.")
            return self.get(request, pk)

        delete_key = request.POST.get('delete_key') == 'on'
        if delete_key and not ca.can_delete_external_key:
            messages.error(request, "This CA's key cannot be deleted from Pemly. Nothing was deleted.")
            return self.get(request, pk)

        # Store info for audit log before deletion
        ca_id = ca.id
        ca_name = ca.name
        certificates_count = ca.certificates.count()
        pending_requests_count = ca.pending_requests.count()
        details = {
            'certificates_deleted': certificates_count,
            'pending_requests_deleted': pending_requests_count,
        }
        if ca.has_external_key:
            details.update(key_backend=ca.key_backend, key_reference=ca.key_reference)

        key_deletion_date = None
        try:
            with transaction.atomic():
                # Delete certificates and pending requests (cascade)
                ca.certificates.all().delete()
                ca.pending_requests.all().delete()

                # Delete the CA
                ca.delete()

                # Last, so that if the store refuses, everything above is undone.
                if delete_key:
                    key_deletion_date = get_backend(ca.key_backend).schedule_deletion(ca.key_reference)
                    details['key_deletion_date'] = key_deletion_date.isoformat()

                # Log the deletion
                AuditLog.log(
                    action=AuditLog.Action.CA_DELETED,
                    resource_type='certificate_authority',
                    resource_id=ca_id,
                    resource_name=ca_name,
                    user=request.user,
                    details=details,
                    ip_address=get_client_ip(request),
                    user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                )
        except SigningError as exc:
            messages.error(
                request, f"The key could not be scheduled for deletion, so nothing was deleted. {exc.message}"
            )
            return self.get(request, pk)

        messages.success(
            request,
            f"Certificate Authority '{ca_name}' has been deleted along with "
            f"{certificates_count} certificate(s) and {pending_requests_count} pending request(s)."
        )
        if key_deletion_date:
            messages.info(
                request,
                f"AWS will delete its key on {key_deletion_date:%B %-d, %Y}. "
                "Until then you can cancel that in the AWS console."
            )
        return redirect('core:ca_list')
