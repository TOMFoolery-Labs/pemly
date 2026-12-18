"""
URL configuration for pkife project.
"""

from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

from core.views.health import healthz

urlpatterns = [
    # Container health check; exempt from the HTTPS redirect in production settings.
    path('healthz', healthz, name='healthz'),
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    # API endpoints
    path('api/v1/', include('core.api_urls')),
    # OpenAPI schema and documentation
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('api/docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='api-docs'),
    # ACME clients (certbot, Caddy, cert-manager...)
    path('acme/', include('acme.urls')),
    # Web interface
    path('', include('core.urls')),
]

# Add django-browser-reload for development
if settings.DEBUG:
    urlpatterns += [
        path("__reload__/", include("django_browser_reload.urls")),
    ]
