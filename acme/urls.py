from django.urls import path

from . import console, views

app_name = 'acme'

urlpatterns = [
    # For administrators
    path('', console.ManageView.as_view(), name='manage'),
    path('authorities/<uuid:ca_id>/', console.IssuerUpdateView.as_view(), name='issuer-update'),
    path('keys/create/', console.KeyCreateView.as_view(), name='key-create'),
    path('keys/<uuid:pk>/revoke/', console.KeyRevokeView.as_view(), name='key-revoke'),
    path('clients/<uuid:pk>/revoke/', console.ClientRevokeView.as_view(), name='client-revoke'),

    # For ACME clients
    path('<uuid:ca_id>/directory', views.directory, name='directory'),
    path('<uuid:ca_id>/new-nonce', views.nonce, name='new-nonce'),
    path('<uuid:ca_id>/new-account', views.new_account, name='new-account'),
    path('<uuid:ca_id>/account/<uuid:account_id>', views.account, name='account'),
    path('<uuid:ca_id>/account/<uuid:account_id>/orders', views.orders, name='orders'),
    path('<uuid:ca_id>/key-change', views.key_change, name='key-change'),
    path('<uuid:ca_id>/new-order', views.new_order, name='new-order'),
    path('<uuid:ca_id>/order/<uuid:order_id>', views.order, name='order'),
    path('<uuid:ca_id>/order/<uuid:order_id>/finalize', views.finalize, name='finalize'),
    path('<uuid:ca_id>/certificate/<uuid:order_id>', views.certificate, name='certificate'),
    path('<uuid:ca_id>/authorization/<uuid:authorization_id>', views.authorization, name='authorization'),
    path('<uuid:ca_id>/challenge/<uuid:challenge_id>', views.challenge, name='challenge'),
    path('<uuid:ca_id>/revoke-cert', views.revoke, name='revoke-cert'),
]
