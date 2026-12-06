"""URL registration point for apps.accounts (mounted at /api/v1/auth/ by config/urls.py)."""

from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("login/", views.LoginView.as_view(), name="login"),
    path("login/mfa/totp/", views.LoginTotpView.as_view(), name="login-mfa-totp"),
    path("login/mfa/recovery/", views.LoginRecoveryView.as_view(), name="login-mfa-recovery"),
    path("login/mfa/webauthn/options/", views.LoginWebAuthnOptionsView.as_view(), name="login-mfa-webauthn-options"),
    path("login/mfa/webauthn/verify/", views.LoginWebAuthnVerifyView.as_view(), name="login-mfa-webauthn-verify"),
    path("refresh/", views.RefreshView.as_view(), name="refresh"),
    path("logout/", views.LogoutView.as_view(), name="logout"),
    path("me/", views.MeView.as_view(), name="me"),
    path("me/profile/", views.ProfileView.as_view(), name="me-profile"),
    path("password/change/", views.PasswordChangeView.as_view(), name="password-change"),
    path("password/reset/", views.PasswordResetRequestView.as_view(), name="password-reset"),
    path("password/reset/confirm/", views.PasswordResetConfirmView.as_view(), name="password-reset-confirm"),
    path("sessions/", views.SessionListView.as_view(), name="sessions"),
    path("sessions/revoke-others/", views.SessionRevokeOthersView.as_view(), name="sessions-revoke-others"),
    path("sessions/<uuid:pk>/", views.SessionDetailView.as_view(), name="session-detail"),
    path("mfa/factors/", views.FactorListView.as_view(), name="mfa-factors"),
    path("mfa/factors/<uuid:pk>/", views.FactorDetailView.as_view(), name="mfa-factor-detail"),
    path("mfa/recovery-codes/", views.RecoveryCodesView.as_view(), name="mfa-recovery-codes"),
    path("mfa/enrolment-code/", views.EnrolmentCodeRequestView.as_view(), name="mfa-enrolment-code"),
    path("mfa/totp/setup/", views.TotpSetupView.as_view(), name="mfa-totp-setup"),
    path("mfa/totp/confirm/", views.TotpConfirmView.as_view(), name="mfa-totp-confirm"),
    path("mfa/webauthn/register/options/", views.WebAuthnRegisterOptionsView.as_view(), name="mfa-webauthn-options"),
    path("mfa/webauthn/register/verify/", views.WebAuthnRegisterVerifyView.as_view(), name="mfa-webauthn-verify"),
]
