"""URL registration for apps.delivery (mounted at /api/v1/delivery/ by config/urls.py)."""

from django.urls import path

from . import views

app_name = "delivery"

urlpatterns = [
    path("public/announcements/", views.PublicAnnouncementListView.as_view()),
    path("announcements/public/", views.PublicAnnouncementManageView.as_view()),
    path("announcements/public/<uuid:pk>/", views.PublicAnnouncementDetailView.as_view()),
    path("offerings/<uuid:offering_id>/modules/", views.ModuleListCreateView.as_view()),
    path("modules/<uuid:pk>/", views.ModuleDetailView.as_view()),
    path("modules/<uuid:module_id>/items/", views.ItemListCreateView.as_view()),
    path("items/<uuid:pk>/", views.ItemDetailView.as_view()),
    path("offerings/<uuid:offering_id>/announcements/", views.AnnouncementListCreateView.as_view()),
    path("announcements/<uuid:pk>/", views.AnnouncementDetailView.as_view()),
    path("offerings/<uuid:offering_id>/forum/", views.ForumListCreateView.as_view()),
    path("forum/<uuid:pk>/", views.ForumDetailView.as_view()),
    path("messages/", views.MessageListCreateView.as_view()),
    path("messages/contacts/", views.MessageContactsView.as_view()),
    path("offerings/<uuid:offering_id>/attendance/", views.AttendanceView.as_view()),
]
