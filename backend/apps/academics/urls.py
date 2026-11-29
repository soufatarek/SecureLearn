"""URL registration point for apps.academics (mounted by config/urls.py; see docs/SPEC.md)."""

from django.urls import path
from rest_framework.routers import SimpleRouter

from . import views

app_name = "academics"

router = SimpleRouter()
router.register("faculties", views.FacultyViewSet, basename="faculty")
router.register("departments", views.DepartmentViewSet, basename="department")
router.register("programmes", views.ProgrammeViewSet, basename="programme")
router.register("terms", views.TermViewSet, basename="term")
router.register("courses", views.CourseViewSet, basename="course")
router.register("offerings", views.OfferingViewSet, basename="offering")

urlpatterns = [
    path("public/catalogue/", views.PublicCatalogueView.as_view(), name="public-catalogue"),
    path("my/enrolments/", views.MyEnrolmentsView.as_view(), name="my-enrolments"),
    path("offerings/<uuid:offering_id>/enrolments/", views.OfferingEnrolmentsView.as_view(),
         name="offering-enrolments"),
    path("offerings/<uuid:offering_id>/instructors/", views.OfferingInstructorsView.as_view(),
         name="offering-instructors"),
    path("offerings/<uuid:offering_id>/instructors/<uuid:user_id>/",
         views.OfferingInstructorDetailView.as_view(), name="offering-instructor"),
    path("enrolments/<uuid:pk>/", views.EnrolmentDetailView.as_view(), name="enrolment-detail"),
    *router.urls,
]
