"""URL registration for apps.assessment (mounted at /api/v1/assessment/)."""

from django.urls import path, re_path

from . import views

app_name = "assessment"

urlpatterns = [
    # assignments and submissions
    path("offerings/<uuid:offering_id>/assignments/", views.AssignmentListCreate.as_view(), name="assignments"),
    path("assignments/<uuid:pk>/", views.AssignmentDetail.as_view(), name="assignment"),
    path("assignments/<uuid:assignment_id>/submission/", views.OwnSubmissionView.as_view(), name="own-submission"),
    path("assignments/<uuid:assignment_id>/submissions/", views.SubmissionList.as_view(), name="submissions"),
    path("assignments/<uuid:assignment_id>/files/", views.AssignmentFilesView.as_view(), name="assignment-files"),
    path("assignments/<uuid:assignment_id>/files/mine/", views.OwnAssignmentFilesView.as_view(),
         name="assignment-files-mine"),
    path("submission-files/<uuid:pk>/", views.SubmissionFileDetail.as_view(), name="submission-file"),
    path("submission-files/<uuid:pk>/download/", views.SubmissionFileDownload.as_view(),
         name="submission-file-download"),
    path("assignments/<uuid:assignment_id>/similarity/", views.SimilarityView.as_view(), name="similarity"),
    # quizzes
    path("offerings/<uuid:offering_id>/quizzes/", views.QuizListCreate.as_view(), name="quizzes"),
    path("quizzes/<uuid:pk>/", views.QuizDetail.as_view(), name="quiz"),
    path("quizzes/<uuid:quiz_id>/questions/", views.QuestionListCreate.as_view(), name="questions"),
    path("questions/<uuid:pk>/", views.QuestionDetail.as_view(), name="question"),
    path("quizzes/<uuid:quiz_id>/attempt/", views.QuizAttemptView.as_view(), name="attempt"),
    path("quizzes/<uuid:quiz_id>/attempt/submit/", views.QuizAttemptSubmitView.as_view(), name="attempt-submit"),
    path("quizzes/<uuid:quiz_id>/attempts/", views.QuizAttemptList.as_view(), name="attempts"),
    path("attempts/<uuid:pk>/mark/", views.QuizAttemptMarkView.as_view(), name="attempt-mark"),
    # grades
    path("offerings/<uuid:offering_id>/grades/", views.GradebookView.as_view(), name="gradebook"),
    re_path(r"^offerings/(?P<offering_id>[0-9a-f-]{36})/grades/bulk/(?P<action>submit|approve|publish)/$",
            views.GradeBulkView.as_view(), name="grades-bulk"),
    path("grades/", views.GradeQueueView.as_view(), name="grades"),
    path("my/grades/", views.MyGradesView.as_view(), name="my-grades"),
    path("grades/<uuid:pk>/", views.GradeDetail.as_view(), name="grade"),
    path("grades/<uuid:pk>/submit/", views.GradeSubmitView.as_view(), name="grade-submit"),
    path("grades/<uuid:pk>/approve/", views.GradeApproveView.as_view(), name="grade-approve"),
    path("grades/<uuid:pk>/return/", views.GradeReturnView.as_view(), name="grade-return"),
    path("grades/<uuid:pk>/publish/", views.GradePublishView.as_view(), name="grade-publish"),
    path("grades/<uuid:pk>/history/", views.GradeHistoryView.as_view(), name="grade-history"),
    # appeals and corrections
    path("grade-requests/", views.GradeRequestListCreate.as_view(), name="grade-requests"),
    path("grade-requests/<uuid:pk>/decide/", views.GradeRequestDecideView.as_view(), name="grade-request-decide"),
]
