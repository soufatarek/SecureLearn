/** WP5 registration point (assignments, submissions, quizzes, grading workflow, appeals). */
import type { FeatureModule } from '@/app/types'
import { AssignmentDetailPage, AssignmentsPage, SubmissionsPage } from './AssignmentPages'
import { ApprovalsPage, GradeRequestsPage, GradebookPage, MyGradesPage } from './GradePages'
import { QuizAttemptPage, QuizAttemptsPage, QuizEditPage, QuizzesPage } from './QuizPages'

export const feature: FeatureModule = {
  name: 'assessment',
  routes: [
    { path: '/courses/:offeringId/assignments', element: <AssignmentsPage />, access: { anyPermission: ['assignment.view', 'assignment.view_enrolled'] } },
    { path: '/assignments/:assignmentId', element: <AssignmentDetailPage />, access: { anyPermission: ['assignment.view', 'assignment.view_enrolled'] } },
    { path: '/assignments/:assignmentId/submissions', element: <SubmissionsPage />, access: { anyPermission: ['submission.view'] } },
    { path: '/courses/:offeringId/quizzes', element: <QuizzesPage />, access: { anyPermission: ['quiz.view', 'quiz.view_enrolled'] } },
    { path: '/quizzes/:quizId/edit', element: <QuizEditPage />, access: { anyPermission: ['quiz.manage'] } },
    { path: '/quizzes/:quizId/attempt', element: <QuizAttemptPage />, access: { anyPermission: ['quiz.attempt_own'] } },
    { path: '/quizzes/:quizId/attempts', element: <QuizAttemptsPage />, access: { anyPermission: ['quiz_attempt.view'] } },
    { path: '/courses/:offeringId/gradebook', element: <GradebookPage />, access: { anyPermission: ['grade.enter', 'grade.view'] } },
    { path: '/approvals/grades', element: <ApprovalsPage />, access: { anyPermission: ['grade.approve'] } },
    { path: '/my/grades', element: <MyGradesPage />, access: { anyPermission: ['grade.view_own'] } },
    { path: '/grade-requests', element: <GradeRequestsPage />, access: { anyPermission: ['grade_request.view', 'grade_request.view_own', 'grade_request.decide'] } },
  ],
  nav: [
    { label: 'My grades', to: '/my/grades', section: 'Learning', access: { anyPermission: ['grade.view_own'] } },
    { label: 'Grade approvals', to: '/approvals/grades', section: 'Teaching', access: { anyPermission: ['grade.approve'] } },
    { label: 'Appeals and changes', to: '/grade-requests', section: 'Teaching', access: { anyPermission: ['grade_request.view', 'grade_request.decide'] } },
    { label: 'My appeals', to: '/grade-requests', section: 'Learning', access: { anyPermission: ['grade_request.view_own'] } },
  ],
}
