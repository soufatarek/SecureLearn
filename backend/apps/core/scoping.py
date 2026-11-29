"""Declarative RBAC scope paths attached to models (consumed by apps.rbac.services).

Each scoped model sets ``rbac = ScopePaths(...)`` with ORM lookup paths (from the
model itself) to the organisational unit ids and owner ids. A grant at a scope
type only reaches a model that declares the matching path; models with no paths
are reachable only through UNIVERSITY-scope grants (deny by default).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScopePaths:
    faculty: str | None = None  # lookup to faculties.id
    department: str | None = None  # lookup to departments.id
    offering: str | None = None  # lookup to course_offerings.id (COURSE scope)
    owner: tuple[str, ...] = ()  # lookups to users.id that count as "own" (OR-ed)


NO_SCOPE = ScopePaths()


def via_offering(path: str = "offering", owner: tuple[str, ...] = ()) -> ScopePaths:
    """ScopePaths for a model that reaches course_offerings through FK lookup ``path``."""
    return ScopePaths(
        faculty=f"{path}__course__department__faculty_id",
        department=f"{path}__course__department_id",
        offering=f"{path}_id" if "__" not in path else f"{path}__id",
        owner=owner,
    )
