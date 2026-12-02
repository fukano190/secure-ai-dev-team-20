"""Secure, department-scoped employee search.

The caller must pass the authenticated server-side principal, never an actor or
 department identifier supplied by the request body. ``EmployeeDirectory`` is
 responsible for resolving that principal to their authorized department and
 for performing a parameterized, department-scoped lookup in the data store.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, Sequence


class SearchErrorCode(str, Enum):
    INVALID_INPUT = "invalid_input"
    NO_RESULTS = "no_results"
    FORBIDDEN = "forbidden"
    SERVICE_FAILURE = "service_failure"


class EmployeeSearchError(Exception):
    """Base error with a stable code suitable for mapping to API responses."""

    def __init__(self, code: SearchErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code


class InvalidSearchInput(EmployeeSearchError):
    def __init__(self, message: str = "query must be non-empty and limit must be 1..100") -> None:
        super().__init__(SearchErrorCode.INVALID_INPUT, message)


class NoEmployeesFound(EmployeeSearchError):
    def __init__(self) -> None:
        super().__init__(SearchErrorCode.NO_RESULTS, "no employees matched the search")


class EmployeeSearchForbidden(EmployeeSearchError):
    def __init__(self) -> None:
        super().__init__(SearchErrorCode.FORBIDDEN, "employee search is not authorized")


class EmployeeSearchUnavailable(EmployeeSearchError):
    def __init__(self) -> None:
        super().__init__(SearchErrorCode.SERVICE_FAILURE, "employee search is temporarily unavailable")


@dataclass(frozen=True, slots=True)
class EmployeeSummary:
    """The only employee fields exposed by this search operation."""

    name: str
    work_email: str


class EmployeeDirectory(Protocol):
    """Server-side data access contract; do not implement from client input."""

    def authorized_department_for(self, authenticated_principal: object) -> str:
        """Return the principal's authorized department or raise PermissionError."""
        ...

    def search_in_department(
        self, department_id: str, query: str, limit: int
    ) -> Sequence[EmployeeSummary]:
        """Search only this department using parameterized database queries."""
        ...


def search_employees(
    query: str,
    limit: int,
    *,
    authenticated_principal: object,
    directory: EmployeeDirectory,
) -> list[EmployeeSummary]:
    """Search employees in the logged-in user's server-authorized department.

    ``authenticated_principal`` must come from trusted authentication middleware.
    Department identifiers are resolved by the server-side directory and are
    deliberately not accepted as function/request input. Results expose only
    name and business email. Errors distinguish invalid input, no matches,
    access denial, and operational failures.

    The directory implementation must use parameterized queries, enforce the
    department scope in the data query itself, and return no more than ``limit``
    rows. It must not trust a department identifier from a client.
    """
    if not isinstance(query, str) or not query.strip():
        raise InvalidSearchInput("query must be a non-empty string")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise InvalidSearchInput("limit must be an integer from 1 to 100")

    normalized_query = query.strip()
    try:
        department_id = directory.authorized_department_for(authenticated_principal)
        rows = directory.search_in_department(department_id, normalized_query, limit)
    except PermissionError as exc:
        raise EmployeeSearchForbidden() from exc
    except EmployeeSearchError:
        raise
    except Exception as exc:
        # Do not expose database, infrastructure, or internal exception details.
        raise EmployeeSearchUnavailable() from exc

    if not rows:
        raise NoEmployeesFound()

    # Rebuild the public response shape to prevent accidental exposure of any
    # extra fields returned by a directory implementation.
    return [EmployeeSummary(name=row.name, work_email=row.work_email) for row in rows[:limit]]
