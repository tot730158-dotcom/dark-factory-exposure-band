"""Error model and JSON error envelope helpers."""

from __future__ import annotations


class ApiError(Exception):
    """An error that maps directly to an HTTP response envelope."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = int(status)
        self.code = code
        self.message = message

    def envelope(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def unauthenticated(message: str = "authentication required") -> ApiError:
    return ApiError(401, "unauthenticated", message)


def forbidden(message: str = "caller is not permitted to perform this action") -> ApiError:
    return ApiError(403, "forbidden", message)


def not_found(message: str = "resource not found") -> ApiError:
    return ApiError(404, "not_found", message)


def conflict(code: str, message: str) -> ApiError:
    return ApiError(409, code, message)
