"""Safe, structured error definitions without echoing user input or internals."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from fastapi.responses import JSONResponse


class GatewayError(Exception):
    """Domain error with fixed HTTP status, reason code, and safe user message."""

    def __init__(
        self,
        status_code: int,
        reason_code: str,
        message: str,
        headers: dict[str, str] | None = None,
        secret_matches_count: int = 0,
    ) -> None:
        super().__init__(reason_code)
        self.status_code = status_code
        self.reason_code = reason_code
        self.message = message
        self.headers = headers or {}
        self.secret_matches_count = max(0, int(secret_matches_count))


def error_response(
    status_code: int,
    reason_code: str,
    message: str,
    request_id: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "error": {
            "code": reason_code,
            "message": message,
            "request_id": request_id,
        }
    }
    return JSONResponse(status_code=status_code, content=body, headers=headers)


def http_exception_to_safe_response(exc: HTTPException, request_id: str) -> JSONResponse:
    code = "HTTP_ERROR"
    message = "Запрос не может быть обработан."
    if exc.status_code == 401:
        code = "AUTH_REQUIRED"
        message = "Требуется действительный токен доступа."
    elif exc.status_code == 403:
        code = "ACCESS_DENIED"
        message = "Недостаточно прав для выполнения операции."
    elif exc.status_code == 404:
        code = "NOT_FOUND"
        message = "Запрошенный ресурс не найден."
    elif exc.status_code == 405:
        code = "METHOD_NOT_ALLOWED"
        message = "Метод HTTP не поддерживается."
    return error_response(exc.status_code, code, message, request_id)
