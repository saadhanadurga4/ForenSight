class AppError(Exception):
    """Base application error serialized cleanly to HTTP JSON responses."""

    def __init__(self, message: str, code: str = "APP_ERROR", status_code: int = 500) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code

    def to_dict(self) -> dict[str, str]:
        return {
            "error": self.message,
            "code": self.code,
        }


class SafetyViolation(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(
            message=f"Safety policy violation: {message}",
            code="SAFETY_VIOLATION",
            status_code=403,
        )


class InvalidInput(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(
            message=f"Invalid input: {message}",
            code="INVALID_INPUT",
            status_code=400,
        )


class NotFound(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(
            message=f"Not found: {message}",
            code="NOT_FOUND",
            status_code=404,
        )


class ConflictError(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(
            message=f"Conflict: {message}",
            code="CONFLICT",
            status_code=409,
        )


class UnauthorizedError(AppError):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(
            message=message,
            code="UNAUTHORIZED",
            status_code=401,
        )


class ForbiddenError(AppError):
    def __init__(self, message: str = "Forbidden") -> None:
        super().__init__(
            message=message,
            code="FORBIDDEN",
            status_code=403,
        )


class RateLimitError(AppError):
    def __init__(self, message: str = "Too many attempts; please wait and try again") -> None:
        super().__init__(
            message=message,
            code="RATE_LIMITED",
            status_code=429,
        )

