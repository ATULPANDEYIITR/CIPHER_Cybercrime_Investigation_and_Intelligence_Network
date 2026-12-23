"""Domain exceptions mapped to safe HTTP responses."""


class CipherError(Exception):
    """Base class for expected application errors."""


class NotFound(CipherError):
    """A requested record does not exist."""


class Conflict(CipherError):
    """A write conflicts with current application state."""


class IntegrityFailure(CipherError):
    """The stored custody history failed its integrity check."""
