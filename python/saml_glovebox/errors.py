"""The exceptions of the Python SDK."""


class GloveboxError(Exception):
    """The base class of the errors of the client."""


class UsageError(GloveboxError):
    """The caller supplied parameters or local setup that the SDK cannot use.

    The cause is a local validation, serialization or operating-system error. This is not a
    reply of saml-glovebox.
    """
