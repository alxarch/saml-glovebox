"""The exceptions of the Python SDK."""


class GloveboxError(Exception):
    """The base class of the errors of the client."""


class UsageError(GloveboxError):
    """The caller supplied parameters or local setup that the SDK cannot use.

    The cause is a local validation or serialization error. This is not a reply of
    saml-glovebox.
    """


class TransportError(GloveboxError):
    """The operating system failed in the call, for example with no free file descriptor.

    The cause is an `OSError`. This is not an error of the parameters. It does not mean that
    the request was not sent: do not send the same message again.
    """
