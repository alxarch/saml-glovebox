"""The exceptions of the Python SDK."""


class GloveboxError(Exception):
    """The base class of the errors of the client."""


class UsageError(GloveboxError):
    """The caller supplied parameters or local setup that the SDK cannot use.

    The cause is a local validation or serialization error. This is not a reply of
    saml-glovebox.
    """


class CommandFailed(GloveboxError):
    """A command of `saml_glovebox.commands` stopped with a status that is not 0.

    `status` is its exit status, and a negative number is the signal that stopped it.
    `text` is its stderr: text for a person, which can change.
    """

    def __init__(self, command: str, status: int, text: str) -> None:
        super().__init__(f"saml-glovebox {command} stopped (status {status}): {text}")
        self.command = command
        self.status = status
        self.text = text


class TransportError(GloveboxError):
    """The operating system failed in the call, for example with no free file descriptor.

    The cause is an `OSError`. This is not an error of the parameters. It does not mean that
    the request was not sent: do not send the same message again.
    """
