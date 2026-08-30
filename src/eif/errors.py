"""Exception hierarchy.

Callers that want to catch anything raised by this library should catch
:class:`EIFError`. Verification does not raise: it returns a report. These
exceptions signal that a file could not be read or written at all.
"""


class EIFError(Exception):
    """Base class for every error raised by the EIF SDK."""


class EIFFormatError(EIFError):
    """The byte stream is not a well-formed EIF file."""


class EIFCanonicalisationError(EIFError):
    """A value could not be serialised into the canonical signing form."""


class EIFCryptoError(EIFError):
    """A key could not be loaded, or a cryptographic operation failed."""


class EIFImageError(EIFError):
    """Image data could not be decoded, or is not a permitted format."""


class EIFProvenanceError(EIFError):
    """A provenance chain entry could not be appended."""
