"""vatkit: recorder-signed evidence of ordinary Python function calls."""

from .execution import VatObservationPending, VatRecorder, VatStateError
from .local import LocalFunction
from .result import VatExecutionError, VatResult
from .roles import LocalSigner, Role, TrustBundle

__all__ = ["LocalSigner", "Role", "TrustBundle", "VatExecutionError", "VatObservationPending",
           "VatRecorder", "VatResult", "VatStateError", "vat"]


def vat(function=None, **options):
    """Record calls to a sync or async function through a bound ``VatRecorder``.

    Use as ``@vat`` or ``@vat(result_adapter=...)``; call with
    ``fn.with_recorder(recorder).call(...)``, which returns a ``VatResult``.
    """
    def decorate(candidate):
        return LocalFunction(candidate, **options)
    return decorate(function) if function is not None else decorate
