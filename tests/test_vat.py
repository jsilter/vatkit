"""The @vat decorator and VatResult, end to end through a real journal."""
import asyncio

import pytest

from nodes import trust
from vatkit import LocalSigner, VatExecutionError, VatObservationPending, VatRecorder, VatResult, vat
from vatkit.capture import AdaptedResult, VatOutputArtifact
from vatkit.node import DomainOutcome, NodeOutcome, NodeStatus


def test_interrupted_execution_is_not_replayed_and_remains_visible(tmp_path):
    calls = []
    @vat
    def dangerous(value):
        calls.append(value)
        return value
    signer = LocalSigner.generate()
    with VatRecorder(tmp_path / 'journal', signer) as recorder:
        prepared = dangerous.with_recorder(recorder).prepare(1)
        recorder.start(prepared.execution_id)
    with VatRecorder(tmp_path / 'journal', signer) as recorder:
        with pytest.raises(VatObservationPending):
            dangerous.with_recorder(recorder).resume(prepared.execution_id).run()
        assert calls == []
        assert recorder.executions() == [{'execution_id': prepared.execution_id, 'state': 'running',
                                          'cancel_requested': False}]
        assert recorder.completed(prepared.execution_id) is None


def test_local_cancellation_preserves_signed_outcome_and_propagates(tmp_path):
    async def scenario(recorder):
        started = asyncio.Event()
        @vat
        async def waiting():
            started.set()
            await asyncio.Event().wait()
        task = asyncio.create_task(waiting.with_recorder(recorder).call.aio())
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        entry, = recorder.executions()
        assert entry['cancel_requested'] and entry['state'] == 'completed'
        assert recorder.completed(entry['execution_id']).statement().status.value == 'cancelled'
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        asyncio.run(scenario(recorder))


def test_sync_and_async_calls_return_verified_results(tmp_path):
    @vat
    def scale(value, *, factor):
        return {"scaled": value * factor, "raw": bytes([value])}
    @vat
    async def add(left, right):
        return left + right
    signer = LocalSigner.generate()
    with VatRecorder(tmp_path, signer) as recorder:
        result = scale.with_recorder(recorder).call(7, factor=3)
        assert result.status is NodeStatus.SUCCEEDED and result.error is None
        assert result.value == {"scaled": 21, "raw": b"\x07"}
        assert result.verify(trust(signer)).outcome is NodeOutcome.OK
        assert result.verify(trust(LocalSigner.generate())).outcome is NodeOutcome.BAD_SIGNATURE
        assert asyncio.run(add.with_recorder(recorder).call.aio(2, 5)).value == 7
        statement = result.node.statement()
        assert statement.function.function_name == "scale"
        assert statement.function.source_sha256 is not None


def test_function_error_is_signed_without_its_message(tmp_path):
    @vat
    def leak():
        raise KeyError("patient-identifier-123")
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        result = leak.with_recorder(recorder).call()
        assert result.status is NodeStatus.FUNCTION_ERROR
        assert result.error.type == "KeyError" and result.error.code == "FUNCTION_ERROR"
        assert b"patient-identifier-123" not in result.node.canonical_bytes()
        with pytest.raises(VatExecutionError) as error:
            result.value
        assert error.value.result.node_id == result.node_id


def test_result_adapter_records_explicit_artifacts_and_domain_outcome(tmp_path):
    class Fasta:
        name, version = "fasta-writer", "1"
        def __call__(self, value, context):
            return AdaptedResult(
                artifacts=(VatOutputArtifact("design.fasta", "fasta", f">d\n{value}\n".encode()),
                           VatOutputArtifact("trace.log", "log", b"steps", "intermediate")),
                domain_outcome=DomainOutcome(status="succeeded"))
    @vat(result_adapter=Fasta())
    def design():
        return "MKV"
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        result = design.with_recorder(recorder).call()
        by_name = {a.name: a for a in result.artifacts}
        assert by_name["design.fasta"].read_bytes() == b">d\nMKV\n"
        assert by_name["design.fasta"].classification == "output"
        assert by_name["trace.log"].classification == "intermediate"
        assert result.domain_outcome == DomainOutcome(status="succeeded")


def test_repeated_run_returns_the_same_signed_node(tmp_path):
    calls = []
    @vat
    def once(value):
        calls.append(value)
        return value
    with VatRecorder(tmp_path, LocalSigner.generate()) as recorder:
        prepared = once.with_recorder(recorder).prepare(4)
        first, second = prepared.run(), prepared.run()
        assert calls == [4]
        assert first.node.canonical_bytes() == second.node.canonical_bytes()


def test_saved_result_reloads_only_under_the_recorder_key(tmp_path):
    @vat
    def square(value):
        return value * value
    signer = LocalSigner.generate()
    with VatRecorder(tmp_path / "journal", signer) as recorder:
        result = square.with_recorder(recorder).call(9)
    result.save(tmp_path / "square.json")
    loaded = VatResult.load(tmp_path / "square.json", trust=trust(signer))
    assert loaded.value == 81 and loaded.node_id == result.node_id
    with pytest.raises(ValueError, match="untrusted"):
        VatResult.load(tmp_path / "square.json", trust=trust(LocalSigner.generate()))


def test_recorder_directory_has_one_owner(tmp_path):
    with VatRecorder(tmp_path, LocalSigner.generate()):
        with pytest.raises(ValueError, match="Another recorder"):
            VatRecorder(tmp_path, LocalSigner.generate())
