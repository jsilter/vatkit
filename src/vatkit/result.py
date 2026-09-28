"""Immutable execution results backed by canonical signed bytes."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Generic, TypeVar

from .canon import sha256_hex
from .node import (DomainOutcome, NodeError, NodeStatus, NodeVerifyReport, SafeException, VatLimits,
                   VatNode, node_result_value, verify_node)
from .roles import TrustBundle

T = TypeVar("T")


class VatExecutionError(NodeError):
    """A terminal execution failure retaining its signed result."""

    def __init__(self, result: "VatResult"):
        super().__init__("EXECUTION_FAILED", "Failed execution nodes do not have a return value.")
        self.result = result


@dataclass(frozen=True)
class VatArtifact:
    name: str
    kind: str
    classification: str
    sha256: str
    bytes_len: int
    _bytes: bytes

    def read_bytes(self) -> bytes:
        if len(self._bytes) != self.bytes_len or sha256_hex(self._bytes) != self.sha256:
            raise NodeError("TAMPERED", "Artifact bytes failed verification.")
        return self._bytes


@dataclass(frozen=True, init=False)
class VatResult(Generic[T]):
    """One verified terminal observation; every accessor decodes the signed bytes afresh."""

    _raw: bytes
    _trust: TrustBundle
    _limits: VatLimits

    def __init__(self, node: VatNode, trust: TrustBundle, limits: VatLimits | None = None):
        limits = limits or VatLimits()
        report = verify_node(node, trust, limits=limits)
        if not report.passed:
            raise NodeError("INVALID_NODE", report.detail)
        object.__setattr__(self, "_raw", node.canonical_bytes())
        object.__setattr__(self, "_trust", trust)
        object.__setattr__(self, "_limits", limits)

    @property
    def node(self) -> VatNode:
        return VatNode.from_bytes(self._raw, limits=self._limits)

    @property
    def node_id(self) -> str:
        return sha256_hex(self._raw)

    @property
    def execution_id(self) -> str:
        return str(self.node.statement().execution_id)

    @property
    def status(self) -> NodeStatus:
        return self.node.statement().status

    @property
    def error(self) -> SafeException | None:
        return self.node.statement().exception

    @property
    def domain_outcome(self) -> DomainOutcome | None:
        return self.node.statement().domain_outcome

    @property
    def value(self) -> T:
        if self.status is not NodeStatus.SUCCEEDED:
            raise VatExecutionError(self)
        return node_result_value(self.node, limits=self._limits)

    @property
    def artifacts(self) -> tuple[VatArtifact, ...]:
        node = self.node
        statement, blobs = node.statement(), node.raw_blobs()
        return tuple(VatArtifact(a.name, a.kind, classification, a.sha256, a.bytes_len, blobs[a.sha256])
                     for classification, entries in (("output", statement.results),
                                                      ("intermediate", statement.intermediates))
                     for a in entries)

    def verify(self, trust: TrustBundle) -> NodeVerifyReport:
        return verify_node(self.node, trust, limits=self._limits)

    def save(self, path: str | Path) -> None:
        self.node.save(path, limits=self._limits)

    @classmethod
    def load(cls, path: str | Path, *, trust: TrustBundle, limits: VatLimits | None = None) -> "VatResult":
        return cls(VatNode.load(path, limits=limits), trust, limits)
