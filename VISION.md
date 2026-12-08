# vatkit Vision

## Mission

Build an open-source reference library for the verifiable audit trail (VAT) protocol that
RAND proposed for AI-enabled biological design: Berke et al., *Verifiable Audit Trails for
AI-Enabled Biological Design Tools*, PE-A4613-1, June 2026
(<https://www.rand.org/pubs/perspectives/PEA4613-1.html>). The paper specifies a protocol and
states that it does not present a working implementation (p. 27). It recommends releasing an
open-source reference implementation before standardization, so that the community finds gaps
in the specification before they are frozen (p. 24).

vatkit supplies what any deployment of that protocol needs: recording executions, signing and
sealing the record, interfaces for notarization and transparency, packaging evidence, and
verifying it. Tool integrations, screening policy and hosted services are built on top of
vatkit and are not part of it.

A verifier using vatkit should be able to answer two separate questions:

1. Does a submitted artifact match an authenticated record of how it was made?
2. Does the submitted evidence account for every record in the committed session?

The first is RAND's provenance question. The second is this project's extension: honest
individual records do not stop a designer from disclosing only the favourable members of a
larger search. The two stay separate in code, in reports and in documentation.

## Principles

**Small trusted base.** The verifier is the security-critical component: synthesis providers
and regulators run it on evidence supplied by the party being checked. Its code should be
small enough to audit, and every dependency needs a reason the standard library cannot meet.

**Build on existing standards.** RAND names in-toto for attestations, W3C PROV-O for
provenance and RO-Crate for packaging (p. 10). vatkit's records should be readable by tools
that already speak those standards, and vatkit defines its own formats only where they fall
short.

**Fail closed.** Every signed object has exactly one byte encoding. Untrusted evidence is
parsed strictly, and anything the verifier cannot interpret is reported as a failure, never
ignored.

**Record observed bytes.** Inputs, outputs and artifacts are committed by cryptographic hash
over their exact bytes. The record never paraphrases what happened, and it keeps out data the
caller did not choose to publish.

**State the assurance level in every result.** RAND recommends that any deployment state its
assurance level and residual risks, and that a tiered assurance schema be developed (pp. vii,
29). Every vatkit record says how it was captured and what it did not observe, and no report
presents a local signature as notarization or a local clock as an independent timestamp.

**Domain neutral.** RAND records every computation as an activity with typed inputs and
outputs, whatever tool performed it (p. 8). vatkit's core does the same; biology-specific
vocabulary belongs in layers above it.

**Work offline.** RAND lists network connectivity during a design run as a non-requirement
(p. 25). Recording and local verification need no network; notarization and transparency
happen afterwards.

**Authenticate records with post-quantum signatures.** The local recorder signs each
execution statement with ML-DSA-87. The verifier obtains the recorder's public key, its
role, and the permitted signature algorithm from its own trust bundle. SHA-256 digests
bind the artifact bytes to the signed statement. The exported bytes remain readable, so
confidentiality depends on how the evidence is stored and shared.
[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

## How the Protocol Maps onto vatkit

**Recording.** An execution reaches vatkit in one of three ways: vatkit calls a Python
function, vatkit runs an external command, or another system that ran the work (a workflow
engine, for example) reports what it observed. Each produces the same kind of signed record,
which verifies on its own.

**Sealing** (RAND phases 1 and 2). Records from one session are chained and committed to a
signed root that fixes how many records the session contains.

**Notarization and transparency** (RAND phase 3). An independent party checks the sealed
session against a policy and anchors it in an append-only public log, so that backdating
becomes detectable. vatkit defines the formats and the verification; operating a notary or a
log is a deployment decision.

**Verification** (RAND phase 4). A verifier checks integrity, signatures, transparency
evidence and the match between a submitted artifact and a recorded output, then checks
completeness against the committed session. Each check reports what it relied on, and
evidence that is missing is reported as unavailable, not as passed.

**Provenance between executions.** When one execution consumes another's output, the record
says so explicitly and a verifier can check the link. Relationships are recorded, never
inferred.

## Assurance Model and Limits

RAND ranks capture configurations by how much of the tool the recorder can see (pp. 11-12):

| Tier | Mechanism | RAND's stated limit |
| --- | --- | --- |
| Strongest | Tool and recorder co-execute in one trusted execution environment | Not currently feasible for most biodesign software |
| Middle | Kernel or hypervisor monitor intercepting system calls | Needs elevated privileges and trust in the monitor |
| Weakest | Recorder wraps the tool as a subprocess and observes declared I/O | A designer with root can substitute outputs before the log is finalized |

vatkit starts below all three: a recorder in the caller's own process, holding a
software-rooted key, which RAND calls acceptable in lower-risk contexts but weaker (p. 8). The
record format must be able to state every tier, so that stronger capture can be added without
changing what a verifier reads.

At that starting point, the strongest defensible claim is:

> The verifier detects changes to authenticated records, establishes exact binding between a
> submitted artifact and a recorded output, and reports missing records relative to an
> accepted session commitment. It does not establish where or how a computation ran, that the
> recorder was independent of the designer, when the computation happened, or that no other
> computation took place.

Completeness is deliberately narrow. A committed session fixes its number of records, so
evidence revealing fewer is detectably incomplete. It cannot show that the candidates were
fixed before results were known, and it cannot detect a separate, unpublished session. Closing
that gap needs an external chokepoint, such as a synthesis provider, journal or registry that
refuses work without an accepted commitment. Certificate Transparency is the precedent: the
logging protocol (RFC 9162, <https://www.rfc-editor.org/rfc/rfc9162>) makes logged certificates
auditable, and browser policy that rejects unlogged certificates is what makes logging complete
(<https://googlechrome.github.io/CertificateTransparency/ct_policy.html>). Likewise, a hash of a
transcript or other supplied artifact commits to the bytes the producer handed over; it cannot
show that they are complete or truthful.

## Non-Goals

- **Sequence screening or hazard assessment.** vatkit binds an artifact to its record. Whether
  the artifact or its recorded objective is acceptable is the verifier's policy.
- **Governance.** RAND identifies governance, uneven compliance burden and review capacity as
  the main barriers to deployment, ahead of any technical gap (p. vi). Code cannot settle who
  operates a transparency log, how disputes are resolved, or how the system is kept from
  becoming surveillance of legitimate research. vatkit makes those choices configurable; it
  does not make them.
- **Hosted services.** The project operates no notary, log or key service.
- **Platform integrations in the core.** Adapters for particular compute platforms and workflow
  engines live in separate packages that depend on vatkit.
- **Trusted hardware.** vatkit records what a trusted execution environment or kernel monitor
  reports but implements neither.

## Direction

Correctness first, then coverage of the protocol, then integrations. The record and session
formats are written down as specifications separate from the code, so that a second
implementation can be checked against them and the protocol composition can be analysed, which
RAND asks for before implementation-level testing (p. 24). Formats are validated at the event
volumes RAND anticipates for generative design (p. 30) before they are declared stable.

## Sources

Page numbers cite the RAND publication's printed pages. RAND's terms prohibit posting the
publication online and encourage linking to its page, so this repository links to it and never
contains a copy. Other external sources are cited by URL.
