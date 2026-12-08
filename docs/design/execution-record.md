# Design: the execution record as an in-toto Statement

Status: proposed. Date: 2026-09-27.
Context: `VISION.md` (layer 2, "Signed execution nodes"); `reference/api-design-survey.md`.
Specifications checked for this document (fetched 2026-09-27):
in-toto Attestation Framework v1 (`spec/v1/statement.md`, `resource_descriptor.md`,
`envelope.md`, `digest_set.md`, `field_types.md`, `README.md` parsing rules,
`spec/predicates/link.md`, `docs/new_predicate_guidelines.md`) and DSSE v1.0.2
(`envelope.md`, `protocol.md`).

## Summary

Every execution vatkit records becomes one in-toto Statement v1, serialized as RFC 8785
canonical JSON and signed by the recorder in a DSSE envelope. The Statement's `subject` lists
what the execution produced. A new predicate type, `execution/v0.1`, carries its inputs,
instrument, outcome, timing, environment and assurance profile. A node is identified by the
SHA-256 of its signed payload bytes. Artifact bytes travel beside the envelope and are optional:
a node verifies without them, and each artifact's availability is reported separately.

This replaces the current `vatkit-node/1` format, which is a vatkit-specific envelope whose
payload must contain exactly one `call.json` input and, on success, one `return.json` result.

## Goals

1. Any in-toto or DSSE tool can parse a vatkit node, find it by the digest of an output, and
   check its recorder signature without vatkit.
2. One record shape covers the three ways an execution reaches vatkit: a Python call vatkit
   invokes, an external command vatkit runs, and an execution someone else observed (a
   workflow engine plugin).
3. A node verifies on its own, without the journal that produced it and without the session it
   is later placed in.
4. vatkit's own verifier stays strict: one byte encoding per record, no unknown fields, no
   type coercion.
5. The record states what it does not prove.

Out of scope here: session logs and sealing (layer 4), bundles (layer 5), notarization and
transparency (layer 6). The design only has to leave room for them.

## The envelope

A node is a DSSE v1.0.2 JSON envelope:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 of the canonical Statement bytes>",
  "signatures": [{"keyid": "<recorder key id>", "sig": "<base64 ML-DSA-87 signature>"}]
}
```

- `payloadType` is `application/vnd.in-toto+json`, as the in-toto envelope spec requires. The
  predicate-specific form (`application/vnd.in-toto.<predicate>+json`) is reserved for
  predicates whose specification lives in the in-toto repository.
- The signature is ML-DSA-87 over `PAE("application/vnd.in-toto+json", payload_bytes)`, as vatkit
  already computes it.
- `keyid` is the SHA-256 thumbprint of the raw public key. DSSE treats `keyid` as an
  unauthenticated hint; vatkit uses it only to select a key from the verifier's trust
  configuration, and the signed predicate names the recorder key separately (see
  `recorder.keyid` below).
- vatkit produces standard base64. DSSE requires verifiers to accept both standard and
  URL-safe base64, so vatkit's verifier will accept both. The current code accepts standard
  only.
- An envelope may carry more than one signature. The recorder's signature is required. A later
  co-signature (for example a notary's) is added to the same envelope without changing the
  payload, so it does not change the node's identity.

**Payload bytes.** The payload must be the RFC 8785 canonical encoding of the Statement.
Signature validity does not depend on this: DSSE signs bytes and the specification advises
against depending on canonicalization for security. vatkit requires it for three other
reasons: the same execution always yields the same bytes, node identity is stable across
tools, and a re-serialized payload is detectable. A verifier rejects a payload whose parsed
value does not re-encode to identical bytes.

## Node identity

`node_id = SHA-256(payload bytes)`, lowercase hex.

The current `vatkit-node/1` hashes the whole node, including signatures and inline blobs. Hashing
only the signed Statement means:

- adding a co-signature, or attaching or dropping artifact bytes, leaves the identity unchanged;
- identity is what the recorder attested to, not how the evidence was transported;
- another node can cite this one with an in-toto ResourceDescriptor whose `digest` is
  `{"sha256": node_id}`. The in-toto spec gives exactly this pattern as its "pointer to another
  in-toto attestation" example.

## The Statement

```jsonc
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [ <ResourceDescriptor>, ... ],     // what the execution produced
  "predicateType": "<vatkit TypeURI>/execution/v0.1",
  "predicate": { ... }                           // defined below
}
```

### Subjects: what the execution produced

The in-toto spec defines `subject` as the artifacts the attestation applies to, matched purely
by digest. vatkit puts the execution's outputs there, so a verifier holding an artifact (a
sequence, a structure file, a return value) finds the record by the artifact's SHA-256. That is
RAND's fourth verification check (p. 9): the submitted artifact matches a recorded output.

Every subject is a ResourceDescriptor with `name` and `digest.sha256` set, and optionally
`mediaType` and `annotations`. Names are unique within a Statement.

| Execution kind | Subjects |
| --- | --- |
| Python call, succeeded | `return`: the canonical return-value document. `return/bytes/0000`, `return/bytes/0001`, ...: byte values extracted from the return value. Any artifacts a result adapter classifies as outputs, under the adapter's names. |
| Command, succeeded or failed | Each product file, named by its path relative to the working directory, like `in-toto-run`. |
| Observed (engine plugin) | The outputs the observer reports, named by the observer (for Nextflow, `<emit>/<relative path>`). |
| Any execution that produced nothing | `outcome`: the canonical outcome document (below). |

**Failed, cancelled and output-less executions.** The in-toto spec does not forbid an empty
`subject` array, but a Statement with no subjects cannot be found by digest in tools such as
Archivista, which index Statements by subject. vatkit therefore gives every Statement at least
one subject. When an execution produced no outputs, the single subject is `outcome`, a
canonical document stating the status and the sanitized error:

```json
{"error": {"code": "FUNCTION_ERROR", "module": "builtins", "type": "KeyError"}, "status": "function_error"}
```

The current format also stores a fixed `message` string in the sanitized exception. It carries
no information and is dropped.

### Artifact names

A name is a relative POSIX path: 1 to 256 characters, `/`-separated segments, no empty
segment, no `.` or `..` segment, no leading `/`, no backslash, no control characters. Names
starting with `call`, `return` or `outcome` are reserved for vatkit's own documents. The current
rule forbids `/` entirely; allowing it is needed for command products and engine emit names.

### Media types replace artifact kinds

The current `Artifact.kind` is a closed list of biology-specific values (`fasta`, `pdb_id`,
`msa`, ...). ResourceDescriptor's `mediaType` does that job with an open, standard vocabulary,
and `annotations` can carry domain terms such as EDAM identifiers (the nf-core `meta.yml`
convention). The core drops `kind`. vatkit's own documents use:

| Document | mediaType |
| --- | --- |
| Canonical value document (`call`, `return`) | `application/vnd.vatkit.value+json` |
| Extracted byte value | `application/octet-stream` |
| Outcome document | `application/vnd.vatkit.outcome+json` |

These media types are not registered with IANA. RFC 6838, which the in-toto spec cites, allows
`vnd.` for vendor types; registering or switching to the `x.` prefix is an open question.

## The `execution/v0.1` predicate

Field names follow the in-toto convention (lowerCamelCase) and timestamps are RFC 3339 UTC
with a fixed six-digit fraction, which the in-toto Timestamp type permits.

```jsonc
{
  "execution": {
    "id": "7a1c0c4e-5b1e-4c0e-9d7e-0c3b2f1a9e11",     // UUID, stable across retries of one request
    "attempt": 1,                                       // 1-based; retries are separate nodes
    "status": "succeeded",                              // succeeded | function_error | cancelled
    "preparedAt": "2026-09-27T15:02:11.000412Z",        // inputs frozen, before execution could start
    "observedAt": "2026-09-27T15:02:11.183007Z",        // terminal outcome observed by the recorder
    "clock": "recorder-local"                           // what the timestamps are measured by
  },
  "instrument": {
    "type": "python-function",
    "module": "pipeline.scoring",
    "qualname": "scale",
    "sourceSha256": "5d41402abc4b2a76b9719d911017c592ae0e93b76a2b0cf6e0b4e8e3b0f5c0a1"
  },
  "materials": [
    {"name": "call", "digest": {"sha256": "..."}, "mediaType": "application/vnd.vatkit.value+json"},
    {"name": "call/bytes/0000", "digest": {"sha256": "..."}, "mediaType": "application/octet-stream"}
  ],
  "byproducts": [],                                     // intermediates, logs, stream digests
  "outcome": {"domain": null, "resultAdapter": null},
  "environment": {"python": "3.11.14", "platform": "Linux-5.15.0-191-generic-x86_64"},
  "recorder": {
    "keyid": "c7c6...e0",                              // thumbprint of the signing recorder key
    "profile": "basic-local-recorder/1",
    "uncaptured": ["filesystem", "subprocess", "logs", "network", "external-side-effects"],
    "software": {"name": "vatkit", "version": "0.1.0"}
  }
}
```

### `execution`

- `id` identifies the request, not the attempt. A retry reuses the `id` and increments
  `attempt`, and each attempt is its own node. Dropping failed attempts would hide executions,
  which is the selective-disclosure problem the session commitment exists to expose.
- `status` is the recorder's observation of how the execution ended. It is separate from
  `outcome.domain`, which is a result adapter's interpretation (a folding run can return
  normally and still report a domain failure).
- `preparedAt` and `observedAt` are named for what they measure, as the in-toto predicate
  guidelines ask. `clock` states that both come from the recorder's own clock; a later profile
  with a trusted time source changes this value.

### `instrument`: what ran

A tagged object, one variant per execution kind. The RO-Crate term (`instrument` on a
`CreateAction`) was chosen so the export mapping is direct.

| `type` | Fields |
| --- | --- |
| `python-function` | `module`, `qualname`, `sourceSha256` (null when source was unavailable) |
| `command` | `argv` (list of strings), `executable` (ResourceDescriptor with digest of the resolved binary), `container` (ResourceDescriptor with the image digest, optional) |
| `observed` | `observer` (name and version of the reporting software, e.g. a Nextflow plugin), `task` (observer-defined identifiers, e.g. process name and task hash), and the `command` fields when known |

Only `python-function` is in scope for the first implementation. The other two are defined
now so the predicate does not need a major version change when they arrive.

### `materials`: what went in

A list of ResourceDescriptors, each with `name` and `digest`, names unique, the same rules as
the Link predicate's `materials`.

- **Python call.** `call` is the canonical value document `{"args": [...], "kwargs": {...}}`,
  with byte values replaced by tagged references and listed separately as `call/bytes/NNNN`.
  This is the current `call.json` codec, unchanged.
- **Command.** Each input file by relative path, hashed before the command starts, like
  in-toto-run's materials.
- **References to other nodes** (layer 7, sketched here only so the shape fits). An input that
  came from another node's output is two descriptors: the value as usual, and a pointer
  `{"name": "ref/0000", "digest": {"sha256": <producer node_id>}, "mediaType":
  "application/vnd.in-toto+json", "annotations": {"output": "return", "destination":
  "/args/0"}}`. The signed binding says which producer output was used where; the provenance
  verifier checks that the digests agree.

### `byproducts`: what else came out

A list of ResourceDescriptors for artifacts that are recorded but are not outputs: an adapter's
intermediates, logs, and for commands the digests of stdout and stderr. The Link predicate's
`byproducts` is an opaque object; vatkit uses a typed list so every byproduct can be checked by
digest like a subject. Stream contents are recorded by digest, not inline, because tool output
in biodesign can contain sequences.

### `outcome`

- `domain`: a result adapter's interpretation, `{"status": "succeeded" | "failed" |
  "rejected", "code": <string or null>}`, or null.
- `resultAdapter`: `{"name", "version"}` of the adapter that classified artifacts, or null.

### `environment`

Self-reported by the recorder process: `python`, `platform`, and for commands the working
directory and a filtered list of environment variable names and values. Nothing here is
attested; the `recorder.profile` says so.

### `recorder`: who recorded it, and how strongly

- `keyid` names the recorder key. The verifier requires a valid envelope signature from this
  key, in the recorder role, and rejects the node otherwise. This binds the Statement to one
  intended signer even when the envelope carries several signatures.
- `profile` is the assurance profile (`basic-local-recorder/1` today). It determines how the
  rest of the record may be interpreted.
- `uncaptured` lists what the capture boundary did not observe, as machine-readable tokens.
  The current format uses a single fixed English sentence.
- `software` identifies the recording software and version.

## Bytes: separate from the envelope, optional

The signed Statement contains digests only. Artifact bytes are transported beside it:

- **Single-file form.** The envelope carries an extension field, `vatkitBlobs`, mapping SHA-256
  to base64 bytes. DSSE allows producers to add envelope fields and requires consumers to
  ignore fields they do not recognize, so the file stays a valid envelope for other tools. The
  field is unsigned; that is safe because every blob is checked against a signed digest.
- **Store form.** Bytes live in a content-addressed directory (`blobs/<sha256>`) or, later,
  inside a bundle. The envelope file itself is then a plain DSSE envelope.

Bytes are optional. Verification separates two questions:

1. Is the Statement authentic? (signature, recorder role, canonical payload, strict schema)
2. For each subject, material and byproduct: are its bytes available, and do they match?
   Each is reported as `verified`, `unavailable` or `mismatch`.

A `mismatch` makes the node `TAMPERED`. An `unavailable` artifact does not; it is reported.
This replaces the current rule that every blob must be present, which caps a node at 64 MiB and
cannot represent large inputs such as multiple sequence alignments or reference databases.
Decoding a `VatResult.value` still requires the `return` document and its byte values.

## Verification procedure

In this order, following the DSSE protocol:

1. Parse the envelope JSON (duplicate keys rejected). Ignore unrecognized envelope fields other
   than `vatkitBlobs`.
2. Require `payloadType == "application/vnd.in-toto+json"`.
3. Decode `payload` (standard or URL-safe base64) to bytes.
4. For each signature, use `keyid` only to select candidate keys from the verifier's trust
   configuration; verify ML-DSA-87 over `PAE(payloadType, payload bytes)`.
5. Parse the same payload bytes that were verified; never re-extract them from the envelope.
6. Require canonical bytes, `_type == https://in-toto.io/Statement/v1`, and the vatkit
   `predicateType`. Validate the Statement and predicate strictly.
7. Require a valid signature from `predicate.recorder.keyid`, and that key to be trusted in the
   recorder role.
8. Check the cross-field rules: at least one subject; unique names; `outcome` subject present
   exactly when no other outputs exist; `status` and error consistent; `preparedAt` not after
   `observedAt`; value documents decodable and their byte references listed.
9. Check each available blob against its digest and report availability.

Outcomes: `OK`, `BAD_SIGNATURE` (no valid trusted recorder signature, or a signature whose
`keyid` names a trusted key fails to verify), `TAMPERED` (anything in steps 5 to 9 fails), plus
the per-artifact availability report. Signatures from keys outside the trust configuration are
reported and do not change the outcome.

The current verifier parses the statement before checking the signature (`verify_node_signature`
calls `node.statement()` first). DSSE's protocol verifies before parsing; this design follows
DSSE.

## Strictness and the in-toto parsing rules

The in-toto parsing rules tell consumers to ignore unrecognized fields "unless otherwise noted
in the predicate specification", so that minor versions can add fields. vatkit's predicate
specification will note otherwise: a vatkit verifier rejects unknown fields in the Statement and
in the `execution/v0.1` predicate, and rejects any type coercion. Three reasons:

- A vatkit report states what was verified. A field the verifier does not understand cannot be
  reported as verified, and silently dropping it would misstate what the recorder signed.
- Unknown fields cannot appear by accident: the payload is signed, so only a recorder could add
  one, and a recorder of a newer version should be identified by a newer `predicateType`.
- The in-toto versioning rules already treat every `0.x` version as a major version with its own
  TypeURI. While the predicate is `0.x`, every schema change gets a new TypeURI anyway.

Other in-toto consumers may apply the standard lenient rule; nothing in the Statement depends on
them seeing a field they ignore.

## What the record proves

Under `basic-local-recorder/1`, a verified node proves that the holder of a trusted recorder key
signed a statement saying that an execution identified by `execution.id` consumed the listed
materials and produced the listed subjects and byproducts, with the stated status, at the stated
recorder-clock times. It does not prove where or how the execution ran, that the recorder was
independent of the person running it, when the execution happened, that `environment` is
accurate, or that no other execution took place. `recorder.uncaptured` lists the observation
gaps in machine-readable form.

The recorder key must not sign any other in-toto Statements. The payload type is shared by all
in-toto attestations, so domain separation rests on `predicateType`; a key that also signs, say,
SLSA provenance would let those Statements be presented alongside vatkit nodes under the same
key.

## Alternatives considered

- **Keep the vatkit-specific envelope.** Rejected: no existing tool can read it, and RAND names
  in-toto as the attestation framework (p. 10).
- **The in-toto Link predicate (`link/v0.3`).** It already has `name`, `command`, `materials`,
  `byproducts` and `environment`, and in-toto layouts can verify it. Rejected as the primary
  format because `byproducts` and `environment` are opaque objects with no schema, a Python
  call is not a command, and there is nowhere to state status, timing semantics or assurance
  profile. A command execution could additionally be emitted as a Link Statement later for
  layout-based verification.
- **SLSA Provenance v1.** Rejected: its `runDetails.builder.id` identifies a trusted build
  platform and alone determines the SLSA Build level. A local recorder is not one, so using it
  would misstate assurance.
- **Inputs as subjects.** Rejected: in-toto consumers match subjects to the artifact being
  evaluated, and in vatkit's use that is an output (a submitted sequence). Inputs go in
  `materials`, as in the Link predicate and in-toto-run.
- **Empty `subject` for failed executions.** Allowed by the spec but leaves the node unfindable
  in subject-indexed stores. Replaced by the `outcome` subject.
- **Node identity over the whole envelope.** Rejected: identity would change when a notary
  co-signs or when bytes are attached.

## Changes from `vatkit-node/1`

| `vatkit-node/1` | `execution/v0.1` |
| --- | --- |
| vatkit envelope with `node_format`, one signature exactly | DSSE envelope, `application/vnd.in-toto+json`, one or more signatures |
| `node_id` hashes signatures and inline blobs | `node_id` hashes the signed payload only |
| `inputs`, `results`, `intermediates` lists of `Artifact` | `materials`, `subject`, `byproducts` ResourceDescriptors |
| Closed `kind` enum | `mediaType` plus `annotations` |
| Artifact names without `/` | Relative POSIX paths |
| Every blob required, 64 MiB total | Blobs optional; availability reported per artifact |
| `function` identity only | `instrument` with python-function, command and observed variants |
| `dispatched_at`, `recorded_at` | `preparedAt`, `observedAt`, `clock` |
| `uncaptured` as one fixed sentence | `uncaptured` as a token list |
| Signature checked after parsing | Signature checked before parsing |

## Open questions

1. **TypeURI domain.** The predicate needs a URI the project controls, ideally resolving to the
   predicate specification. vatkit has no domain or public repository yet.
2. **Vetting.** Whether to submit `execution` to the in-toto predicate vetting process once
   it stabilizes. The in-toto guidelines ask why existing predicates do not cover the use case;
   the Alternatives section is the draft answer.
3. **Media type prefix.** `vnd.vatkit.*` unregistered, register it, or use `x.vatkit.*`.
4. **`vatkitBlobs` versus store-only.** Whether the single-file form is worth an unsigned
   extension field, or whether nodes should always be a plain envelope plus a separate store.
5. **Cached executions.** A workflow engine can report a result reused from an earlier run
   (Nextflow's `onTaskCached`). Is that a node with its own status (`reused`) citing the
   original node, or no node at all?
6. **Retries.** Whether `attempt` belongs in `execution` or whether each attempt should get its
   own `execution.id` linked to the request by a separate field.
7. **Integral floats.** The value codec inherits RFC 8785's behaviour (`3.0` encodes as `3`).
   Document it as part of `application/vnd.vatkit.value+json`, or tag floats.
