# vatkit

**vatkit is alpha-level software.** The record format is evolving, and session-level verification is planned.

vatkit is a Python library for recording a function call and verifying its result offline.
It implements the execution-recording part of the protocol proposed in RAND’s
[*Verifiable Audit Trails for AI-Enabled Biological Design Tools*](https://www.rand.org/pubs/perspectives/PEA4613-1.html).
The [project vision](VISION.md) explains how these records fit into the protocol and how
vatkit plans to check whether a disclosed session is complete.

The recorder signs a statement about the function, its inputs, its outputs, and its exit
status using ML-DSA-87. A reviewer can load the exported record, verify it with the
recorder's public key, and recover the recorded return value without rerunning the function.

## Install from source

From a checkout, use Python 3.11 or later on a Unix-like system. The local journal uses
POSIX file locking. Installation pulls in `cryptography>=50.0.0` for ML-DSA-87.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

## Record a call

This example creates a temporary recorder identity for one run. Run it in a fresh working
directory. The journal holds the execution state, `result.json` carries the signed record
and its artifact bytes, and `recorder-trust.json` contains the public key.

```python
from pathlib import Path

from vatkit import LocalSigner, TrustBundle, VatRecorder, vat


@vat
def count_lines(data):
    return len(data.splitlines())


signer = LocalSigner.generate()
TrustBundle.of(signer).save(Path("recorder-trust.json"))

with VatRecorder("journal", signer) as recorder:
    result = count_lines.with_recorder(recorder).call(b"first\nsecond\n")
    result.save("result.json")
```

The recorder also supports async functions. In an async caller, use
`await fn.with_recorder(recorder).call.aio(...)`.

## Verify the export

Give the verifier the recorder's public trust bundle through an authenticated channel
independent of the submitted record. Retain that trusted copy for verification.
The following can run in a separate Python process with just vatkit and the two JSON files.

```python
from pathlib import Path

from vatkit import TrustBundle, VatResult

trusted_recorders = TrustBundle.load(Path("recorder-trust.json"))
verified = VatResult.load("result.json", trust=trusted_recorders)
print(verified.value)  # 2
```

Loading verifies the recorder signature and the hashes of the included artifacts before
returning the result. The signature authenticates what the key holder recorded. The
recorder runs in the caller's process and uses the local clock. Inputs, outputs, and
attached artifacts are readable by anyone who receives the export.

## Project status

The library supports individual Python calls, including signed failure and cancellation
outcomes. Its journal tracks interrupted calls so they can be inspected without silently
running them again. Session completeness checks, independent notarization, and transparency
logs are planned. See the [project vision](VISION.md) and the
[proposed in-toto record format](docs/design/execution-record.md).

Run the test suite from the checkout with the virtual environment active.

```sh
python -m pip install 'pytest>=7.4'
python -m pytest -q
```

Released under the [MIT License](LICENSE).
