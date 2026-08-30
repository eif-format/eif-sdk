# Examples

Six runnable programs. Each is self-contained and writes to `build/`.

```bash
pip install -e ".[dev]"
cd examples
python 01_quickstart.py
```

| Example | Shows |
|---|---|
| [`01_quickstart.py`](01_quickstart.py) | Generate a key, seal an image, verify it, read the report |
| [`02_tamper_localisation.py`](02_tamper_localisation.py) | Edit a sealed image and see which tiles are identified |
| [`03_chain_of_custody.py`](03_chain_of_custody.py) | A claim moving through an insurer, and what happens when an entry is deleted |
| [`04_challenge_binding.py`](04_challenge_binding.py) | The recapture attack and the nonce that addresses it, with a working challenge server |
| [`05_selective_disclosure.py`](05_selective_disclosure.py) | Prove one image region belongs to the sealed capture without revealing the rest |
| [`06_device_attestation.py`](06_device_attestation.py) | Implementing an L5 verifier against a device registry |

[`check_test_vectors.py`](check_test_vectors.py) validates this implementation against the shared conformance vectors:

```bash
git clone https://github.com/eif-format/specification.git
python check_test_vectors.py specification/testvectors
```

If you are writing an implementation in another language, port that script. It is about a hundred lines and it is the interoperability contract.

## The two worth running first

**`02`** is the clearest demonstration of what distinguishes EIF from a whole-file hash: an 80×60 pixel edit is reported as four specific tiles with their pixel bounds, rather than as a single "invalid".

**`04`** is the most important to understand before deploying. It shows a case where the file verifies perfectly at every cryptographic level and should still be rejected — a real camera photographing a generated image on a screen. Cryptography establishes integrity; the challenge establishes that the capture happened inside a session you opened. A deployment needs both, and the format only gives you half.

## Note on the images

The examples generate synthetic images from a fixed seed. No real photographs ship in this repository — real claim photographs are personal data and do not belong in a public repo. `_support.py` holds the generators.
