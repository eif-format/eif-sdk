# Publishing eif-sdk to PyPI

Pre-flight is done: the package builds, `twine check` passes both artifacts, and the wheel installs clean in an empty environment with the CLI and a full capture/verify round trip working.

**Name status:** `eif-sdk` is available on PyPI. `eif-format` is also available if you want to reserve it.

---

## Decide the module name first

The wheel currently installs a top-level module called `eif`. PyPI already has a distribution called `eif` — Extended Isolation Forest, an anomaly-detection library — which installs a top-level module of the same name. **Install both and the second overwrites the first in `site-packages`.**

The overlap is not far-fetched: isolation forests are standard in fraud analytics, which is EIF's target market.

| | Keep `import eif` | Rename to `import eif_format` |
|---|---|---|
| Collision | Real, permanent | None |
| Reads as | Nicer | Slightly verbose |
| Cost to change | Free now, expensive after adopters | One mechanical pass |

Nothing is released and there are no adopters, so this is the cheapest it will ever be to change. My recommendation is the rename, keeping the distribution name `eif-sdk`.

If you keep `eif`, note it in the README so anyone hitting the clash understands what happened.

---

## Use Trusted Publishing, not an API token

PyPI can verify a GitHub Actions workflow's OIDC identity directly. No token is generated, stored, or pasted anywhere. It is both simpler and safer than the token flow, and `.github/workflows/publish.yml` is already written for it.

### One-time setup

**On PyPI** — Your projects → Publishing → Add a pending publisher:

| Field | Value |
|---|---|
| PyPI project name | `eif-sdk` |
| Owner | `eif-format` |
| Repository name | `eif-sdk` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

**On TestPyPI** — the same, with environment name `testpypi`.

**On GitHub** — Settings → Environments → create `pypi` and `testpypi`. Add yourself as a required reviewer on `pypi`, so a release cannot publish without a deliberate approval.

### Publish

TestPyPI first:

```
Actions → Publish to PyPI → Run workflow → target: testpypi
```

Then verify the published artifact in a clean environment:

```powershell
python -m venv testenv
testenv\Scripts\activate
pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ eif-sdk
eif --version
python -c "import eif; print(eif.__spec_version__)"
```

The `--extra-index-url` matters: TestPyPI does not mirror `cryptography` or `Pillow`, so without it the install fails on dependencies rather than on anything to do with your package.

Real PyPI, once TestPyPI looks right — create a GitHub release tagged `v0.1.0`, which triggers the `pypi` job and waits for your approval.

---

## If you would rather publish by hand

```powershell
cd C:\work\eif-format\eif-sdk
pip install build twine
python -m build
python -m twine check dist/*
python -m twine upload --repository testpypi dist/*
python -m twine upload dist/*
```

Twine will prompt for credentials. Use a scoped API token as the password with `__token__` as the username — never your account password. Generate the token at PyPI → Account settings → API tokens, scope it to the `eif-sdk` project once it exists, and store it in a password manager rather than a file.

Trusted Publishing avoids all of this, which is why it is the recommended path.

---

## Before the first upload

- [ ] Module name decided (see above)
- [ ] `version` in `pyproject.toml` is `0.1.0`
- [ ] `CHANGELOG.md` entry dated
- [ ] `README.md` links are absolute — done, PyPI has no repo context for relative paths
- [ ] `pytest` green
- [ ] `python examples/check_test_vectors.py ../specification/testvectors` green

**A released version number can never be reused on PyPI**, even after deleting the release. If 0.1.0 goes out wrong, the fix is 0.1.1. This is the reason to use TestPyPI first.

---

## After publishing

- Add `pip install eif-sdk` to the specification README and the website
- Add the PyPI badge to the SDK README:
  `[![PyPI](https://img.shields.io/pypi/v/eif-sdk)](https://pypi.org/project/eif-sdk/)`
- Consider reserving `eif-format` on PyPI as a placeholder so nobody else takes a confusingly similar name
