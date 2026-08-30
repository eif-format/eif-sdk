# CLI reference

```
eif <command> [options]
eif --version
```

Exit codes: `0` success, `1` verification failed, `2` usage or file error.

---

## `eif keygen`

Generate a P-256 signing key.

```bash
eif keygen --out signing-key.pem
```

| Option | Default | Description |
|---|---|---|
| `--out` | `eif-signing-key.pem` | Private key path. The public key is written alongside as `*.pub.pem` |

The private key file is written `0600` where the filesystem supports it. Software keys are for development; production capture signs in hardware.

---

## `eif capture`

Seal an image into an EIF file.

```bash
eif capture damage.png --key signing-key.pem --challenge srv-nonce-7f3a \
  --session claim-2026-0041 --make Acme --model Field-1 --os "Android 15" \
  --app-id com.example.claims --app-version 2.3.0 \
  --location 12.9716,77.5946 --location-accuracy 8
```

| Option | Default | Description |
|---|---|---|
| `--key` | required | Signing private key (PEM) |
| `--out` | input with `.eif` extension | Output path |
| `--tile-size` | `64` | One of 16, 32, 64, 128. Smaller means finer localisation and a larger file |
| `--challenge` | none | Server-issued nonce. Omitting it lowers assurance and the CLI says so |
| `--session` | none | Relying-party session identifier |
| `--location` | none | `latitude,longitude` in decimal degrees |
| `--location-accuracy` | `0` | Radius in metres |
| `--make`, `--model`, `--os` | empty | Device identity |
| `--app-id`, `--app-version` | empty | Application identity |

Non-PNG input is re-encoded losslessly to PNG first. The resulting attestation says the pixel buffer was sealed at this time by this key — nothing about where the original came from.

---

## `eif verify`

Run the L1–L5 verification protocol.

```bash
eif verify damage.eif --key signing-key.pub.pem
eif verify damage.eif --json
```

| Option | Description |
|---|---|
| `--key` | Pin the expected signing public key. **Use this.** Without it, verification establishes integrity but not identity |
| `--json` | Emit the full report as JSON for scripting |

Returns `1` if the file does not verify.

---

## `eif inspect`

Print a file's contents without verifying.

```bash
eif inspect damage.eif
```

Shows capture time, device, location, challenge, session, image and grid dimensions, Merkle root, image hash, key ID, and every provenance entry with its signed status.

Inspect displays what the file *claims*. It performs no cryptographic checking — use `verify` for that.

---

## `eif append`

Append a provenance chain entry.

```bash
eif append damage.eif --action received --actor "adjuster:4471" \
  --key adjuster-key.pem --detail '{"queue":"motor-fasttrack"}'
```

| Option | Description |
|---|---|
| `--action` | required. Event name — prefer a stable vocabulary |
| `--actor` | required. Who performed it |
| `--key` | Sign the entry. Unsigned entries are recorded but attribute nothing |
| `--detail` | JSON object of additional detail. Signed, so do not put personal data here |
| `--out` | Write elsewhere instead of in place |

On Windows `cmd`, quote JSON with `"` and escape inner quotes: `--detail "{\"queue\":\"motor\"}"`.

---

## `eif extract`

Write the embedded image out as an ordinary image file.

```bash
eif extract damage.eif --out damage.png
```

The extracted file carries none of EIF's guarantees. Extract for display; keep the `.eif` as the record.

---

## `eif tamper-test`

Alter a region of the embedded image and verify the result, demonstrating localisation.

```bash
eif tamper-test damage.eif --x 300 --y 200 --width 80 --height 60
```

| Option | Default | Description |
|---|---|---|
| `--x`, `--y` | `0` | Top-left of the region to overwrite |
| `--width`, `--height` | `100` | Size of the region |
| `--out` | input with `.tampered.eif` | Output path |

A development aid. It writes a deliberately invalid file — do not point it at anything real.
