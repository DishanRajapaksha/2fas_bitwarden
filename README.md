# otp2bitwarden

Convert `otpauth://totp/...` entries into a Bitwarden-compatible JSON import file.

## What It Does

Each non-empty line in the input file must be a full TOTP URI, for example:

```text
otpauth://totp/a@example.com?secret=AGDDE4Vdgdfgd7OFXRUKLKS7EFU&issuer=A
```

The converter maps that line to Bitwarden fields like this:

- `issuer` -> `name`
- account label -> `login.username`
- full original line -> `login.totp`

For the example above:

- `name` becomes `A`
- `username` becomes `a@example.com`
- `totp` stays the full `otpauth://...` line

## Project Layout

- `cmd/otp2bitwarden`: CLI entrypoint
- `internal/bitwarden`: conversion logic and tests
- `import/`: default input folder, ignored by Git
- `export/`: default output folder, ignored by Git
- `sample_data/`: example input and output files

## Requirements

- Go `1.24`

## Usage

Place your source file at `import/otp.txt`, then run:

```bash
go run ./cmd/otp2bitwarden
```

By default this reads:

```text
import/otp.txt
```

and writes:

```text
export/bitwarden.json
```

### Custom Paths

```bash
go run ./cmd/otp2bitwarden -input sample_data/otp.txt -output export/bitwarden.json
```

### Write to Stdout

```bash
go run ./cmd/otp2bitwarden -output -
```

## Input Rules

- One `otpauth://totp/...` URI per line
- Empty lines are ignored
- Only `otpauth://totp` entries are accepted
- Each entry must include a `secret`

If `issuer` is missing, the converter falls back to the issuer prefix in the label, such as `GitHub:alice@example.com`. If neither is present, it falls back to the username.

## Output Shape

The generated file follows the Bitwarden import structure used in `sample_data/bitwarden.json`:

```json
{
    "encrypted": false,
    "items": [
        {
            "favorite": false,
            "id": "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX",
            "login": {
                "totp": "otpauth://totp/...",
                "username": "alice@example.com"
            },
            "name": "Example",
            "type": 1
        }
    ]
}
```

## Test

```bash
go test ./...
```
