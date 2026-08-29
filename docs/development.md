# Development and building

Ordinary users need only Docker. Source development requires Python 3.12 or
newer and Go 1.24.11 or newer.

## Local environment

```console
python -m venv .venv
# Activate .venv using the normal command for your platform.
python -m pip install -e ".[test]"
cd tools/gitleaks-helper
go build -trimpath -o paste-scrubber-gitleaks-helper .
cd ../..
```

Set `PASTE_SCRUBBER_GITLEAKS_HELPER` to the helper's absolute path, then run:

```console
python -m paste_scrubber
```

Open `http://127.0.0.1:8000`.

## Validation

```console
python -m pytest
python -m compileall -q src tests
python -m pip check
cd tools/gitleaks-helper
go test ./...
go vet ./...
go mod verify
cd ../..
docker compose config
docker build -t paste-scrubber:local .
```

Browser tests use Playwright and require a locally installed supported browser.
All fixtures must be synthetic. Never add real secrets, private infrastructure
details, or submitted user content to tests, issues, logs, or commits.
