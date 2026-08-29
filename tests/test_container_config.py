from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_public_compose_is_localhost_only_and_pins_release() -> None:
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")

    assert "image: ghcr.io/lgraak/paste-scrubber-public:v1.0.2" in compose
    assert '"127.0.0.1:8080:8000"' in compose
    assert ":latest" not in compose


def test_public_compose_has_no_persistent_or_host_access() -> None:
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")

    for forbidden in ("volumes:", "network_mode:", "privileged:", "devices:"):
        assert forbidden not in compose
    assert "read_only: true" in compose
    assert "cap_drop:\n      - ALL" in compose.replace("\r\n", "\n")
    assert "no-new-privileges:true" in compose
    assert "pids_limit: 64" in compose
    assert "restart: unless-stopped" in compose


def test_docker_context_does_not_include_publication_or_test_material() -> None:
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert "\n**\n" in dockerignore.replace("\r\n", "\n")
    assert "!src/" in dockerignore
    assert "!tools/gitleaks-helper/main.go" in dockerignore
    assert "!.git/" not in dockerignore
    assert "!tests/" not in dockerignore
    assert "!docs/" not in dockerignore
