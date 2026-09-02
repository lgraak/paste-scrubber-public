from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RELEASE = (ROOT / ".github" / "workflows" / "release.yml").read_text(
    encoding="utf-8"
)
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

CANDIDATE_DIGEST = "needs.build-candidate.outputs.digest"
GITLEAKS_DIGEST = (
    "ghcr.io/gitleaks/gitleaks:v8.30.1@"
    "sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
)


def test_release_orders_digest_acceptance_before_final_promotion() -> None:
    build = RELEASE.index("  build-candidate:")
    acceptance = RELEASE.index("  runtime-acceptance:")
    promotion = RELEASE.index("  promote-release:")
    github_release = RELEASE.index("  github-release:")

    assert build < acceptance < promotion < github_release
    assert "needs: build-candidate" in RELEASE[acceptance:promotion]
    assert "- runtime-acceptance" in RELEASE[promotion:github_release]
    assert "needs: promote-release" in RELEASE[github_release:]


def test_both_platforms_run_the_exact_candidate_digest() -> None:
    acceptance = RELEASE[
        RELEASE.index("  runtime-acceptance:") : RELEASE.index("  promote-release:")
    ]

    assert "linux/amd64" in acceptance
    assert "linux/arm64" in acceptance
    assert "fail-fast: false" in acceptance
    assert acceptance.count(CANDIDATE_DIGEST) >= 3
    assert "${IMAGE_NAME}:${GITHUB_REF_NAME}" not in acceptance


def test_final_tag_and_attestation_use_only_the_accepted_digest() -> None:
    promotion = RELEASE[
        RELEASE.index("  promote-release:") : RELEASE.index("  github-release:")
    ]

    assert '"${IMAGE_NAME}:${GITHUB_REF_NAME}"' in promotion
    assert promotion.count(CANDIDATE_DIGEST) >= 2
    assert "subject-digest: ${{ needs.build-candidate.outputs.digest }}" in promotion
    assert "if: github.ref_name ==" not in RELEASE


def test_ci_supply_chain_and_checkout_credentials_are_pinned() -> None:
    assert GITLEAKS_DIGEST in CI
    assert "ghcr.io/gitleaks/gitleaks:v8.30.1\n" not in CI
    checkout_count = CI.count("actions/checkout@") + RELEASE.count("actions/checkout@")
    persistence_count = CI.count("persist-credentials: false") + RELEASE.count(
        "persist-credentials: false"
    )
    assert persistence_count == checkout_count
