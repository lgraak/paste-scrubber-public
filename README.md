<p align="center">
  <img src="assets/branding/paste-scrubber-icon.png" alt="Paste Scrubber icon" width="128">
</p>

<h1 align="center">Paste Scrubber</h1>

<p align="center"><strong>Check before you paste.</strong></p>

Paste Scrubber is a local, self-hosted preflight scanner for terminal output,
logs, configuration, command results, and other text before you paste it into
an AI assistant, issue tracker, chat, email, or another external destination.

The repository currently contains the unpublished v1.0.3 security-correction
candidate. It adds a 60-second total request-body deadline and a digest-bound
release gate, and corrects the owned assignment rule for Docker Compose
list-form environment entries and terminal `PASS` key segments. No v1.0.3
image or release is implied by this source state.

![Paste Scrubber v1.0.2 showing separate Secrets and Context review areas](assets/screenshots/paste-scrubber-v1.0.2.png)

> **A scan with zero findings does not prove the text contains no secrets.**
> Paste Scrubber reduces risk; it does not provide a guarantee.

## How it works

```text
Paste -> Scan -> Review Secrets + Context -> Copy onward if comfortable -> Destroy
```

| Property | What it means |
| --- | --- |
| Gitleaks-backed secret detection | A pinned Gitleaks v8.30.1 rule corpus is the primary secret scanner. |
| Compose assignment coverage | The narrow owned rule recognizes literal secret values in mapping and list-form environment assignments, including terminal `PASSWORD` and `PASS` key segments. |
| Exact source preservation | Scanning reports ranges in the original text; it does not parse or rewrite it. |
| Context warnings | Potentially identifying addresses, paths, domains, and related text are shown separately. |
| Fail closed | A failed or unavailable primary secret scanner cannot produce a clean result. |
| Bounded request receipt | The complete encoded body must arrive within 60 seconds or the API returns a content-free 408 and closes the connection. |
| No intentional persistence | The app keeps no scan history or backend sessions and uses no persistent data volume. |
| Local by default | The public Compose file binds only to `127.0.0.1`. |

## Quick start

You need Docker with Docker Compose:

```console
git clone https://github.com/lgraak/paste-scrubber-public.git
cd paste-scrubber-public
docker compose pull
docker compose up -d
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080).

The default mapping is `127.0.0.1:8080:8000`. LAN or public exposure requires
an intentional Compose change; authentication, TLS, network policy, and the
security of that exposure are then your responsibility. This repository does
not ship reverse-proxy, TLS, authentication, firewall, or persistent-storage
automation.

## Read more

- [How scanning works](docs/how-it-works.md)
- [Architecture](docs/architecture.md)
- [Security model and limitations](docs/security.md)
- [Threat model](docs/threat-model.md)
- [Development and building](docs/development.md)
- [Roadmap](docs/roadmap.md)
- [Vulnerability reporting](SECURITY.md)

Issues are welcome. Pull requests may be considered, but the project is not
actively soliciting external contributions at this time. Never paste real
secrets into a public issue; use synthetic, sanitized examples.

Paste Scrubber is licensed under the [MIT License](LICENSE).
