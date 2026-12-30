# RAVEN

**Learn web application security by inspecting evidence, not trusting a model's guess.**

RAVEN (Reasoning-based Autonomous Vulnerability Exploration Network) is a local, interactive cybersecurity learning lab. It pairs a deliberately vulnerable mock application with deterministic checks, an evidence inspector, and an optional Ollama tutor. Learners can observe a finding, understand the underlying behavior, and see how remediation changes the outcome.

[![CI](https://github.com/Advait2912/Raven/actions/workflows/ci.yml/badge.svg)](https://github.com/Advait2912/Raven/actions/workflows/ci.yml)
[![CD](https://github.com/Advait2912/Raven/actions/workflows/cd.yml/badge.svg)](https://github.com/Advait2912/Raven/actions/workflows/cd.yml)

[Quick start](#quick-start) · [What is implemented](#what-is-implemented) · [Architecture](#architecture) · [Contributing](CONTRIBUTING.md)

## Quick start

Python 3.11 or 3.12 is sufficient for the core lab. No API key or frontend build is required.

```sh
git clone https://github.com/Advait2912/Raven.git
cd Raven
python -m raven.main --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000**. Use the built-in FinBank mock application to inspect a guided finding, view the recorded evidence, and compare the original and remediated behavior. The interface includes student and professional modes and report export.

> [!IMPORTANT]
> This is an educational, single-user local lab, not a production web service. Keep it bound to loopback. Do not expose its unauthenticated dashboard or deliberately vulnerable target to the public internet. Only use synthetic or explicitly authorized data; the current demo targets its built-in application.

### Docker

```sh
docker build -t raven:local .
docker run --rm -p 127.0.0.1:8000:8000 raven:local
```

The image runs the application as a non-root user and includes a health check. The CD workflow builds and publishes container images to GitHub Container Registry after CI succeeds; registry access may depend on package visibility.

### Optional AI tutor

RAVEN's core checks work without an LLM. For the tutor, connect a running Ollama instance using the `OLLAMA_HOST` and `OLLAMA_MODEL` environment variables. A local CLI run defaults to the configured Ollama model; choose one available on your machine. Keep sensitive information out of prompts and use synthetic lab evidence.

## What is implemented

| Part | Current behavior |
| --- | --- |
| Lab | In-memory FinBank mock application, guided IDOR demonstration, patch/reset controls |
| Assessment modules | IDOR, security-header checks, information disclosure, technology fingerprinting, CORS configuration checks and excessive data exposure in the built-in lab |
| Evidence | Typed findings and observations, stable evidence IDs and integrity checking |
| Controls | Scope, request-budget and prerequisite checks; deterministic finding validation |
| AI tutor | Evidence-bound prompts, citation validation, output verification, confidence annotation and progressively unlocked hints |
| Dashboard | Module selection, two learning/assessment modes, traffic/evidence panels and JSON or Markdown reports |
| Infrastructure | Python standard-library runtime, Docker, GitHub Actions CI and container CD |

RAVEN passes recorded observations into the tutor and checks references to known evidence IDs. This is **evidence grounding**, not an embedding-based RAG pipeline or proof that every generated statement is semantically correct. The deterministic checks, rather than model confidence, determine whether a finding is confirmed.

## Architecture

```mermaid
flowchart TD
    UI["Web dashboard"] --> API["HTTP server + demo controller"]
    API --> Policy["Scope and policy controls"]
    Policy --> Checks["Assessment modules"]
    Checks --> Lab["Built-in mock application"]
    Checks --> Store["Evidence store"]
    Store --> Validate["Deterministic finding validator"]
    Validate --> UI
    Store --> Tutor["Optional Ollama tutor"]
    Tutor --> Verify["Citation and output checks"]
    Verify --> UI
    Store --> Report["JSON / Markdown report"]
```

| Path | Purpose |
| --- | --- |
| [`raven/core/`](raven/core/) | Models, evidence, scope and finding validation |
| [`raven/target/`](raven/target/) | Mock target and synthetic application state |
| [`attack/`](attack/) | Lab assessment modules |
| [`raven/ai/`](raven/ai/) | Grounding, verification, confidence, hints and Ollama |
| [`raven/server/`](raven/server/) | Controller and REST API |
| [`web/`](web/) | Dashboard assets |
| [`tests/`](tests/) | Unit, security and integration tests |

## Development and verification

```sh
python -m venv .venv
# Activate the environment for your operating system.
python -m pip install -r requirements-dev.txt
python -m compileall -q raven attack tests
python -m pytest -v
```

The [CI workflow](.github/workflows/ci.yml) runs tests and a local HTTP smoke test on Python 3.11 and 3.12, builds a Docker image, retests it and checks its health endpoint. The [CD workflow](.github/workflows/cd.yml) requires the same CI checks before publishing an image to GHCR.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the fork-and-PR workflow, testing expectations, and safety boundaries. Bug reports, docs improvements, regression tests and improvements to the local learning experience are especially welcome. Keep discussion grounded in a reproducible local example.

RAVEN is an early-stage learning project. Public deployment hardening, broader lesson coverage and richer documentation are areas for future development. A reuse license has not yet been added to the repository; contact the owner before redistributing or incorporating the code into another project.
