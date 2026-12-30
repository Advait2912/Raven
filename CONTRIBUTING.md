# Contributing to RAVEN

Thanks for taking a look. RAVEN is a local educational lab, and useful contributions are often small: a clearer explanation, a reproducible bug report, a more accessible interface or a regression test.

## Before opening a change

- Check existing issues and PRs to avoid duplicating work.
- Describe the problem and expected behavior; include a minimal reproduction using the built-in mock application.
- For larger architecture changes or new dependencies, discuss the approach in an issue first.
- Never include real credentials, production data or third-party targets in an issue, screenshot or test.
- Do not run the assessment modules against systems without explicit authorization. Contributions and CI should use the synthetic lab or local fixtures.

## Set up

Fork this repository, clone your fork, and make a branch from `master`:

```sh
git clone https://github.com/<your-github-username>/Raven.git
cd Raven
git checkout -b docs/my-change
python -m venv .venv
```

Activate it using `source .venv/bin/activate` on Linux/macOS or `.venv\\Scripts\\Activate.ps1` in Windows PowerShell. Then:

```sh
python -m pip install -r requirements-dev.txt
python -m raven.main --host 127.0.0.1 --port 8000
```

Open [the local dashboard](http://127.0.0.1:8000). Python 3.11 and 3.12 are covered by CI. Ollama is optional; changes to deterministic logic should be testable without a model.

## Run the checks

```sh
python -m compileall -q raven attack tests
python -m pytest -v
docker build -t raven:dev .
docker run --rm --entrypoint python raven:dev -m pytest -v
```

Run relevant tests while developing, then the full suite before submitting. All HTTP and container smoke checks use a local server. For a test requiring an LLM, mock the provider where possible instead of relying on a live service.

## Design constraints

- Keep assessment behavior and learning explanations separate. Findings must be backed by recorded evidence and deterministic validation, not an LLM verdict.
- Preserve scope controls, request limits and fail-closed behavior. Test denied and allowed cases when changing policy.
- Do not persist secrets in evidence or export real user data.
- Keep the core runtime standard-library-only unless a new dependency is agreed upon.
- Follow the existing module interfaces and typed models. Avoid unrelated refactors.
- Refer to the repository's [subsystem guidance](.agents/) before making architectural changes.

The current web dashboard is designed for a single local user. Do not expand its network exposure as part of a usability or documentation change.

## Submit a pull request

1. Keep the diff focused and include a regression test for behavioral changes.
2. Commit with a clear prefix, such as `docs:`, `fix:`, `feat:` or `test:`.
3. Push your branch to your fork and open a PR against `master`.
4. In the PR, describe the problem, what changed, how you tested it and any remaining limitations. Add a screenshot or short recording for UI changes when useful.
5. Wait for the CI checks and review. Address feedback before merging.

[CI status](https://github.com/Advait2912/Raven/actions/workflows/ci.yml) · [Container CD status](https://github.com/Advait2912/Raven/actions/workflows/cd.yml)

## Security and reuse

If you discover a flaw in the lab itself that could put a user's host or data at risk, avoid publishing exploit details in a public issue; contact the repository owner privately. The repository does not currently specify a license. Ask the owner before redistributing or reusing the implementation.
