# Dependency Preflight API

Production-ready API to verify installation risks of software packages from npm or PyPI. This is the security checkpoint to protect AI coding agents, developer CLI environments, and CI pipelines from malicious, vulnerable, or spoofed third-party packages.

## Run

### Local Setup

Requires Python 3.12+.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
Copy-Item .env.example .env
uvicorn app.main:app --reload
```

Interactive documentation is available at `http://localhost:8000/docs`.

### Docker Setup

```powershell
docker compose up --build
```

---

## Verifying Code and Quality

Run the test suite and quality checkers:

```powershell
# run tests
pytest -q

# run linting & formatting checks
ruff check .
ruff format --check .
mypy app
```

---

## Technical Features

- **Decoupled Evaluator**: Evidence collection (registries, OSV) is separate from policy evaluation, allowing clients to re-evaluate local checks without hitting APIs.
- **Repository Spoofing Check**: Detects packages using official popular repository links (e.g. `express`) to spoof credibility while publishing under a typo name.
- **Concurrence & Speed**: Uses `asyncio` to query OSV, registries, and stats concurrently, and caches data heavily in Redis.
- **Resiliency**: Returns partial results if secondary sources fail, but strictly throws 502/404 errors on upstream registry failures to avoid false clean evaluations.
