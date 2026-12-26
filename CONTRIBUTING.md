# Contributing to `webhook-drift-guard`

Thank you for your interest in contributing to **webhook-drift-guard**! Contributions of all kinds—bug fixes, new webhook provider presets, docs improvements, and test coverage—are welcome.

## Development Setup

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/faseehabdullahdev/webhook-drift-guard.git
   cd webhook-drift-guard
   ```

2. Create a Python 3.12+ virtual environment and install in editable mode with dev tools:
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
   pip install -e ".[dev]"
   ```

3. Run the built-in self-contained simulation:
   ```bash
   wguard simulate
   ```

## Local Verification Checklist

Before opening a pull request, please make sure all checks pass:

```bash
ruff check .
ruff format --check .
pytest -v
```

To auto-format your changes:

```bash
ruff format .
```

## Guidelines

- **Keep changes focused**: Submit one logical change per pull request.
- **Test behavior**: Add or update pytest tests under `tests/` for bug fixes and new features. Use `tmp_path` for any temporary SQLite databases and close connections cleanly.
- **No committed databases or secrets**: Never commit `.db`, `.db-wal`, `.db-shm`, `.env`, or real webhook signing secrets.
- **Respect security boundaries**: Signature verification must remain constant-time (`hmac.compare_digest`), and payload parsing must stay bounded by `max_payload_bytes`.
- **Docker check**: If you modify `Dockerfile`, `docker-compose.yml`, or `docker/wguard.docker.yaml`, validate with `docker compose config -q`.

## Reporting Bugs & Requesting Features

Please open an issue on GitHub with:
- A concise summary of the problem or feature idea
- Minimal reproduction steps (or sanitized example webhook JSON payloads)
- Your Python / OS / Docker version

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
