# Contributing

Thanks for helping improve **Datanito AI Guardrails**.

1. Fork the repository and create a feature branch (`git checkout -b feat/my-change`).
2. Keep zero external runtime dependencies in the core package.
3. Add unit tests under `tests/` and verify locally:
   ```bash
   python -m pip install -e ".[test]"
   python -m pytest -q
   ```
4. Open a concise pull request describing the problem and test coverage.
