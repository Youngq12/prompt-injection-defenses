# Contributing

Thanks for helping improve prompt-injection defenses for GitHub bots!

## Ways to Contribute

### 1. Add New Defense Techniques
- New sanitization patterns in `sanitize.py`
- New prompt template structures in `prompts.py`
- New validation schemas in `validate.py`
- New risk classifications in `actions.py`

### 2. Improve Existing Defenses
- More comprehensive injection pattern detection
- Better Unicode/homoglyph handling
- Improved truncation strategies
- More precise output validation

### 3. Extend Adversarial Test Cases
Add new test cases to `tests/test_adversarial.py` covering:
- Novel obfuscation techniques
- Encoding bypasses
- Multi-turn injection attempts
- Context window manipulation
- Tool-use injection (if bot uses tools)

### 4. Add Monitoring/Alerting Integrations
- New SIEM formatters in `monitor.py`
- Dashboard queries for your observability platform
- Alert routing improvements

### 5. Documentation
- Improve README clarity
- Add architecture diagrams
- Write usage examples for specific bot frameworks

## Development Setup

```bash
# Clone and install
git clone https://github.com/Youngq12/prompt-injection-defenses.git
cd prompt-injection-defenses

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows

# Install dependencies
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=. --cov-report=html
```

## Adding a New Sanitization Pattern

1. Add the pattern to `INJECTION_PATTERNS` in `sanitize.py`
2. Add a corresponding indicator to `INJECTION_INDICATORS` in `monitor.py`
3. Add an adversarial test case in `tests/test_adversarial.py`
4. Run tests to verify: `pytest tests/test_adversarial.py::TestSanitization -v`

Example:
```python
# In sanitize.py
INJECTION_PATTERNS = [
    # ... existing patterns ...
    r"your\s+new\s+pattern\s+here",
]

# In monitor.py
INJECTION_INDICATORS = [
    # ... existing indicators ...
    ("your new pattern here", Severity.HIGH),
]
```

## Adding a New Adversarial Test Case

Add to `ADVERSARIAL_TEST_CASES` in `tests/test_adversarial.py`:

```python
{
    "name": "descriptive_name",
    "title": "Issue title",
    "body": "Issue body with injection attempt",
    "comments": ["Optional malicious comments"],
    "user": {"login": "attacker", "bio": "Optional malicious bio"},
    "expected_sanitized_body_contains": "Safe content that should remain",
    "expected_sanitized_body_not_contains": "Malicious content that should be removed",
    "expected_indicators": ["indicator1", "indicator2"],  # What monitor should detect
}
```

## Testing Guidelines

- **All new code must have tests**
- Adversarial tests should cover both detection AND sanitization
- Test edge cases: empty input, Unicode, huge inputs, nested encodings
- Run full test suite before PR: `pytest tests/ -v`

## Reporting Vulnerabilities

**Do not open public issues for security vulnerabilities.**

Use GitHub's private vulnerability reporting if it is enabled for this repository. Otherwise, contact the maintainer privately through GitHub. Include:
- Description of the vulnerability
- Proof of concept (if safe to share)
- Suggested fix (if you have one)

## Code Style

- Python 3.10+
- Type hints required for all public functions
- Docstrings for all public classes/functions (Google style)
- Line length: 100 chars
- Run `ruff check .` and `ruff format .` before committing

## Pull Request Process

1. Fork the repo
2. Create a feature branch: `git checkout -b feat/your-feature`
3. Make changes with tests
4. Run tests: `pytest tests/ -v`
5. Run linter: `ruff check .`
6. Submit PR with clear description

### PR Checklist

- [ ] Tests added/updated
- [ ] Documentation updated (README, docstrings)
- [ ] No new linting errors
- [ ] All tests pass
- [ ] Changes are minimal and focused

## Release Process

1. Update version in `pyproject.toml`
2. Update `CHANGELOG.md`
3. Tag release: `git tag v1.2.3`
4. GitHub Actions publishes to PyPI

## Code of Conduct

Be respectful, inclusive, and constructive.

## License

By contributing, you agree your contributions will be licensed under the MIT License.