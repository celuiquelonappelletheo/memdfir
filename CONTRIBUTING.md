# Contributing to memdfir

Start with the [synthetic case](docs/first-case.md). Keep all changes and discussions in English. Use a short-lived branch and open a pull request against `main`.

## Reproduce the checks

Use a fresh Python 3.10+ environment in the repository root.

```sh
python -m pip install ".[image]"
python -m unittest discover -s tests -v
python .github/check_repository.py
docker compose config --quiet
```

The repository check examines the Git index. Stage only the intended files and review `git diff --cached`. Never stage a real memory image, extracted artifacts, credentials, private host details or customer screenshots. Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Detector changes

Use a minimal synthetic Volatility row with invented values and documentation IP ranges. Test the positive case, a benign counterexample and missing inputs. Record expected score changes. Update the [detector reference](docs/reference.md) when coverage changes.

## Pipeline changes

Compare local and container output. Test offline extraction with cached symbols where available. Exercise ELK writes only in a dedicated test destination. For a dashboard change, regenerate the saved objects and check that all generated objects match the bundle. Include the tested Python, Volatility and Elastic versions in the pull request.
