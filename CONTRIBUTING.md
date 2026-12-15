# Contributing

1. Use Python 3.10+.
2. Keep runtime dependencies in the standard library where practical.
3. Run `python -m unittest discover -s tests -v` before submitting changes.
4. Keep secrets, certificates, private keys, and live relay details out of commits.
5. Explain protocol or compatibility changes in the README.

The initial release is intentionally small. Before adding multi-user features, define explicit authorization, isolation, resource limits, and protocol versioning.
