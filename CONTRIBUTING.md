# Contributing

Start with a focused issue describing the problem, expected behavior and a
synthetic reproduction. For larger features, agree on scope in an issue before
implementation. Submit changes through a pull request with relevant tests and
documentation updates.

Run checks from the repository root:

```bash
python -m unittest discover -s tests -v
```

Keep the core offline and dependency-light. Adapters should validate input and
document their assumptions. Do not silently drop malformed records or present
scanner severity as a complete assessment of business risk.

Never include client or employer data, credentials, real scan exports, or code
you lack permission to publish. Use synthetic examples and reserved example
addresses. Review AI-assisted code as carefully as any other contribution and
describe material AI assistance in your pull request.

By contributing, you agree to license your contributions under this project's
MIT License. Treat other contributors respectfully and focus reviews on the work.
