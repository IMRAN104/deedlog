# DeedLog documentation

Start with the [project README](../README.md) for what DeedLog is, how to run it and the demo.
These pages go deeper.

| Page | Read it for |
|---|---|
| [architecture.md](architecture.md) | Components, startup sequence, the path of one submission, the Merkle tree and proof algorithms, wire formats, the CLI client loop, storage, the signing key file, configuration. |
| [decisions.md](decisions.md) | Why it is built this way: what was chosen, what was not, and what each choice costs. |
| [limitations.md](limitations.md) | What DeedLog is not, what the trust model does and does not cover, scale limits, and what has and has not been verified. |
| [interview-guide.md](interview-guide.md) | Likely questions about the project with short answers, follow-ups and honest limits. |

## Reading order

- To understand the guarantee: README "How it works", then [architecture.md](architecture.md)
  "Client side", then [limitations.md](limitations.md) "Trust and security scope".
- To review the code: [architecture.md](architecture.md) has a file by file table for each project.
- To prepare for questions: [interview-guide.md](interview-guide.md), then
  [decisions.md](decisions.md).

## Source of truth

The code is. These pages were written against the source in `src/` and `tests/`, and the test names
they cite exist in `tests/DeedLog.Tests`. If a page and the code disagree, the page is wrong, so
please fix the page.

The standards the pages rely on:

- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962): Certificate Transparency, sections 2.1 to 2.1.2
  for the tree and for proof generation.
- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): Certificate Transparency 2.0, sections 2.1.3.2
  and 2.1.4.2 for proof verification.
- [RFC 7807](https://www.rfc-editor.org/rfc/rfc7807): Problem Details for HTTP APIs, used for API
  errors.
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032): Ed25519.
