# Contribution Guidelines

We welcome contribution and improvements.

## Guiding Principles

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in RFC 2119.

1. No implicit behavior from other tools: don't build in behavior based on what other libraries, tools or servers chose. Anything added for compatibility MUST be explicit and opt-in.
2. Pass LDAP data through faithfully: errors MUST NOT be masked, and changes SHOULD NOT drop or change LDAP data or limit what users of the library can do.
3. Every pull request MUST use the provided PR template. The description MUST explain the change in detail, describe the use cases it addresses, and reference the relevant RFC section where applicable.
4. Each pull request SHOULD address exactly one concern: One feature, one bugfix or one refactor. Requests that bundle several unrelated changes SHOULD NOT be merged
5. Pull requests MUST follow our semantic versioning policy and MUST work with all currently supported Go versions. Breaking changes SHOULD NOT be merged. If you believe a breaking change or new feature is necessary, open an issue first.
6. Every change MUST come with tests that cover the new and changed behaviour. The tests SHOULD run against the local testing server instead of a fake packet handler written to fit the test case exactly (`if 1 == 1`).
7. Comments SHOULD explain why, not what. Code MUST NOT be cluttered with comments stating the obvious.
8. You are fully responsible for every line you submit, whatever tools you used. You MUST review and understand the change before opening a pull request, and be able to explain and defend it in review.
