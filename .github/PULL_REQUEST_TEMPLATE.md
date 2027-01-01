<!-- Please read the Guiding Principles before opening a pull request. New features and breaking changes need an issue first. Keep each pull request to one concern: one feature, one bugfix or one refactor. -->

## Description

<!-- Explain in detail what changes and why. For a bugfix, describe the previous and the new behaviour. -->

## Use cases

<!-- Which use cases does this change address? Give a concrete example where possible. -->

## References

<!-- Write "N/A" where a reference does not apply. -->

- Issue:
- RFC section: <!-- e.g. RFC 4511, Section 4.5.1 -->

## Type of change

<!-- Select exactly one. -->

- [ ] Bugfix
- [ ] New feature
- [ ] Refactor

## Compatibility

<!--Describe any effect on the public API, on existing behaviour, or on the LDAP data and errors returned to users. If this is a breaking change, say so here and explain why it is necessary. Write "None" if there is no effect. -->

## Testing

<!-- Which tests cover the new and changed behaviour? If they do not run against the local testing server, explain why. -->

## Checklist

- [ ] This pull request addresses exactly one concern.
- [ ] It adds no implicit behaviour based on other libraries, tools or servers. Anything added for compatibility is explicit and opt-in.
- [ ] It does not mask errors, drop or change LDAP data, or limit what users can do. Any exception is explained under Compatibility.
- [ ] It follows the semantic versioning policy and works with all currently supported Go versions.
- [ ] Tests cover the new and changed behaviour and use the provided testing server where possible.
- [ ] I have reviewed and understand every line of this change, whatever tools I used, and can explain and defend it in review.
