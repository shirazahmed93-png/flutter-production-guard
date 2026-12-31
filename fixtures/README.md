# Fixtures

Two synthetic Flutter projects written for the tests. They are not real apps.

- `vulnerable_app` has a problem for most rules.
- `clean_app` must produce no findings.

`{{STRIPE}}`, `{{GOOGLE}}` and `{{GENERIC}}` are replaced with synthetic
credentials when a test copies the fixture to a temporary directory. That way
this repository never contains a string that looks like a live secret.
`.env.template` is copied as `.env`.
