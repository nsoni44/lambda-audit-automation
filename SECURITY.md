# Security Policy

## Supported versions

Only the latest commit on `main` is supported.

## Reporting a vulnerability

Please report privately through GitHub: **Security tab, then "Report a vulnerability"**.
If that is unavailable, use the contact form at https://svetris.com/contact.
Do not open a public issue with exploit details, and never include real credentials.

You can expect an acknowledgement within 7 days.

## Handling audit output

- Reports describe weaknesses in your account. Store them like sensitive documents.
- Detected secrets are masked in reports, but file names and resource names are not.
- Rotate any secret the tool finds, even if the report only shows a masked value.
