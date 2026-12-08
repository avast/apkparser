# Security Policy

## Supported Versions

Security fixes are made to the `master` branch and released from there. Only the latest release is supported; older versions are not patched.

| Version | Supported |
| ------- | --------- |
| latest release / `master` | Yes |
| older releases | No |

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Use GitHub's private vulnerability reporting instead:

https://github.com/avast/apkparser/security/advisories/new

Include, where possible:

- the affected version or commit
- a description of the issue and its impact
- steps or a minimal APK/input that reproduces it
- any suggested fix, if you have one

## What to Expect

- We aim to acknowledge a report within 7 days.
- We will confirm whether the issue is reproducible and in scope, and keep you informed of progress.
- Once a fix is available, we will publish a GitHub Security Advisory and request a CVE where applicable, crediting the reporter unless they ask otherwise.

## Scope

apkparser parses untrusted APK input (AndroidManifest.xml, resources.arsc, and ZIP archives). Reports of crashes, hangs, excessive memory use, or out-of-bounds reads triggered by malformed input are in scope.
