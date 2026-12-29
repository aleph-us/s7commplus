# Security policy

Aleph ONE Software Engineering LLC is the open-source steward of
s7commplus. This policy covers the library, simulator engine, diagnostic
client, examples and the infrastructure we provide for their development
and release. It also applies to reports about dependencies that affect
this project.

## Report a concern privately

Use [GitHub private vulnerability reporting](https://github.com/aleph-us/s7commplus/security/advisories/new)
on the public repository. Choose **Security → Report a vulnerability**.
While the repository is private, collaborators should contact an Aleph ONE
maintainer directly through an established private channel. If the form is
unavailable, keep the details private and request a confidential contact
from a maintainer.

Include the version or commit, affected component, environment, observed
impact and any known mitigation. Indicate whether the issue is already
affecting users. Use synthetic data and remove plant identifiers, network
addresses, credentials and customer files. Please keep sensitive details
out of public issues, pull requests and CI logs. No production PLC testing
is needed to submit a report.

We welcome reports on any revision. Identify the exact commit for a
snapshot. Before the first release, fixes target `main`. After release,
consult the [advisories](https://github.com/aleph-us/s7commplus/security/advisories)
and [changelog](CHANGELOG.md) for affected and fixed versions. If you ship a
copy of this library, evaluate whether your users need an update or notice.

## How we handle reports

1. An Aleph ONE maintainer opens a confidential record, acknowledges the
   reporter privately and assigns an owner. Record when we first became
   aware, the affected revisions, likely impact and any evidence of active
   exploitation. Escalate urgent cases immediately to the steward's
   reporting contact, including incidents affecting our development systems.
2. Assess consequences for availability, integrity, confidentiality and
   authenticity, including erroneous PLC values or unintended writes.
   Check dependent releases and coordinate privately with upstream maintainers
   and affected integrators. Start any required reporting in parallel.
3. Isolate sensitive work from public branches and logs. Agree on a
   mitigation, review the fix and verify it against a regression test or
   record why that test is impractical. Tell affected users promptly how
   to reduce risk, even when a fix is still pending.
4. Coordinate disclosure with the reporter and affected projects. Publish
   affected versions, impact, mitigations and the corrected revision in an
   advisory and release notes. Share useful fixes with the community.
   Obtain consent before naming a reporter.
5. Close the record with the decision, notifications, fix and verification
   evidence. Document the reason for a duplicate or declined report.
   Reopen it if later evidence changes the assessment.

## Development and release

Maintainers review changes to public interfaces, input handling, connection
trust, write behavior, dependencies and build automation. Preserve certificate
verification and explicit write failures. Test changes offline with synthetic
fixtures. The security contact monitors relevant upstream advisories,
including OpenSSL, and records which released builds need attention.

Keep the reviewed commit, Linux and Windows CI results, dependency versions,
release notes and any outstanding qualification limits with the release
record. Keep confidential case details separate. The
[steward procedure](docs/stewardship.md) covers reporting, authority requests
and the checks to complete before publication.
