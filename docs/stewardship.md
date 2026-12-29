# Steward procedure

Aleph ONE Software Engineering LLC coordinates maintenance and security
handling for s7commplus. Use this procedure with the [security policy](../SECURITY.md).
Keep operational contacts, case notes and regulatory submissions in
restricted records outside the public repository.

## Before publication and at each release

- [ ] Identify the release owner, security contact, backup and person
      authorized to file reports. Verify private contact and escalation
      routes, including coverage outside working hours.
- [ ] At the switch to public visibility, enable [private reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository).
      Before announcing the release, verify the form with a non-maintainer
      account and confirm that an innocuous test reaches the designated
      maintainers. Check routing again when maintainers or settings change.
- [ ] Record the distribution model and the role of Aleph ONE for this
      library. Reassess when distribution or monetisation changes. Review
      each commercial product that incorporates the library separately.
- [ ] Verify access to the EU reporting platform and the appropriate
      national CSIRT route. Rehearse escalation using a fictional case
      without submitting a regulatory report. Record gaps and their owners.
- [ ] Record the commit, version, policy revision, reviewer, CI links,
      toolchain and dependency versions. Verify that the security contact
      receives upstream advisories. Check outstanding advisories, notices,
      source completeness, unresolved reports and known testing limits.
      Update the changelog and record the publication URL when released.

## When a report arrives

Start a restricted case record. Use UTC for all times. Record the first
awareness time, source, affected versions and systems, impact, evidence,
owner, next decision and due time. Preserve the distinction between a
reported issue and evidence of active exploitation.

The reporting contact checks each applicable role immediately. Escalate
uncertainty without waiting for a patch or a public advisory.

| Role | Assessment |
| --- | --- |
| Open-source steward | From 11 December 2027, apply Article 24(3). Assess actively exploited vulnerabilities to the extent Aleph ONE participates in development. For severe security incidents, assess whether they affect network or information systems Aleph ONE provides for development. In that case apply the incident reporting and user notification provisions of Article 14(3) and (8). |
| Manufacturer | From 11 September 2026, independently assess Article 14 for any in-scope product placed on the EU market, including the impact of its integrated components. Notify the responsible product team immediately. |

Consider an incident severe if it compromises or could compromise protection
of important data or functions, or allows or could allow malicious code to
enter or execute on the product or a user's systems. Record the applicable
role, decision and reasons, including any decision against notification.

For a reportable event, the authorized contact uses the **CRA Single Reporting
Platform** for the coordinating CSIRT and ENISA. Record the receipt, time
and follow-up requests. A GitHub advisory does not submit this report.
Inform affected users of relevant impact, mitigations and corrections.
Developers are encouraged to report concerns voluntarily to a coordinating
CSIRT or ENISA under Article 15, including threats and near misses.

Use the following Article 14 manufacturer deadlines as internal escalation
limits for steward cases as well. Article 24(3) refers specifically to
Article 14(1), (3) and (8). Check applicable instructions for the case.

| Step | Timing for reportable events |
| --- | --- |
| Early warning | Without undue delay, within 24 hours of awareness |
| Notification with available details | Without undue delay, within 72 hours of awareness unless already supplied |
| Final vulnerability report | Within 14 days of a corrective or mitigating measure becoming available unless already supplied |
| Final severe incident report | Within one month of the incident notification unless already supplied |

Keep the reporter informed privately. Add mitigation decisions, review and
test evidence, upstream coordination, user notices, advisory and release
links, and the closure decision to the case record.

## Requests from market surveillance authorities

Verify the authority and request, assign an owner, record the requested
actions and deadlines and cooperate on mitigation. On a reasoned request,
supply the applicable policy and evidence in paper or electronic form in a
language the authority can readily understand. Use a confidential channel
and record what was supplied, when and to whom. Track corrective actions
through verification and closure.

## References

- [Regulation (EU) 2024/2847, Articles 3, 14–16, 24 and 71](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng)
- [European Commission guidance on open source](https://digital-strategy.ec.europa.eu/en/policies/cra-open-source)
- [European Commission reporting guidance and platform access](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)
