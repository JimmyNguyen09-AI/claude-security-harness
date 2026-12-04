---
name: incident
description: Prepare an owner-led response plan for suspected credential exposure or disclosure of user data.
argument-hint: "[redacted incident description]"
disable-model-invocation: true
---

Use only the redacted facts supplied by the user. Never ask for the credential or affected records. Do not access production, validate a live token or mutate external systems.

1. Note affected service, credential or data type, earliest known exposure and unknowns. Identify the owner of the affected identity or data.
2. For a credential, give the owner an ordered checklist for revoking or rotating it, deploying the replacement through the secret store, and confirming consumers work. For user data, give the owner a checklist to stop the offending access or data flow and preserve restricted incident evidence.
3. Identify where the incident owner can check access, permission changes, exposure window and impact using authorized audit records. Keep references to source, logs, tickets and reports restricted to the incident team.
4. Specify the preventive code or configuration change and how the team can verify the control with synthetic identifiers and redacted evidence.

Return containment, impact assessment, recovery and prevention, with explicit unknowns. Omit credential values, personal records and raw logs.
