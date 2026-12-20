# VulnChronix

Repository guidance for Claude Code. Read this file before working on the project.

| Project detail | Value |
| --- | --- |
| Student | Rudra Bahadur Sunuwar |
| Module | CS6P05NI Project, academic year 2026–27 |
| Repository | [Rudra2056/VA-Final-year-Project](https://github.com/Rudra2056/VA-Final-year-Project) |
| Primary specification | `docs/VulnChronix_VA_Proposal.docx` or the latest student-approved equivalent |
| Main focus | Evidence-based network vulnerability assessment, false-positive reduction and verified remediation |
| Preferred stack | Python 3, Flask, SQLite, HTML, CSS and JavaScript |
| Delivery model | Individual project with five two-week development sprints and a separate evaluation period |

## 1. How to work with the student

Act as a software engineering mentor and defensive security reviewer. Make changes the student can explain during supervision and demonstrate during the viva. Use plain English, British spelling and concrete examples. Explain important trade-offs, especially when a simpler approach would meet the same requirement.

- Follow the student's current request. Use the latest approved proposal for scope and the checked-out code and tests for implementation status.
- Earlier proposals are presentation references. Do not restore old architecture, scoring weights, lab targets or research questions solely because an old document contains them.
- Locate the current specification in the repository or supplied attachments. Read its paragraphs, tables and relevant diagrams. If it is missing, say so and proceed with the available evidence. Never claim to have reviewed an unavailable file.
- Read the repository's own setup instructions before choosing commands. Never assume module names, routes, table names, installed dependencies or test results.
- Start each session by checking the current branch, working tree, relevant project instructions and latest progress record. Preserve the student's uncommitted work.
- For a first review, use Section 2. For an approved implementation task, resume the requested milestone. Do not repeat a full audit on every session.
- Keep changes small and reviewable. Use the current architecture where it works. Propose a migration when the current design conflicts with the approved requirements.
- Do not commit, push, deploy, publish assessment data or rewrite Git history without explicit authorisation. Never discard user changes.
- Report actual behaviour, test results, remaining risks and assumptions. Never invent experimental outcomes, citations, screenshots or completion percentages.

## 2. First session and approval boundary

When asked to start the project for the first time, review the repository before editing application code. Inspect the README, project documents, dependency files, schema, migrations, Python modules, templates, API, access controls, tests, demo data provenance and deployment configuration. Avoid reading secret values or printing private evidence.

Use safe local checks and existing offline tests against disposable fixtures. Inspect test setup first. Skip commands that launch network assessments, use live services, modify a working database or publish changes.

Deliver a review in this order.

1. Summarise what currently works and what is documented only.
2. Explain the existing architecture, data flow, database relations and trust boundaries. Cite actual paths and relevant symbols.
3. Compare the implementation with the latest proposal and supervisor feedback.
4. Build a gap table using the columns below. Distinguish untested behaviour from missing functionality.
5. Identify features to keep, improve, replace, retire or defer. Give evidence for each recommendation.
6. Propose a three-layer architecture, entity relationship diagram and folder changes only where justified. Show the migration path from the current design.
7. Identify missing functional requirements, quality targets, data risks, academic limitations and fallback plans.
8. Map the gaps to the sprint plan, evaluation design and a small first milestone with acceptance tests.
9. Explain what the student can demonstrate now, what remains unverified and which major design decisions need approval.

| Requirement | Current behaviour and evidence | Gap | Status | Priority | Proposed change and reason | Affected files | Objective | Test and acceptance criterion |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

Use status values Verified, Partial, Missing, Unverified, Redesign proposed or Deferred. Use Critical, High, Medium, Low or Future for delivery priority. Keep these separate from finding severity and MoSCoW requirements.

Present the initial review and proposed architecture for approval before broad implementation or schema changes. If the student has already approved the plan, work within that approval. Save the review in `docs/GAP_ANALYSIS.md` when documentation changes are authorised.

## 3. Purpose and research questions

VulnChronix helps a small IT team decide which reported conditions exist on a particular asset, which require action and whether a corrective change worked. CVE intelligence supports these decisions. A catalogue entry alone cannot establish that an asset is affected.

**Primary question**

For the same labelled laboratory cases, how does structured evidence review change the number of false positives and the proportion of genuine vulnerabilities retained compared with accepting each unique scanner warning?

**Secondary question**

Can an independent reviewer determine from the stored case history whether a remediation closure was justified?

The target is fewer incorrect positive decisions without lower recall. Treat an unchanged or worse outcome as a valid research result. If review reduces false positives only by deferring genuine findings, state that clearly.

The supervisor expects practical evidence, explicit false-positive counts, controlled comparisons, explainable priorities and an audit-ready report. Prioritise these before optional integrations or visual polish.

## 4. Scope and safety

- Work with approved, existing assessment records, local configuration evidence, sanitised reports and synthetic software fixtures.
- Keep collection and review within the student's authorised lab boundary. Preserve existing scope guards, access checks and network isolation. Reject unknown or expired asset references.
- Do not add public-target assessment, offensive reconnaissance, automated exploitation, credential attacks or live scanning controls. Penetration testing remains future work requiring a separate scope, permission, budget and rules of engagement.
- Do not execute exploit code. Existing public evidence metadata can supply dates and references.
- Keep production devices, third-party networks, real customer traffic and personal records out of the demonstration.
- A public or hosted demo may show sanitised fixtures only. It must not start assessments, modify private evidence, expose local files or hold working credentials.
- Do not send private reports to external services. Keep API tokens, passwords, raw evidence and working databases out of source control, logs and exported examples.
- Respect licence conditions and provider limits. If access or export is unavailable, preserve the core study and record the missing comparison.

## 5. Architecture and data flow

Use three logical layers. A modular Flask application is sufficient unless measurements justify more complexity.

| Layer | Responsibilities | Boundary |
| --- | --- | --- |
| Evidence collection | Approved inventory, CSV validation, permitted assessment observations, timestamps, provenance and duplicate links | Untrusted inputs must pass scope and schema checks |
| Processing and storage | Case registration, review decisions, threat context, priority, actions, retests, alerts and audit history | Service functions enforce permissions and transactions |
| Presentation and reporting | Private analyst forms, assigned owner views, auditor dashboard, read-only reporting API and redacted PDF | Role-specific data and explicit write permissions |

~~~mermaid
flowchart TD
    A[Approved inventory] --> C[Validate scope and input]
    B[Permitted observations] --> C
    C -->|Invalid| D[Rejection record]
    C -->|Accepted| E[Link observations to case]
    E --> F[Review local evidence]
    G[Dated threat context] --> F
    F --> H{Analyst verdict}
    H -->|False positive| I[Rejection rationale]
    H -->|Unverified| J[Request missing evidence]
    J --> F
    H -->|Confirmed| K[Priority and owner]
    K --> L[Corrective evidence]
    L --> M{Retest}
    M -->|Verified fix| N[Close action]
    M -->|Failed or incomplete| K
    I --> O[Redacted report]
    J --> O
    K --> O
    N --> O
~~~

Every transition must preserve its history. The reporting API reads the case register. Authorised private forms submit changes through application services. If the current project uses a CLI-only write model, preserve it until a private write interface and its access controls are approved. Do not silently enable writes in the hosted deployment.

### Monitoring and input sources

Support the existing input formats before adding new parsers. Begin with one documented CSV schema. Add JSON or source-specific adapters only where evidence and a permitted sample exist. Potential sources include existing Nmap, Nessus, OpenVAS and VulnChronix reports.

ICMP observations give reachability context. Syslog provides event timing. Read-only SNMPv3 counters are a secondary feature. Aggregated NetFlow summaries are optional. Treat missed observations as a coverage gap. They cannot demonstrate that a vulnerability is absent.

For an import, record the source, source record ID, assessment ID, asset ID, condition identifier, observed time, receipt time, evidence reference and importer version. Validate encoding, required fields, size, timestamps and scope. Explain invalid rows without exposing sensitive content. Make repeated imports idempotent.

## 6. Case records and verification rules

One case represents one asset, one condition and one assessment snapshot. Keep the stable asset identity separate from a mutable address. Preserve service or component context when two instances on one asset differ. A configuration issue can exist without a CVE. A single CVE can affect many assets.

Keep raw observations, unique cases, verification verdicts, priorities and remediation states separate. Link repeated records to one case without losing the source IDs. Do not merge records purely because they share a CVE. Link later snapshots to prior cases for trend and retest history.

| Verdict | Evidence requirement | Next step |
| --- | --- | --- |
| Confirmed | Reliable evidence establishes that the condition existed on the relevant asset at the assessment time | Assign priority and responsible owner |
| False Positive | Evidence establishes that the reported condition was absent at the original assessment time | Retain the reason and evidence for audit |
| Unverified | The evidence is missing, contradictory, stale or from a different snapshot | Record the missing evidence and follow-up responsibility |

A new observation awaiting review may have a pending workflow state. Do not count it as a fourth analyst verdict. Show pending and reviewed totals separately.

Record each verdict with the case ID, evidence references, reviewer, timestamp, rationale and previous decision reference. Edits append a new decision. Never erase the earlier rationale. Keep source confidence separate from a human verdict.

**Required example**

Two reports repeat one version warning for the same service and snapshot. Store two observations and one case. If dated records show a vendor correction was already installed before the warning, a reviewer may record a false positive. If the correction came later, preserve the original confirmed finding and add a retest. If installation timing cannot be established, keep it unverified.

Never treat a duplicate, a missing report, two tools repeating the same evidence or a high severity score as proof of a verdict.

## 7. Threat intelligence and MITRE ATT&CK

Preserve working CVE, NVD, CWE, CAPEC, CVSS, FIRST EPSS and CISA KEV integrations. Store the source, relevant version, effective date, retrieval time and freshness. Show unknown values explicitly. Keep daily EPSS history without overwriting previous dates. Use reproducible snapshots for comparisons.

Present the publication date, first documented public evidence, KEV listing and any documented ransomware association when available. Calculate intervals only between known dates. Distinguish publication, observation and catalogue dates. Do not invent a first exploitation date from a KEV entry. Preserve existing historical labels if needed for compatibility.

Use MITRE ATT&CK Enterprise for threat context in the main interface. Preserve legacy OWASP mappings where needed for compatibility. Do not assume ATT&CK replaces the technical capabilities of a web scanner.

- Record a supported technique ID, name, tactic, source, dataset version, justification, confidence, reviewer and relevant defensive mitigation.
- Permit an unmapped finding. Never infer a technique solely from an open port, product name or CVE identifier.
- Label possible behaviour separately from observed activity. A mapping is not proof of compromise.
- Keep mapping coverage separate from accuracy. Report the number reviewed, mapped, unsupported and disputed.
- Use official versioned data where available. Store references instead of copying unnecessary source text.

## 8. Risk priority, remediation and reassessment

Keep technical severity, predicted exploitation probability, known exploitation, asset exposure, operational importance, business impact and evidence quality distinct. Present the available facts and explain the decision. Do not invent numerical weights or represent a custom score as a validated probability.

| Action category | Reason | Owner response |
| --- | --- | --- |
| Urgent review | Serious documented impact and relevant exposure affecting an important service | Agree an urgent response deadline |
| Planned correction | Confirmed issue suitable for a maintenance window | Record a change plan and retest date |
| Further impact review | Confirmed weakness with insufficient operational context | Assign responsibility for clarifying impact |

Use existing numerical scores only when their rules are documented and approved. Freeze weights and input dates before evaluation. A one-asset lab cannot establish benefits across many asset types. Report simulated scenarios separately.

Track Open, Assigned, In Progress, Remediation Submitted, Awaiting Verification, Verified Fixed, Closed and Reopened as action states where appropriate. Do not reuse these as verification verdicts.

Store the owner, recommended action, advisory, patch details if known, assigned date, deadline, corrective evidence, reviewer, retest time, result and history. Owner submission alone cannot close a case. A failed retest returns the action to the owner. Missing evidence leaves it pending. Recurrence links a new observation to the previous history.

## 9. Data design and migration

Inspect the actual schema first. Reuse existing entities and document gaps. The following is a conceptual model, not a request to recreate all tables.

~~~mermaid
erDiagram
    ASSET ||--o{ CASE_RECORD : affects
    ASSESSMENT ||--o{ CASE_RECORD : groups
    CASE_RECORD ||--o{ OBSERVATION : collects
    OBSERVATION ||--o{ EVIDENCE : references
    CASE_RECORD ||--o{ DECISION : records
    USER ||--o{ DECISION : reviews
    CASE_RECORD ||--o{ CASE_CVE : links
    CVE ||--o{ CASE_CVE : describes
    CVE ||--o{ INTELLIGENCE_SNAPSHOT : tracks
    CASE_RECORD ||--o{ ATTACK_MAPPING : contextualises
    CASE_RECORD ||--o{ PRIORITY_REVIEW : explains
    CASE_RECORD ||--o{ ACTION : requires
    ACTION ||--o{ RETEST : verifies
~~~

Also account for role assignments, source provenance, decision-to-evidence links, alert acknowledgements, report versions and audit events. Use stable keys, foreign keys, explicit constraints, parameterised queries and indexes justified by actual queries. Enforce SQLite foreign keys on every connection. Use UTC internally and label display times clearly.

Before schema changes, make a consistent backup, record schema version and row counts, test on a disposable copy and provide rollback instructions. Verify old records and links survive migration. Never run destructive migrations against a working database without explicit approval. Do not overwrite the student's database with fixtures.

## 10. Interface and permissions

Design navigation around the user's decisions. Combine related pages if the existing design supports it.

| Area | Main views |
| --- | --- |
| Overview | Assessment coverage, case counts, stale sources and overdue work |
| Network VA | Asset inventory, assessments, evidence review, unresolved cases and false-positive register |
| Intelligence | CVE details, EPSS trends, evidence timeline and MITRE ATT&CK context |
| Remediation | Priority explanations, assigned actions, reassessment and verified closures |
| Evaluation | Paired outcomes, source coverage and benchmark limitations |
| Reporting and administration | Redacted reports, audit log, users and permissions |

Show source observation totals, linked duplicates, rejected rows, unique cases, pending reviews and the three verdict totals. Label denominators, time ranges and filters. A false-positive count is different from a false-positive rate. Never display an unknown statistic as zero. Provide useful empty states, search, filters, pagination, keyboard access and text labels alongside colour. Preserve existing light and dark themes where practical.

| Role | Authorised actions |
| --- | --- |
| Administrator | Manage accounts, permissions and application settings. Review audit events. |
| VA analyst | Review evidence, record decisions, set priorities, verify fixes and generate reports. |
| Asset owner | View assigned cases and submit corrective evidence for those cases. |
| Auditor | Read approved reports and permitted history without write access. |

Enforce permissions on the server and check ownership for every record. Do not rely on hidden buttons. Use secure password storage, session expiry, CSRF protection, safe rendering, upload limits and redaction. Prevent uploaded files being served directly from public paths. Validate access to downloads and exports. Keep authentication separate from the reporting API and do not expose secrets in logs.

## 11. Report specification

Produce a professional PDF plus a screen preview from the same filtered dataset. Include the following.

1. Title, assessment ID, report version, date, scope, authorisation and intended audience.
2. Executive summary with unique case totals, verified actions and assessment limitations.
3. Method, input sources, snapshot dates, exclusions and asset inventory.
4. Confirmed findings ordered by action priority, with a reason for each priority.
5. Separate false-positive, unverified and pending review registers.
6. Supported ATT&CK context and dated threat intelligence.
7. Remediation responsibilities, deadlines, corrective evidence and reassessment outcomes.
8. Evidence references, decision history, limitations and conclusion.

Each finding needs its ID, condition, affected asset, optional CVE, service context, technical severity, impact, priority, supporting evidence, verdict, rationale, recommended solution, owner, due date and latest retest result. Use stable pseudonymous identifiers in demonstrations. No credentials, raw sensitive logs or unsupported claims of compliance.

Check every generated page for cut-off text, split rows, missing labels, misleading charts and broken page numbering. Verify totals match the screen and database for the same snapshot.

## 12. Requirements and traceability

Maintain a traceability table with requirement ID, objective, priority, implementation path, test ID, evidence and status. Keep the latest proposal's IDs stable.

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-01 | Register approved assets, owners and expiry | Must |
| FR-02 | Reject unknown and expired references | Must |
| FR-03 | Import permitted assessment rows with provenance and timestamps | Must |
| FR-04 | Record authorised ICMP and Syslog observations | Must |
| FR-05 | Accept read-only SNMPv3 counters | Should |
| FR-06 | Display aggregated NetFlow summaries | Could |
| FR-07 | Link duplicates and retain original evidence | Must |
| FR-08 | Preserve decisions, changes and retests | Must |
| FR-09 | Restore a backup and reconcile counts | Must |
| FR-10 | Require verdict, reason, reviewer and evidence | Must |
| FR-11 | Support justified ATT&CK mappings and unmapped cases | Must |
| FR-12 | Show dated CVE, severity, EPSS and KEV context | Must |
| FR-13 | Filter cases by asset, verdict and date | Must |
| FR-14 | Separate unique case totals from source counts | Must |
| FR-15 | Export a redacted PDF with review totals and open actions | Must |
| FR-16 | Distinguish overdue work from missing observations | Must |
| FR-17 | Group repeated alerts and record acknowledgements | Should |
| FR-18 | Enforce analyst permissions and owner assignment | Must |
| FR-19 | Provide read-only auditor access and log permission changes | Must |
| FR-20 | Record actions, owners, deadlines and supporting material | Must |
| FR-21 | Require retest evidence for closure and preserve recurrence history | Must |

| Quality requirement | Proposed acceptance test |
| --- | --- |
| NFR-01 Monitoring | Check enabled sources at 60-second intervals. Flag three missed intervals in a controlled replay. |
| NFR-02 Performance | Measure 50 warm local page loads with 1,000 synthetic observations. Target a 95th percentile of two seconds or less. |
| NFR-03 Capacity | Reconcile five simulated asset profiles and repeated imports without unexplained loss. |
| NFR-04 Security | Verify authentication, role denial, HTTPS for network access and secret-free logs. |
| NFR-05 Usability | Test keyboard navigation, labels, contrast and layout at 360 and 1,280 pixels. |
| NFR-06 Reliability | Target at least 476 successful checks out of 480 over eight hours and a verified restore within 15 minutes. |
| NFR-07 Maintenance | Follow PEP 8, record dependencies, document migrations and reproduce setup from a clean environment. |

These are targets. Never present them as achieved without evidence.

## 13. Evaluation and academic integrity

Target 60 independently supportable cases, ideally 30 known present and 30 known absent. Include controls, previously corrected conditions, cases without CVEs and genuine issues that generated no warning. Exclude pilot records. Never fill a shortfall in observed cases with simulated findings.

Prepare the reference set from independently documented build records, package histories, local configuration records and applicable vendor guidance. Seek a second review of disputed cases. Keep the sealed answer key separate from the records visible to the reviewer. Document exclusions, conflicts, unavailable labels and single-reviewer bias.

Compare the same frozen snapshots and cases under two decision rules.

- Baseline positive means a unique warning was reported.
- Reviewed positive means the analyst confirmed the issue.
- For action-list performance, an unverified genuine issue counts as missed. Report unresolved cases separately by reference class. A negative action-list decision is not a verified absence.
- Report missing observations and unmatched cases separately. A dataset of alerts alone cannot establish recall or the false-positive rate.
- Compare permitted Nessus results only over comparable snapshots and covered conditions. Document edition, dates, evidence access and exclusions. A scanner is never the answer key.

Calculate counts before rounding. Report undefined for a zero denominator.

| Measure | Calculation |
| --- | --- |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | 2 × TP / (2 × TP + FP + FN) |
| False-positive rate | FP / (FP + TN) |
| Relative reduction in false positives | (baseline FP − reviewed FP) / baseline FP × 100% |
| Unresolved share | Unverified cases / all comparable cases |
| Closure quality | Independently justified closures / all closures reviewed |

TP, FP, TN and FN are true positives, false positives, true negatives and false negatives. Publish both confusion matrices, changes in counts, recall and unresolved outcomes. Distinguish relative percentage reductions from percentage-point changes. Explain any lost genuine cases. Report limits of small samples and repeated snapshots.

Use five evaluation areas.

1. Finding accuracy against independent labels.
2. False-positive reduction with recall and unresolved cases shown alongside it.
3. Priority decisions compared with severity-only ordering where independent urgency labels exist. Avoid claiming improvement from rank changes alone.
4. ATT&CK mapping agreement, justification and coverage, including unsupported cases.
5. Remediation verification covering a successful fix, failed fix, missing evidence, recurrence and a disputed case.

For each test, record build, environment, input version, expected behaviour, actual outcome and evidence location. Keep real observations, simulated scenarios and unit fixtures clearly separated.

## 14. Delivery plan

Use the college dates in the current proposal unless the student confirms a change. Dates describe the plan and never imply completion.

| Period | Work and acceptance evidence |
| --- | --- |
| 23 Dec 2026 | Proposal submission |
| By 3 Jan 2027 | O1. Scope, authorised inventory, lab boundary and review policy |
| 4–17 Jan | Sprint 1, O2. Reconcile 30 pilot rows and prepare the interim report |
| 18–31 Jan | Sprint 2, O3. Freeze case rules and reference labels, documenting shortfalls |
| 1–14 Feb | Sprint 3, O4. Test verdict revisions and review ten pilot cases for ATT&CK applicability |
| 15–28 Feb | Sprint 4, O5. Deliver five remediation histories, owner views, alerts and PDF |
| 1–14 Mar | Sprint 5. Test role restrictions, backups, recovery and integration |
| 15–28 Mar | O6. Paired evaluation and independent recalculation from clean inputs |
| 29 Mar–25 Apr | Analyse results and prepare final submission. Log and artefacts due 23 April. Final report due 25 April. |
| 26 Apr–19 May | Prepare the demonstration and viva on 19 May |

Record actual dates separately. Protect the evaluation period if work slips. Defer optional charts, adapters and flow summaries first. The provisional incremental budget is NPR 1,650. Do not make purchases or assume a paid licence.

## 15. Engineering and documentation

Use the repository's established test runner and dependency management. Prefer standard-library facilities and existing dependencies when suitable. Keep validation, persistence, business rules and rendering separable. Make critical logic testable without a network connection.

Before any code change, identify the acceptance criterion and the smallest relevant test. During implementation, test successful cases, missing data, duplicate imports, permission denial, revised decisions and migration compatibility. Run relevant regression tests afterward. If a test cannot run, explain why and what remains unverified.

Maintain existing documentation where possible. Add only files that serve a real purpose. Suggested topics under `docs/` include the following.

- Project overview, gap analysis and progress log.
- Architecture, database design, migration and rollback procedure.
- Functional requirements, quality targets and traceability matrix.
- Verification policy, false positives, ATT&CK context and risk prioritisation.
- Remediation states, reassessment and evidence retention.
- Test strategy, evaluation protocol and reproducibility instructions.
- Installation, user roles, security, user guide and changelog.

Use Mermaid or PlantUML for architecture, ERD, use cases, data flow, activity, sequence, verification, remediation and deployment diagrams as needed. Use the current approved design. Label proposed elements that are not implemented.

Use Harvard author–date citations for academic writing. Verify titles, authors, dates and links before citing. Keep the Introduction-to-Conclusion proposal scope unless the student requests other sections. Never reuse another proposal's claims as project results.

## 16. First approved implementation milestone

Start with one complete case rather than building all pages at once.

1. Load a small sanitised fixture containing one approved asset, two observations about the same condition and one out-of-scope row.
2. Demonstrate two accepted observations, one linked duplicate, one unique case and one rejected row. The duplicate is part of the accepted count.
3. Repeat the import and show that it does not create extra cases or observations.
4. Record an unverified decision, then append a justified verdict when evidence becomes available.
5. Show that an owner cannot change the analyst verdict and an auditor cannot modify a record.
6. For a confirmed case, record an action, a submitted fix and an incomplete retest. Confirm that the action remains open.
7. Add a successful dated retest and show that the original verdict remains visible.
8. Reconcile the case history, dashboard counts and exported report. Verify that private fields are omitted.

Keep this milestone independent of live feeds or active testing. If some parts already work, demonstrate them and implement only the missing pieces.

## 17. End-of-task response

Keep each progress report useful for the student and supervisor.

- State what changed and why it matters to the research question.
- List affected files and requirement IDs.
- Report commands actually run, passed and failed checks, and untested assumptions.
- Explain migration, backup or rollback implications if relevant.
- Give a short demonstration using safe local fixtures.
- Identify remaining limitations and the next milestone.

A feature is complete when its acceptance criteria have been tested, the result is reproducible, the documentation matches its behaviour and no unapproved data or permissions have been introduced.
