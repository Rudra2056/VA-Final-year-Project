# Reference set labelling guide

The reference set is the independent answer key for the paired evaluation. It
decides whether each condition really existed on an asset at an assessment
snapshot. Without it there is no precision, recall or false-positive rate, so it
is the project's critical path. Target: up to 60 cases, about 30 present and 30
absent, frozen by **31 January 2027** (Milestone M4).

**No labels exist yet.** `REFERENCE_SET_TEMPLATE.csv` is an empty header row on
purpose. Every row must come from evidence you collected and can show.

## 1. Where the filled file lives

* Copy the template to a folder **outside this repository**, or to `reference_set/` (ignored by Git), and name it `REFERENCE_SET_SEALED_v1.csv`.
* Record its SHA-256 in your project log on the day you freeze it. Any later change gets a new version number and a logged reason.
* Do not open the sealed file while recording verdicts in VulnChronix. The reviewer view must not see the answer key.

## 2. One row = one case

A case is one asset, one condition, one service context and one assessment
snapshot, the same rule the application uses. The same CVE on two assets is two
rows. The same condition at two snapshots is two rows.

## 3. Column rules

| Column | Rule |
| --- | --- |
| `ref_id` | `REF-001`, `REF-002`, ... Never reused, even after exclusion. |
| `assessment_key`, `snapshot_at` | Must match the assessment in VulnChronix. `snapshot_at` in UTC ISO-8601. |
| `asset_key` | Pseudonymous key from the approved inventory, for example `AST-001`. Never a hostname or real IP. |
| `service_context` | `port/protocol`, for example `443/tcp`. Blank only for host-level conditions. |
| `condition_key`, `condition_title` | For a scanner warning use the importer key, for example `nessus-plugin:12345`. For a condition no tool reported, write `manual:` plus a short slug. |
| `cve_id` | Blank if none. A configuration weakness can be a valid case without a CVE. |
| `case_type` | `standard`, `control` (known absent, included to test false positives), `previously_corrected` (fixed before the snapshot), `no_cve`, or `silent_genuine` (genuinely present but no tool warned). |
| `reference_class` | `present` or `absent`. Nothing else. If you cannot decide, see section 5. |
| `label_basis` | `build_record`, `package_history`, `config_record`, `vendor_guidance` or a short combination joined by `+`. |
| `evidence_refs` | File names or paths of the evidence, for example `evidence/AST-001/dpkg.log.2027-01-10`. Keep the files outside Git. |
| `evidence_dated_at` | UTC time the evidence shows, for example the package install time. This is what lets you say "present at the snapshot". |
| `labelled_by`, `labelled_at` | Your initials and the UTC date you wrote the row. |
| `second_reviewer`, `second_review_result` | Who checked it, and `agree`, `disagree` or `not_reviewed`. |
| `dispute_notes` | Required when the result is `disagree`. Say what each reviewer believed and what evidence was missing. |
| `is_pilot` | `Y` for the 30 Sprint 1 pilot rows. Pilot rows are excluded from the evaluation (CLAUDE.md section 13). |
| `excluded`, `exclusion_reason` | `Y` plus a reason if the case is dropped. Keep the row so the exclusion is visible. |

## 4. What counts as evidence

Acceptable, in order of strength:

1. Package manager history with timestamps (`dpkg.log`, `apt history.log`, `rpm -qa --last`, Windows update history).
2. Build records or configuration files you saved with a date, for example a VM snapshot note or a copied `sshd_config`.
3. A vendor advisory stating which versions are affected, combined with 1 or 2.

Not acceptable as the reason for a label:

* A scanner saying so. The scanner is what is being evaluated, never the answer key.
* Two tools repeating the same banner.
* A high CVSS score or a KEV listing.
* A missing warning. Silence is not proof of absence.

## 5. Hard cases

* **Fix installed before the snapshot:** `absent`, `case_type = previously_corrected`, with the dated install record.
* **Fix installed after the snapshot:** `present` at that snapshot. A later snapshot gets its own row.
* **Timing cannot be established:** do not guess. Set `excluded = Y`, `exclusion_reason = timing_unknown`. Report the count.
* **Reviewers disagree and cannot resolve it:** keep the row, `excluded = Y`, `exclusion_reason = disputed`, and report it.

## 6. Shortfall rule

If you have fewer than 60 independently supportable cases on 31 January, freeze
what you have and record the real number and the class balance. Never fill the gap
with simulated or invented cases. A smaller honest set is a valid result; a padded
one is academic misconduct.

## 7. Freeze checklist

- [ ] Every non-excluded row has `reference_class`, `label_basis`, `evidence_refs` and `evidence_dated_at`.
- [ ] Every evidence file named in `evidence_refs` exists and opens.
- [ ] Pilot rows are marked `is_pilot = Y`.
- [ ] Counts of present, absent, excluded and pilot rows are written in the project log.
- [ ] SHA-256 of the sealed file is written in the project log with the date.
- [ ] A second reviewer has checked at least the disputed and borderline rows, or single-reviewer bias is recorded as a limitation.
