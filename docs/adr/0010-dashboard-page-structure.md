# ADR 0010: Dashboard pages: separate Detections and Rules, plus Reports and System health

Status: accepted (as implemented in `apps/dashboard/src/App.tsx`,
`apps/dashboard/src/components/AppShell.tsx` and `apps/dashboard/src/pages/`; records a difference
listed in `docs/specification-summary.md`)

## Context

Section 3 of the design specification lists six pages: Overview, Events explorer, Incidents,
Incident detail, Detections and Data sources. Its "Detections" page holds the rule list,
thresholds, a dry-run on a sample, an on/off switch and revision history. The spec also asks that
every named surface has its own URL, that each detection keeps its rule version and evidence
(ST-N02), that incidents can be exported (ST-F08), and that health information exposes version,
worker status and queue depth (section 11).

Stored detections and rule configuration are different things: one is a growing list of findings
to inspect, the other is a short list of five rules to tune.

## Decision

The dashboard has these routes (`App.tsx`), grouped in the sidebar as Monitor, Respond and
Configure (`AppShell.tsx`):

| Route | Sidebar label | Content |
| --- | --- | --- |
| `/` | Overview | Spec page "Overview" |
| `/events` | Live events | Spec page "Events explorer" |
| `/detections` | Detections | Stored detections, filterable by rule and severity; the detail view shows each detection's rule version, thresholds, observations, score and evidence |
| `/incidents` | Incidents | Spec page "Incidents" |
| `/incidents/:id` | (from the incident list) | Spec page "Incident detail"; its export button links to `/reports?incident=<id>` |
| `/rules` | Detection rules | The spec's "Detections" content: enable/disable, severity, thresholds with their ranges, dry-run on the demo scenario, restore defaults and revision history |
| `/data` | Data sources | Spec page "Data sources" |
| `/reports` | Reports | Markdown or JSON export of an incident, masked by default, with a plain-text preview |
| `/system` | System health | Readiness, pipeline counters, effective limits, security and privacy settings and the audit log |

A sign-in page is shown until a session exists, and unknown paths show a "not found" page.

## Consequences

* Everything the spec puts on its "Detections" page is present, on `/rules`. The sidebar label
  "Detection rules" keeps the spec's word visible.
* Stored detections get their own list, which the spec does not name as a page.
* Report export and system health have their own URLs instead of being embedded in other pages.
* There are three more pages than the spec lists to build, test and keep accessible.

## Alternatives considered

* **One "Detections" page with tabs for findings and rule tuning**: closer to the spec's wording,
  but mixes a read-only list with versioned configuration changes on one URL.
* **Export only from the incident detail page**: fewer pages, but no single place to choose the
  format and masking and preview the result before downloading.
