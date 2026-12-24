# legacy_incomplete_reason_unrecorded: A legacy report did not record why the run was incomplete

## What it means

The saved report marked the scan incomplete without recording the cause. Findings remain available, but the report does not establish that the requested work finished.

## Why you see it

Some older reports stored `incomplete: true` without an `incomplete_reason`. Vettalon preserves that incomplete status when it reads the report.

## What to do

Check the original scan logs and any recorded engine or coverage details. If those records do not identify which work was left unfinished, rerun the required scope and use the new report to assess coverage.

## Related

[incomplete](incomplete.md), [scope_not_fully_reviewed](scope_not_fully_reviewed.md).
