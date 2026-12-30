# Developer pilot: from first review to enforcement

Gatekeeper is an additional npm-first trust review, not a replacement for
vulnerability scanning, npm install-script restrictions, or trusted package
installation practices. The commands below describe the v0.1.3 release
candidate. Use a published version when available, or test a reviewed source
commit in a scratch environment. Keep the tool and workflow pinned to reviewed
immutable versions.

## 1. Establish a trusted baseline

On a previously reviewed commit, inspect the dependency state with your normal
security tools. Then record it:

```bash
gatekeeper trust snapshot .
git add .gatekeeper-trust.json
```

Review and commit that snapshot via your normal protected workflow. Installing
Gatekeeper may require network access; the default review reads local
dependency metadata only. Do not use an unreviewed
candidate state as the initial baseline.

## 2. Pilot without requiring the check

Start with the [review Action example](../action/example-workflow.yml) but do
not initially mark the job as a required status check. A BLOCK remains a failed
job and REVIEW remains visible; neither is hidden by the pilot. Do not use
`continue-on-error` to turn errors into apparent passes. If you add enforcement
later, use branch protection and place trust review before any job that installs
or executes candidate dependencies. A pull-request check cannot protect a
developer workstation that already ran an install.

Evaluate representative ordinary updates for a few weeks. Record how long
review takes, which findings are useful, and whether legitimate updates are
unnecessarily blocked. See [independent evaluation](independent-evaluation.md).

## 3. Interpret the findings

- PASS: no modeled trust drift requiring review. Continue normal CVE and code
  review; a package can still be compromised.
- REVIEW: inspect the supplied evidence and next steps. It is nonblocking by
  default, unless the team opts into strict review.
- BLOCK: investigate the identified change and independently verify the
  relevant evidence before accepting. A BLOCK may have a legitimate explanation
  (for example, a digest-algorithm migration); it is not a malware verdict.

Use `gatekeeper review . --all-events` for the full text report or
`gatekeeper review . --format json` for structured evidence. The default text
and Action summaries focus on the 20 highest-severity non-informational
findings, state what was omitted, and preserve all events in the JSON report.

## 4. Maintain a trusted snapshot

Run `gatekeeper trust status .` on the state whose metadata you are checking.
Exit 0 means modeled records match (not that they are safe), exit 1 means the
snapshot differs, and exit 2 means the check could not be completed.
This is read-only and does not replace review against a trusted base.

After an update has been explicitly reviewed and accepted, refresh the snapshot
from that approved state through your protected baseline review process.
If the status is current, no refresh is necessary. When there is a difference,
review and record the expected change before generating a replacement.
Do not automatically regenerate a baseline in response to a failed untrusted
PR, passing status, or failed check. The PR Action ignores the candidate
snapshot and reads the trusted event base instead.

For teams requiring Gatekeeper, legitimate BLOCK findings may need a separate
authorized, documented exception using the team's protected review procedure.
Gatekeeper has no implicit override or automatic acceptance mechanism.
The exception must be explicitly reviewed by the authorized repository owners;
the subsequent baseline must describe only the approved state.

## 5. Decide whether to keep it

Prefer a required gate only after the team has confirmed that its findings
change review decisions constructively and can resolve legitimate BLOCKs within
its normal process. If the additional checks duplicate other tools or consume
more time than their benefits justify, keep the check non-required or remove it.
There is currently no independent adoption or usability measurement.
