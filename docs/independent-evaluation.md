# Independent evaluation protocol

## Goal and scope

Assess whether Gatekeeper provides useful and understandable dependency-trust
review, not simply whether its output matches an expected verdict. This protocol
is for voluntary external developers or security reviewers. A maintainer's own
triage is useful evidence, but is not independent validation. Record conflicts
of interest and prior involvement. Participation does not require adopting the
tool, endorsing it, providing a name, or disclosing private code.

## Reproduce a review

Use a published version and record its exact version; if reviewing an
unpublished candidate, record the commit SHA and identify it as such. Use the
public commit-pinned pairs in [the benchmark inventory](../benchmarks/README.md)
or a repository you are authorized to inspect. Keep the baseline at the old
reviewed commit, not the proposed update. No target dependency installation,
lifecycle script execution or malicious artifact execution is needed.

```bash
gatekeeper version
gatekeeper trust snapshot OLD_CHECKOUT --output trusted.json
gatekeeper review NEW_CHECKOUT --baseline trusted.json --format json
```

Exit code 0 includes PASS and REVIEW, 1 is BLOCK, and 2 is an execution error.
Record errors even if setup never succeeds. Start offline; optional online
content inspection is a separate experiment, not interchangeable with offline
review. For the published Action, test only on an authorized repository with
a reviewed baseline.

## Independent task and assessment

1. Record installation time and setup problems. Inspect the upstream change
   independently before reading Gatekeeper's verdict where practical.
2. For each case record the old/new commit, version, mode, exit code, decision,
   number of events by severity, and total time spent interpreting findings.
3. For every high/critical event and a declared sample of medium events, locate
   the claimed package and evidence in the two lockfiles. Record factual
   support as supported, contradicted, or insufficient evidence. Do not infer
   maliciousness solely from the tool verdict.
4. Rate actionability: actionable now, useful context but no immediate action,
   redundant/noisy, or unclear. Record why and what evidence would help.
   Record whether you would allow, request review, block, or defer the update
   independently of the tool, and whether its output changed your judgment.
5. Record whether the suggested verification steps were useful, whether
   informational findings distracted from higher-severity evidence, and how
   much time baseline maintenance required. Record whether the gate would be
   useful as a non-required check or a required check.
6. Record relevant changes the tool omitted. Report installation failures,
   disagreement and abandoned trials; never discard inconvenient results.

## Minimal record (one case per row)

| Field | What to record |
|---|---|
| Reviewer code | Voluntary pseudonym or study-assigned code; conflict/prior involvement |
| Version and mode | Published version or immutable SHA; offline/online |
| Case | Public pair and commits, or redacted identifier for authorized private work |
| Setup | Minutes; complete/failed; reason |
| Result | PASS/REVIEW/BLOCK/error; exit code; severity counts |
| Evidence check | Supported/contradicted/insufficient; rule and locator |
| Actionability | Actionable/context/noisy/unclear; reason |
| Independent decision | Allow/review/block/defer; changed by tool? |
| Review time | Minutes spent interpreting output |
| Baseline maintenance | Minutes, unnecessary refreshes, or difficulty handling accepted findings |
| Adoption decision | Would keep non-required, make required, or remove; why |
| Misses and feedback | Omitted changes, desired improvements, willingness to use |

Use [early adopter feedback](https://github.com/nalkaslassy/gatekeeper/issues/new?template=early_adopter.yml)
for voluntary public feedback. Do not post private repositories, raw private
lockfiles, secrets, personal information or undisclosed vulnerabilities.
See [SECURITY.md](../SECURITY.md) for private vulnerability reporting.

## Interpretation

Count unique independent reviewers separately from trials, integrations,
downloads and repositories. Report setup completion and review-time summaries
only with denominators and sample sizes. Keep factual evidence agreement
distinct from actionability, and distinguish both from attack detection.
A published upgrade is not an independently labeled benign example. If
reviewers disagree or evidence is incomplete, retain uncertainty. Do not
change thresholds based solely on a desire for more PASS decisions. The
initial target is five independent evaluators, not five endorsements.
No reviewer has been recruited or counted merely by adding this protocol.
