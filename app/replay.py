"""Shadow-mode replay of a candidate RBAC policy against the audit ledger.

Operators moving from ``monitor`` to ``enforce`` (or editing the matrix) need
a dry-run answer to "what would this policy have done to real traffic?".
This module answers it without side effects: it parses a candidate YAML
policy into a standalone ``PolicyDocument`` and evaluates each historical
``AuditEntry`` scope (agent, server, tool, environment) with the pure
``evaluate_action`` function. The active ``PolicyEngine``, the SQLite ledger
and the metrics registry are never touched.

Replay semantics (arguments are not stored in the ledger, so only the
scope-based RBAC verdict can be recomputed):

* the **historical RBAC action** is ``deny`` when the entry carries
  ``rbac_policy_denied``, ``require_approval`` when it carries any HITL code,
  else ``allow``;
* an entry that was blocked by a control the candidate cannot change
  (threat rules, taint, rate limits, argument constraints, tool drift) keeps
  its outcome and is counted as unchanged;
* otherwise a different simulated action is reported as ``newly_blocked``,
  ``newly_require_approval`` or ``newly_allowed``.
"""

from collections.abc import Sequence

from app.approvals import (
    HITL_DENIED_VIOLATION,
    HITL_GRANTED_EVENT,
    HITL_REQUIRED_VIOLATION,
    HITL_TIMEOUT_VIOLATION,
)
from app.policy import (
    FAIL_CLOSED_VIOLATION,
    MAX_POLICY_FILE_BYTES,
    RBAC_VIOLATION,
    PolicyLoadError,
    evaluate_action,
    parse_policy_yaml,
    policy_version,
)
from app.schemas import (
    AuditEntry,
    PolicyAction,
    PolicyDocument,
    PolicyReplayImpact,
    PolicyReplayReport,
    PolicyReplayRequest,
    ReplayChange,
)

MAX_IMPACTED_ENTRIES = 200
"""Upper bound on ``impacted_entries`` returned by a single replay."""

HITL_CODES = frozenset(
    {
        HITL_REQUIRED_VIOLATION,
        HITL_TIMEOUT_VIOLATION,
        HITL_DENIED_VIOLATION,
        HITL_GRANTED_EVENT,
    }
)
POLICY_CODES = HITL_CODES | {RBAC_VIOLATION, FAIL_CLOSED_VIOLATION}

_CHANGE_BY_ACTION: dict[PolicyAction, ReplayChange] = {
    "deny": "newly_blocked",
    "require_approval": "newly_require_approval",
    "allow": "newly_allowed",
}


def parse_candidate(policy_yaml: str) -> PolicyDocument:
    """Parse a candidate policy, enforcing the policy-file byte budget."""
    if len(policy_yaml.encode("utf-8")) > MAX_POLICY_FILE_BYTES:
        raise PolicyLoadError(
            f"Candidate policy exceeds {MAX_POLICY_FILE_BYTES} bytes."
        )
    return parse_policy_yaml(policy_yaml)


def historical_action(entry: AuditEntry) -> PolicyAction:
    """RBAC action recorded for an entry, inferred from its violation codes."""
    if RBAC_VIOLATION in entry.violations:
        return "deny"
    if HITL_CODES.intersection(entry.violations):
        return "require_approval"
    return "allow"


def historically_blocked(entry: AuditEntry) -> bool:
    """True when the call was blocked or would have been (monitor mode)."""
    return entry.decision == "BLOCKED" or entry.would_block


def blocked_independently(entry: AuditEntry) -> bool:
    """True when a non-RBAC control blocked the call (outcome is sticky)."""
    if not historically_blocked(entry):
        return False
    return any(code not in POLICY_CODES for code in entry.violations)


def classify(
    entry: AuditEntry, simulated: PolicyAction
) -> tuple[ReplayChange | None, PolicyAction]:
    """``(change, historical_action)``; ``change`` is None when unchanged."""
    previous = historical_action(entry)
    if simulated == previous or blocked_independently(entry):
        return None, previous
    return _CHANGE_BY_ACTION[simulated], previous


def _impact(
    entry: AuditEntry,
    simulated: PolicyAction,
    change: ReplayChange,
    previous: PolicyAction,
) -> PolicyReplayImpact:
    """Report row for one entry whose outcome changes."""
    return PolicyReplayImpact(
        entry_id=entry.id,
        timestamp=entry.timestamp,
        agent_id=entry.agent_id,
        server_name=entry.server_name,
        tool_name=entry.tool_name,
        environment=entry.environment,
        historical_decision=entry.decision,
        historical_would_block=historically_blocked(entry),
        simulated_action=simulated,
        would_change_to_block=simulated == "deny" and not historically_blocked(entry),
        change=change,
        reason=(
            f"RBAC action changes from '{previous}' to '{simulated}' for "
            f"{entry.agent_id} -> {entry.server_name}/{entry.tool_name} "
            f"in {entry.environment}"
        ),
    )


def select_entries(
    entries: Sequence[AuditEntry], request: PolicyReplayRequest
) -> list[AuditEntry]:
    """Apply the request filters, keeping the newest ``limit`` (chain order)."""
    selected = [
        entry
        for entry in entries
        if (request.agent_id is None or entry.agent_id == request.agent_id)
        and (request.server_name is None or entry.server_name == request.server_name)
        and (request.environment is None or entry.environment == request.environment)
    ]
    return selected[-request.limit :]


def replay_policy(
    candidate: PolicyDocument,
    entries: Sequence[AuditEntry],
    active_version: str,
    max_impacted: int = MAX_IMPACTED_ENTRIES,
) -> PolicyReplayReport:
    """Evaluate ``candidate`` over ``entries`` and summarize the impact."""
    counts: dict[ReplayChange, int] = dict.fromkeys(_CHANGE_BY_ACTION.values(), 0)
    impacted: list[PolicyReplayImpact] = []
    for entry in entries:
        simulated = evaluate_action(
            candidate,
            entry.agent_id,
            entry.server_name,
            entry.tool_name,
            entry.environment,
        )
        change, previous = classify(entry, simulated)
        if change is None:
            continue
        counts[change] += 1
        if len(impacted) < max_impacted:
            impacted.append(_impact(entry, simulated, change, previous))
    changed = sum(counts.values())
    return PolicyReplayReport(
        policy_version=policy_version(candidate),
        active_policy_version=active_version,
        total_entries=len(entries),
        unchanged_count=len(entries) - changed,
        newly_blocked_count=counts["newly_blocked"],
        newly_require_approval_count=counts["newly_require_approval"],
        newly_allowed_count=counts["newly_allowed"],
        impacted_entries=impacted,
        impacted_truncated=changed > len(impacted),
    )
