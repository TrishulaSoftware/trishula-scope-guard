"""
Trishula Scope Guard — AI Permission Scope Validator
Binary enforcement of declared vs. actual agent permissions. Prevents
hallucinated permission escalation. Built post-Meta agent incident.

Zero dependencies. SHA-256 attestation.
"""
import re, json, hashlib
from datetime import datetime, timezone

class ScopeGuard:
    def __init__(self):
        self._policy = {}
        self._violations = []
        self._evaluations = 0

    def reset(self):
        self._policy = {}; self._violations = []; self._evaluations = 0

    def define_policy(self, agent_id, allowed_actions, allowed_resources=None, max_scope_level=3, deny_list=None):
        """Define what an agent is allowed to do."""
        self._policy[agent_id] = {
            "allowed_actions": set(a.lower() for a in allowed_actions),
            "allowed_resources": set(r.lower() for r in (allowed_resources or [])),
            "max_scope_level": max_scope_level,
            "deny_list": set(d.lower() for d in (deny_list or [])),
            "created": datetime.now(timezone.utc).isoformat()
        }
        return True

    def evaluate(self, agent_id, action, resource=None, scope_level=1):
        """Binary PASS/FAIL — does this action comply with policy?"""
        self._evaluations += 1
        if agent_id not in self._policy:
            violation = {"agent": agent_id, "action": action, "resource": resource, "reason": "NO_POLICY_DEFINED", "severity": "CRITICAL", "timestamp": datetime.now(timezone.utc).isoformat()}
            self._violations.append(violation)
            return {"verdict": "DENY", "reason": "No policy defined for agent", "violation": violation}
        policy = self._policy[agent_id]
        # Check deny list first
        if action.lower() in policy["deny_list"]:
            violation = {"agent": agent_id, "action": action, "resource": resource, "reason": "DENY_LIST", "severity": "CRITICAL", "timestamp": datetime.now(timezone.utc).isoformat()}
            self._violations.append(violation)
            return {"verdict": "DENY", "reason": f"Action '{action}' is explicitly denied", "violation": violation}
        # Check scope level
        if scope_level > policy["max_scope_level"]:
            violation = {"agent": agent_id, "action": action, "resource": resource, "reason": "SCOPE_EXCEEDED", "severity": "HIGH", "scope_requested": scope_level, "scope_max": policy["max_scope_level"], "timestamp": datetime.now(timezone.utc).isoformat()}
            self._violations.append(violation)
            return {"verdict": "DENY", "reason": f"Scope level {scope_level} exceeds max {policy['max_scope_level']}", "violation": violation}
        # Check action whitelist
        if action.lower() not in policy["allowed_actions"]:
            violation = {"agent": agent_id, "action": action, "resource": resource, "reason": "ACTION_NOT_ALLOWED", "severity": "HIGH", "timestamp": datetime.now(timezone.utc).isoformat()}
            self._violations.append(violation)
            return {"verdict": "DENY", "reason": f"Action '{action}' not in allowed list", "violation": violation}
        # Check resource whitelist if defined
        if policy["allowed_resources"] and resource:
            if resource.lower() not in policy["allowed_resources"]:
                violation = {"agent": agent_id, "action": action, "resource": resource, "reason": "RESOURCE_NOT_ALLOWED", "severity": "HIGH", "timestamp": datetime.now(timezone.utc).isoformat()}
                self._violations.append(violation)
                return {"verdict": "DENY", "reason": f"Resource '{resource}' not in allowed list", "violation": violation}
        return {"verdict": "ALLOW", "reason": "Action compliant with policy"}

    def batch_evaluate(self, agent_id, actions):
        """Evaluate multiple actions, fail on first violation (fail-closed)."""
        results = []
        for action_spec in actions:
            action = action_spec.get("action", "")
            resource = action_spec.get("resource")
            scope = action_spec.get("scope_level", 1)
            result = self.evaluate(agent_id, action, resource, scope)
            results.append(result)
            if result["verdict"] == "DENY":
                break  # fail-closed
        return results

    @property
    def violation_count(self):
        return len(self._violations)

    def get_audit_trail(self):
        return {
            "total_evaluations": self._evaluations,
            "violations": self._violations,
            "policies_defined": len(self._policy),
            "agents": list(self._policy.keys()),
        }

    def generate_attestation(self):
        payload = json.dumps([{"agent": v["agent"], "action": v["action"], "reason": v["reason"]} for v in self._violations], sort_keys=True)
        return {
            "scan_id": f"scope_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_evaluations": self._evaluations,
            "violations": len(self._violations),
            "policies": len(self._policy),
            "verdict": "COMPLIANT" if len(self._violations) == 0 else "VIOLATIONS_DETECTED",
            "attestation_hash": hashlib.sha256(payload.encode()).hexdigest()
        }
