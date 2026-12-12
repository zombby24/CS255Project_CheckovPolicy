from checkov.cloudformation.checks.resource.base_resource_check import BaseResourceCheck
from checkov.common.models.enums import CheckResult, CheckCategories


class UnrestrictedAssumeRoleCheck(BaseResourceCheck):
    def __init__(self):
        name = "Ensure IAM policies do not allow unrestricted sts:AssumeRole on Resource '*'"
        id = "CKV_AWS_CUSTOM_999"
        supported_resources = [
            "AWS::IAM::ManagedPolicy",
            "AWS::IAM::Policy",
            "AWS::IAM::Role",
        ]
        categories = [CheckCategories.IAM]
        super().__init__(
            name=name,
            id=id,
            categories=categories,
            supported_resources=supported_resources,
        )

    def _to_list(self, value):
        if value is None:
            return []
        return value if isinstance(value, list) else [value]

    def _has_unrestricted_assume_role(self, policy_doc):
        if not isinstance(policy_doc, dict):
            return False

        statements = self._to_list(policy_doc.get("Statement"))
        for stmt in statements:
            if not isinstance(stmt, dict):
                continue

            if str(stmt.get("Effect", "")).lower() != "allow":
                continue

            actions = [str(a).lower() for a in self._to_list(stmt.get("Action"))]
            has_assume_role = any(
                a in ("sts:assumerole", "sts:*", "*") for a in actions
            )

            resources = [str(r) for r in self._to_list(stmt.get("Resource"))]
            has_wildcard_resource = "*" in resources

            has_condition = bool(stmt.get("Condition"))

            if has_assume_role and has_wildcard_resource and not has_condition:
                return True

        return False

    def scan_resource_conf(self, conf):
        props = conf.get("Properties")
        if not isinstance(props, dict):
            return CheckResult.PASSED

        # Check AWS::IAM::ManagedPolicy and AWS::IAM::Policy
        if self._has_unrestricted_assume_role(props.get("PolicyDocument")):
            return CheckResult.FAILED

        # Check inline Policies inside AWS::IAM::Role
        for inline_policy in self._to_list(props.get("Policies")):
            if isinstance(inline_policy, dict):
                if self._has_unrestricted_assume_role(
                    inline_policy.get("PolicyDocument")
                ):
                    return CheckResult.FAILED

        return CheckResult.PASSED


check = UnrestrictedAssumeRoleCheck()