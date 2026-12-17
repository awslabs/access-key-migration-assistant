#!/bin/bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
# Prints the exact Access Key Migration Assistant role ARNs for the AccessKeyMigrationRoleArns parameter of the customer role templates.
# Run in the Access Key Migration Assistant account, with the Region Access Key Migration Assistant is deployed in:  bash tools/akm_role_arns.sh [prefix]
# Every one of the four stack outputs must be found: a partial list would pin the customer roles to too few Access Key Migration Assistant
# roles, and the missing ones would then get AccessDenied on sts:AssumeRole.
set -euo pipefail
PREFIX="${1:-access-key-migration}"
output() {
  aws cloudformation describe-stacks --stack-name "$1" \
    --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue | [0]" --output text 2>/dev/null || true
}
arns() { tr ',' '\n' | { grep -E '^arn:' || true; }; }
missing=() discovery_list="" remediation_list=""
for pair in pipeline:DiscoveryCallerRoleArns remediation:DiscoveryCallerRoleArns api:DiscoveryCallerRoleArns \
            remediation:RemediationCallerRoleArns; do
  stack="$PREFIX-${pair%%:*}" key="${pair#*:}"
  found=$(output "$stack" "$key" | arns)
  if [ -z "$found" ]; then missing+=("$stack $key"); continue; fi
  if [ "$key" = DiscoveryCallerRoleArns ]; then discovery_list+="$found"$'\n'; else remediation_list+="$found"$'\n'; fi
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Could not read the role ARNs from these stack outputs:" >&2
  printf '  %s\n' "${missing[@]}" >&2
  echo "Deploy this release of Access Key Migration Assistant (all of $PREFIX-pipeline, $PREFIX-remediation and $PREFIX-api) first." >&2
  exit 1
fi
discovery=$(printf '%s' "$discovery_list" | sort -u | paste -sd, -)
remediation=$(printf '%s' "$remediation_list" | sort -u | paste -sd, -)
echo "Discovery role template (discovery-role.yaml), AccessKeyMigrationRoleArns:"
echo "$discovery"
echo
echo "Remediation role template (remediation-role.yaml), AccessKeyMigrationRoleArns:"
echo "$remediation"
