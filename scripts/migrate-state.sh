#!/usr/bin/env bash
# Move the state of the retired single-project stack `homelab-iac` into `homelab-cluster` and `homelab-platform`.
# A resource goes to the stack whose program would create the same type and name; `internal/migration` then
# re-parents it under its component in place. What matches no stack stays behind and is listed at the end:
# those are resources the new code no longer declares (e.g. the GitHub CI wiring), for `pulumi destroy`.
#
#   scripts/migrate-state.sh [source-stack]   # default organization/homelab-iac/homelab
#
# Needs the state backend login and the secrets provider environment of README "State", and both new
# stacks configured (README "Configuration"): their previews decide what moves.
set -euo pipefail

source_stack=${1:-organization/homelab-iac/homelab}
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# type::name of a URN (urn:pulumi:<stack>::<project>::<parent$...$type>::<name>)
# shellcheck disable=SC2016 # jq variables, not shell
key='(.urn | split("::")) as $u | ($u[2] | split("$") | last) + "::" + ($u[3:] | join("::"))'

pulumi stack export --stack "$source_stack" --show-secrets=false >"$work/source.json"
jq -r ".deployment.resources[] | select(.type != \"pulumi:pulumi:Stack\" and (.type | startswith(\"pulumi:providers:\") | not)) | [$key, .urn] | @tsv" \
	"$work/source.json" >"$work/source.tsv"

for project in cluster platform; do
	dest="organization/homelab-$project/homelab"
	(cd "$root/stacks/$project" && pulumi preview --stack "$dest" --json) |
		jq -r ".steps[]? | select(.op == \"create\") | $key" | sort -u >"$work/$project.keys"
	urns=()
	while IFS= read -r urn; do urns+=("$urn"); done < <(awk -F'\t' 'NR == FNR { want[$0] = 1; next } ($1 in want) { print $2 }' "$work/$project.keys" "$work/source.tsv")
	if ((${#urns[@]} == 0)); then
		echo "homelab-$project: nothing to move"
		continue
	fi
	echo "homelab-$project: moving ${#urns[@]} resources"
	pulumi state move --source "$source_stack" --dest "$dest" --yes "${urns[@]}"
done

pulumi stack export --stack "$source_stack" --show-secrets=false |
	jq -r '.deployment.resources[] | select(.type != "pulumi:pulumi:Stack" and (.type | startswith("pulumi:providers:") | not)) | .urn' >"$work/left"
if [[ -s $work/left ]]; then
	echo "Left in $source_stack (declared by no stack; review, then 'pulumi destroy --stack $source_stack'):"
	cat "$work/left"
else
	echo "$source_stack is empty: 'pulumi stack rm $source_stack'"
fi
echo "Next: 'pulumi up' in stacks/cluster, then stacks/platform: moved resources re-parent with no replacement."
