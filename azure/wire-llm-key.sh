#!/usr/bin/env bash
# Copy the PHALANX default-profile OpenRouter key to the VM as /opt/aegis/.env,
# without printing the key. Run AFTER deploy (deploy wipes /opt/aegis).
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"

KEY=$(docker exec phalanx-postgres-1 psql -U phalanx -d phalanx -tA \
      -c "select api_key from llm_profiles where is_default limit 1;")
if [ -z "$KEY" ]; then echo "ERROR: no default-profile key in PHALANX db"; exit 1; fi

REMOTE=$(mktemp)
{
  echo 'mkdir -p /opt/aegis'
  echo 'umask 077'
  printf 'cat > /opt/aegis/.env <<EOF\nAEGIS_LLM_KEY=%s\nEOF\n' "$KEY"
  echo 'chmod 600 /opt/aegis/.env'
  echo 'set -a; . /opt/aegis/.env; set +a'
  echo 'if [ -n "$AEGIS_LLM_KEY" ]; then echo "env written, key length ${#AEGIS_LLM_KEY}"; else echo "env MISSING"; fi'
} > "$REMOTE"

"$AZ" vm run-command invoke -g aegis-arena -n aegis-node \
  --command-id RunShellScript --scripts "@$REMOTE" \
  --query "value[0].message" -o tsv
rm -f "$REMOTE"
