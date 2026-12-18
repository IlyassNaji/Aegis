#!/usr/bin/env bash
# Decrypt the PHALANX default-profile OpenRouter key with PHALANX's own master
# key and write the plaintext to the VM's /opt/aegis/.env. The plaintext never
# passes through visible output (only its prefix + length are printed).
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"

MK=$(docker exec phalanx-phalanx-1 sh -c 'cat /app/keys/secret.key')
CT=$(docker exec phalanx-postgres-1 psql -U phalanx -d phalanx -tA \
     -c "select api_key from llm_profiles where is_default limit 1;")

PT=$(MK="$MK" CT="$CT" python3 - <<'PY'
import os, base64, binascii, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
def parse_key(s):
    s = s.strip()
    for dec in (base64.b64decode, binascii.unhexlify):
        try:
            k = dec(s)
            if len(k) == 32:
                return k
        except Exception:
            pass
    b = s.encode()
    if len(b) == 32:
        return b
    raise SystemExit("bad master key")
mk = parse_key(os.environ["MK"])
ct = os.environ["CT"].strip()
assert ct.startswith("enc:v1:"), "not sealed"
raw = base64.b64decode(ct[len("enc:v1:"):])
nonce, body = raw[:12], raw[12:]
pt = AESGCM(mk).decrypt(nonce, body, b"llm_profiles.api_key")
sys.stdout.write(pt.decode())
PY
)
[ -n "$PT" ] || { echo "ERROR: decrypt produced empty"; exit 1; }

REMOTE=$(mktemp)
{
  echo 'mkdir -p /opt/aegis'; echo 'umask 077'
  printf 'cat > /opt/aegis/.env <<EOF\nAEGIS_LLM_KEY=%s\nEOF\n' "$PT"
  echo 'chmod 600 /opt/aegis/.env'
  echo 'set -a; . /opt/aegis/.env; set +a'
  echo 'echo "env written: prefix $(printf %s "$AEGIS_LLM_KEY" | cut -c1-8) len $(printf %s "$AEGIS_LLM_KEY" | wc -c)"'
} > "$REMOTE"
"$AZ" vm run-command invoke -g aegis-arena -n aegis-node --command-id RunShellScript \
  --scripts "@$REMOTE" --query "value[0].message" -o tsv
rm -f "$REMOTE"
