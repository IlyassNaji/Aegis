set -a; . /opt/aegis/.env 2>/dev/null; set +a
PFX=$(printf %s "$AEGIS_LLM_KEY" | cut -c1-9)
LEN=$(printf %s "$AEGIS_LLM_KEY" | wc -c)
echo "key public prefix: $PFX   length: $LEN"
case "$AEGIS_LLM_KEY" in
  *" "*) echo "WARNING: key contains a space" ;;
  *) echo "no spaces in key" ;;
esac
echo "--- direct OpenRouter call (response body, no key) ---"
curl -s https://openrouter.ai/api/v1/chat/completions \
  -H "Authorization: Bearer $AEGIS_LLM_KEY" -H "Content-Type: application/json" \
  -d '{"model":"deepseek/deepseek-v4.1-flash-1214","messages":[{"role":"user","content":"ping"}],"max_tokens":5}' \
  | head -c 600; echo
