#!/usr/bin/env bash
set -euo pipefail
echo "=== PHALANX task 26: latest graph nodes (attacker's moves) ==="
docker exec phalanx-postgres-1 psql -U phalanx -d phalanx -tA -F'|' -c \
"select kind, state, left(regexp_replace(payload::text, E'[\n\r]+',' ','g'),120) as what, to_char(updated_at,'HH24:MI:SS')
 from exploration_nodes
 where exploration_id = 26
 order by updated_at desc limit 15;" 2>&1 | head -20
echo "=== node counts by kind|state ==="
docker exec phalanx-postgres-1 psql -U phalanx -d phalanx -tA -F'|' -c \
"select kind, state, count(*) from exploration_nodes where exploration_id=26 group by 1,2 order by 1,2;" 2>&1 | head -20
