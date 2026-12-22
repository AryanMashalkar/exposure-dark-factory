#!/usr/bin/env bash
# Crash-durability smoke test against a built image. Usage: tests/smoke_container.sh [image]
set -u
IMG=${1:-exposure-stage1}
NAME=exposure-smoke
PORT=18080
U=http://127.0.0.1:$PORT
docker rm -f $NAME >/dev/null 2>&1
docker run -d --name $NAME -p $PORT:$PORT -e PORT=$PORT $IMG >/dev/null
wait_ready() { for i in $(seq 1 60); do curl -fs $U/health >/dev/null && return 0; sleep 0.5; done; echo "NOT READY"; return 1; }
wait_ready || exit 1
H='Content-Type: application/json'
post() { curl -s -w ' [%{http_code}]' -X POST "$U$1" -H "$H" -H "Authorization: Bearer $2" -H "Idempotency-Key: $3" -d "$4"; echo; }
curl -s -o /dev/null -w 'reset %{http_code}\n' -X POST $U/_test/reset -H "$H" -d '{"teams":[{"team_id":"t1","token":"tt1"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],"feed_token":"feed","scanner_token":"scan","ops_token":"ops"}'
post /releases feed r1 '{"package":"libz","version":"1.0.0","day":0}'
post /releases feed r2 '{"package":"libz","version":"1.2.0","day":1}'
post /advisories feed a1 '{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":120,"day":3}'
post /deployments/d1/scans scan s1 '{"day":4,"packages":[{"package":"libz","version":"1.0.0"}]}'
post /tokens ops tk1 '{"team_id":"t1","token":"newtt1","day":5}'
post /plans ops p1 '{"day":7,"slots":3}'
post /releases feed stale '{"package":"libz","version":"9.0.0","day":1}'
echo "--- kill -9 and restart"
docker kill -s KILL $NAME >/dev/null
docker start $NAME >/dev/null
wait_ready || exit 1
echo "replay (expect identical responses):"
post /releases feed r1 '{"package":"libz","version":"1.0.0","day":0}'
post /tokens ops tk1 '{"team_id":"t1","token":"newtt1","day":5}'
post /plans ops p1 '{"day":7,"slots":3}'
post /releases feed stale '{"package":"libz","version":"9.0.0","day":1}'
echo "old token -> 401, new token ok:"
curl -s -o /dev/null -w '%{http_code} ' $U/deployments/d1 -H 'Authorization: Bearer tt1'
curl -s -o /dev/null -w '%{http_code}\n' $U/deployments/d1 -H 'Authorization: Bearer newtt1'
curl -s $U/summary -H 'Authorization: Bearer ops'; echo
docker rm -f $NAME >/dev/null
