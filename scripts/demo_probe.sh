#!/usr/bin/env bash
# =============================================================================
# RPKI Cut-over Guard —— 探针时延与换表一致性演示
#
# 配合 docker-compose.yml 的 3 秒健康检查时限，演示：
#   A. 批量灌入大量在播路由后，/healthz 仍是 O(1) 快照读取：
#      - 不逐条重判路由（时延与路由数无关）
#      - 重复通告只算一条；按前缀撤回会扣掉该前缀所有起源
#   B. 启用候选表的重核期间，探针不等待重核，持续返回旧表统计；
#      启用成功后，版号、指纹、在播数、Invalid 总数在同一快照一起生效。
#   C. 启用被 ENABLE_BLOCKED 拒绝时，探针统计保持原值不变。
#
# 用法：
#   bash scripts/demo_probe.sh [BASE_URL]
#   BASE_URL=http://127.0.0.1:8000 bash scripts/demo_probe.sh
#
# 建议对全新启动的实例运行（内存态，无持久化）。
# =============================================================================
set -u

BASE_URL="${1:-${BASE_URL:-http://127.0.0.1:8000}}"
LAST_JSON=""
LAST_CODE=""

curl -fsS --retry 30 --retry-connrefused --retry-delay 1 \
  "$BASE_URL/healthz" -o /dev/null || {
    echo "service not reachable at $BASE_URL" >&2
    exit 1
  }

call() {
  local method="$1" path="$2" body="${3:-}"
  echo
  echo "----------------------------------------------------------------------"
  echo ">>> $method $path"
  if [[ -n "$body" ]]; then
    echo "    request body:"
    echo "$body" | jq . 2>/dev/null | sed 's/^/      /' || echo "      $body"
  fi
  local tmp
  tmp="$(mktemp)"
  if [[ -n "$body" ]]; then
    LAST_CODE=$(curl -sS -o "$tmp" -w '%{http_code}' \
      -X "$method" -H 'Content-Type: application/json' \
      -d "$body" "$BASE_URL$path")
  else
    LAST_CODE=$(curl -sS -o "$tmp" -w '%{http_code}' \
      -X "$method" "$BASE_URL$path")
  fi
  LAST_JSON="$(cat "$tmp")"
  rm -f "$tmp"
  echo "<<< HTTP $LAST_CODE"
  echo "$LAST_JSON" | jq . 2>/dev/null | sed 's/^/  /' || echo "$LAST_JSON"
}

banner() {
  echo
  echo "======================================================================"
  echo " $1"
  echo "======================================================================"
}

# 探针计时（毫秒），并打印关键字段
probe() {
  local label="$1"
  local ns
  ns=$(curl -sS -o /tmp/probe_body.$$ -w '%{time_total}' "$BASE_URL/healthz")
  echo "[$label] time_total=${ns}s"
  jq '{status, active_version, active_fingerprint, announced_routes,
       invalid_routes_under_active_table, candidates}' /tmp/probe_body.$$
  rm -f /tmp/probe_body.$$
}

# ---------------------------------------------------------------- A. 基线
banner "A0. 初始探针（空在播表）"
probe "empty"

banner "A1. 批量通告 512 条不同 (前缀, ASN) 路由（种子表下均为 not_found）"
# 198.18.0.0/15 下 256 个 /24，每个 /24 取两个 /25，共 512 条；并发提交
post_announce() {
  curl -sS -o /dev/null -X POST "$BASE_URL/api/bgp/announcements" \
    -H 'Content-Type: application/json' -d "$1"
}
export -f post_announce
export BASE_URL
for third in $(seq 0 255); do
  for fourth in 0 128; do
    printf '{"prefix":"198.18.%d.%d/25","origin_asn":%d}\n' \
      "$third" "$fourth" $((65000 + third * 2 + fourth / 128))
  done
done | xargs -P 8 -d '\n' -I{} bash -c 'post_announce "$@"' _ {}
echo "    bulk announcements done"

banner "A2. 512 条在播路由下连续 5 次探针：时延应稳定在毫秒级（远低于 3 秒预算）"
for i in 1 2 3 4 5; do
  probe "probe-$i"
done

banner "A3. 重复通告同一条 (前缀, ASN) 5 次 —— 只算一条在播路由"
for _ in 1 2 3 4 5; do
  curl -sS -o /dev/null -X POST "$BASE_URL/api/bgp/announcements" \
    -H 'Content-Type: application/json' \
    -d '{"prefix":"192.0.2.0/24","origin_asn":65001,"collector":"c1"}'
done
# 再加一条同前缀不同起源的 Invalid 路由
curl -sS -o /dev/null -X POST "$BASE_URL/api/bgp/announcements" \
  -H 'Content-Type: application/json' \
  -d '{"prefix":"192.0.2.0/24","origin_asn":65099}'
probe "after-duplicates"
echo "    期望: announced_routes=514（512 + 2），invalid=1（AS65099 越权）"

banner "A4. 按前缀撤回 192.0.2.0/24（省略 origin_asn）—— 扣掉该前缀全部 2 个起源"
call POST /api/bgp/withdrawals '{"prefix":"192.0.2.0/24"}'
probe "after-prefix-withdraw"
echo "    期望: announced_routes=512，invalid=0"

# ------------------------------------------------ B. 换表与重核期间探针
banner "B1. 提交候选表：为 198.18.0.0/16 增加授权（maxLength=24, AS65010）"
# 注意：当前在播的 198.18.X.X/25 起源各不相同且不是 65010，候选表会把它们
# 判为 Invalid（origin_as_unauthorized），因此先只做试算观察阻断口径。
CAND_BODY=$(jq -n --argjson seed "$(curl -sS "$BASE_URL/api/active/authorizations" | jq '.records')" \
  '{version:"2026-11-26-v2", description:"探针演示候选表",
    records: ($seed + [{"prefix":"198.18.0.0/16","max_length":24,"origin_asn":65010}])}')
call PUT /api/candidates/probe-demo "$CAND_BODY"
TRIAL_ID="$(echo "$LAST_JSON" | jq -r '.trial.trial_id')"
echo "    [captured] TRIAL_ID=$TRIAL_ID"

banner "B2. 启用（带阻断项）—— 预期 409 ENABLE_BLOCKED，原表统计不变"
call POST /api/candidates/probe-demo/enable "{\"trial_id\":\"$TRIAL_ID\"}"
probe "after-blocked-enable"
echo "    期望: 仍是 active-1；announced_routes=512，invalid=0（拒绝不改统计）"

banner "B3. 重核期间探针不等待：并发发起启用重核，同时连续探针"
# 构造一个“干净”的候选表。撤回是精确前缀匹配，逐前缀清掉 A1 灌入的 /25。
post_withdraw() {
  curl -sS -o /dev/null -X POST "$BASE_URL/api/bgp/withdrawals" \
    -H 'Content-Type: application/json' -d "$1"
}
export -f post_withdraw
for third in $(seq 0 255); do
  for fourth in 0 128; do
    printf '{"prefix":"198.18.%d.%d/25"}\n' "$third" "$fourth"
  done
done | xargs -P 8 -d '\n' -I{} bash -c 'post_withdraw "$@"' _ {}

# 256 条 198.18.X.0/24，起源统一为 65010；候选 /16 maxLength=32 AS65010 全放行
for third in $(seq 0 255); do
  printf '{"prefix":"198.18.%d.0/24","origin_asn":65010}\n' "$third"
done | xargs -P 8 -d '\n' -I{} bash -c 'post_announce "$@"' _ {}
probe "before-clean-enable"

CAND_CLEAN=$(jq -n --argjson seed "$(curl -sS "$BASE_URL/api/active/authorizations" | jq '.records')" \
  '{version:"2026-11-26-v2-clean",
    records: ($seed + [{"prefix":"198.18.0.0/16","max_length":32,"origin_asn":65010}])}')
call PUT /api/candidates/probe-demo "$CAND_CLEAN"
TRIAL_ID="$(echo "$LAST_JSON" | jq -r '.trial.trial_id')"

# 后台启用（重核 256 条），前台同时打探针；两者并发。探针不获取状态锁、
# 只读已发布快照，因此不会等待重核：重核未结束时返回旧表快照，重核刚结束
# 则返回新表快照，但任何一次探针都不会被重核阻塞（时延仍为毫秒级）。
( curl -sS -o /tmp/enable_out.$$ -w '%{http_code}' \
    -X POST "$BASE_URL/api/candidates/probe-demo/enable" \
    -H 'Content-Type: application/json' \
    -d "{\"trial_id\":\"$TRIAL_ID\"}" > /tmp/enable_code.$$ ) &
ENABLE_PID=$!
for i in 1 2 3; do
  probe "concurrent-probe-$i"
done
wait "$ENABLE_PID"
echo
echo ">>> enable result: HTTP $(cat /tmp/enable_code.$$)"
jq . /tmp/enable_out.$$
rm -f /tmp/enable_out.$$ /tmp/enable_code.$$

banner "B4. 切表后探针：版号/指纹/在播数/Invalid 总数对应同一生效状态"
probe "after-cutover"
TABLE="$(curl -sS "$BASE_URL/api/active/authorizations")"
echo "    active table: $(echo "$TABLE" | jq -c '{version, fingerprint, record_count}')"
echo "    期望: 探针 version/fingerprint 与生效表完全一致；invalid=0（新表全放行）"

banner "B5. 切表后新通告按新表判定；Invalid 增量立即进入下一次探针"
call POST /api/bgp/announcements \
  '{"prefix":"198.18.9.0/24","origin_asn":65099,"collector":"c2"}'
probe "after-new-invalid"
echo "    期望: invalid=1（新表有覆盖但起源 65099 未授权）"

echo
echo "======================================================================"
echo " 探针演示完成。完整业务剧本见 scripts/demo_requests.sh"
echo "======================================================================"
