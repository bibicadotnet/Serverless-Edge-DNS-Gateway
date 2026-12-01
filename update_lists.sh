#!/bin/bash

# pipefail: nếu curl lỗi giữa pipeline thì cả pipeline phải báo lỗi (không bị awk "nuốt" mất)
set -uo pipefail

# Định nghĩa đường dẫn tương đối trong Github Workspace
DIR="rules"
BLOCK_OUT="./$DIR/blocklists.txt"
ALLOW_OUT="./$DIR/allowlists.txt"

# Nguồn dữ liệu
BLOCK_URLS=(
  "https://raw.githubusercontent.com/bibicadotnet/blocklist_minimal/main/blocklists.txt"
)
ALLOW_URLS=(
  "https://raw.githubusercontent.com/bibicadotnet/AdGuard-Home-blocklists/refs/heads/main/whitelist.txt"
  "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Whitelists/Whitelist"
)

# Danh sách mới phải có tối thiểu bao nhiêu % số dòng của danh sách hiện tại,
# thấp hơn mức này coi như tải lỗi/thiếu dữ liệu và giữ nguyên danh sách cũ
MIN_RATIO_PERCENT="${MIN_RATIO_PERCENT:-50}"

# Tạo thư mục rules nếu chưa có
mkdir -p "./$DIR"

# Thư mục tạm nằm cùng filesystem với rules/ để mv là atomic (không dính vào pattern rules/*.txt rules/*.fp)
WORK_DIR="$(mktemp -d "./$DIR/.tmp.XXXXXX")" || { echo "ERROR: cannot create temp dir" >&2; exit 1; }

# Cleanup khi script kết thúc (giữ nguyên exit code)
cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  echo "ERROR: $*" >&2
  echo "Aborted. Existing blocklists/allowlists were NOT modified." >&2
  exit 1
}

extract_domains() {
  awk '{
    if (/^[[:space:]]*$/ || /^[!#]/) next
    line = tolower($0)
    sub(/^@@\|\|?/, "", line)
    sub(/^\|\|?/, "", line)
    sub(/\^.*/, "", line)
    sub(/[#!].*/, "", line)
    sub(/\/.*/, "", line)
    sub(/:.*/, "", line)
    sub(/^[0-9.]+[[:space:]]+/, "", line)
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
    if (line ~ /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/ && !seen[line]++) print line
  }'
}

# build_list <tên> <file đích hiện tại> <file tmp kết quả> <url...>
# Tải TỪNG url riêng, bất kỳ url nào lỗi -> trả về lỗi. Không ghi gì vào file đích.
build_list() {
  local name="$1" current="$2" result="$3"; shift 3
  local raw_dir="$WORK_DIR/raw_$name" i=0 url f
  mkdir -p "$raw_dir"

  for url in "$@"; do
    i=$((i + 1))
    echo "Downloading $name source $i: $url"
    if ! curl -fsSL --max-time 60 --retry 3 --retry-delay 5 -o "$raw_dir/$i.txt" "$url"; then
      echo "ERROR: failed to download $url" >&2
      return 1
    fi
    if [ ! -s "$raw_dir/$i.txt" ]; then
      echo "ERROR: downloaded file is empty: $url" >&2
      return 1
    fi
  done

  # Gộp các nguồn (thêm newline giữa các file để dòng cuối/đầu không dính nhau) rồi lọc domain
  for f in "$raw_dir"/*.txt; do cat "$f"; echo; done | extract_domains > "$result" \
    || { echo "ERROR: failed to process $name" >&2; return 1; }

  local new_count old_count=0
  new_count=$(wc -l < "$result" | tr -d ' ')
  [ -f "$current" ] && old_count=$(wc -l < "$current" | tr -d ' ')

  if [ "$new_count" -eq 0 ]; then
    echo "ERROR: $name is empty after processing" >&2
    return 1
  fi
  if [ "$old_count" -gt 0 ] && [ $((new_count * 100)) -lt $((old_count * MIN_RATIO_PERCENT)) ]; then
    echo "ERROR: $name shrank suspiciously: $old_count -> $new_count domains (< ${MIN_RATIO_PERCENT}% of old)" >&2
    return 1
  fi

  echo "OK: $name = $new_count domains (previous: $old_count)"
}

BLOCK_TMP="$WORK_DIR/blocklists.txt"
ALLOW_TMP="$WORK_DIR/allowlists.txt"

# Bước 1: tải + kiểm tra CẢ HAI danh sách, chưa đụng vào file đích
build_list "blocklists" "$BLOCK_OUT" "$BLOCK_TMP" "${BLOCK_URLS[@]}" || fail "could not build blocklists"
build_list "allowlists" "$ALLOW_OUT" "$ALLOW_TMP" "${ALLOW_URLS[@]}" || fail "could not build allowlists"

# Bước 2: chỉ khi cả hai đều hợp lệ mới thay file đích (sao lưu để rollback nếu build .fp lỗi)
for f in blocklists.txt allowlists.txt blocklists.fp allowlists.fp; do
  [ -f "./$DIR/$f" ] && cp -p "./$DIR/$f" "$WORK_DIR/$f.bak"
done

mv "$BLOCK_TMP" "$BLOCK_OUT"
mv "$ALLOW_TMP" "$ALLOW_OUT"

# Build binary fingerprint tables (rules/*.fp) used by the Worker
if ! node ./scripts/build_fingerprints.mjs; then
  echo "ERROR: build_fingerprints failed, restoring previous lists" >&2
  for f in blocklists.txt allowlists.txt blocklists.fp allowlists.fp; do
    if [ -f "$WORK_DIR/$f.bak" ]; then mv "$WORK_DIR/$f.bak" "./$DIR/$f"; else rm -f "./$DIR/$f"; fi
  done
  exit 1
fi

echo "Done. Files saved to $BLOCK_OUT and $ALLOW_OUT"
