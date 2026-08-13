#!/bin/zsh
set -euo pipefail

# The Unicode sanitizer below must not inherit a caller-selected single-byte
# locale: zsh cannot represent its range patterns there and may expand an empty
# global substitution indefinitely. This script is a macOS recovery tool and
# uses the system UTF-8 locale explicitly.
export LC_ALL=en_US.UTF-8
export LANG=en_US.UTF-8

readonly stat_cmd=/usr/bin/stat
readonly id_cmd=/usr/bin/id
readonly ls_cmd=/bin/ls
readonly tail_cmd=/usr/bin/tail
readonly grep_cmd=/usr/bin/grep
readonly lsof_cmd=/usr/sbin/lsof
readonly mkdir_cmd=/bin/mkdir
readonly chmod_cmd=/bin/chmod
readonly rm_cmd=/bin/rm
readonly mv_cmd=/bin/mv
readonly dd_cmd=/bin/dd
readonly cmp_cmd=/usr/bin/cmp
readonly head_cmd=/usr/bin/head
readonly shasum_cmd=/usr/bin/shasum
readonly expected_espflash_version='espflash 4.5.0'

# Render untrusted path/tool text as a zsh-escaped literal before writing it to
# the operator's terminal. ${(q)} preserves ordinary characters while making
# control bytes, newlines, and escape sequences visible rather than active.
terminal_safe() {
  local escaped="${(q)1}"
  # ${(q)} makes control bytes visible but leaves Unicode format controls
  # intact. Escape the security-relevant UTF-8 formatting code points too.
  escaped="${escaped//$'\u00ad'/\\u\{format\}}"
  escaped="${escaped//$'\u061c'/\\u\{format\}}"
  escaped="${escaped//$'\u070f'/\\u\{format\}}"
  escaped="${escaped//$'\u180e'/\\u\{format\}}"
  escaped="${escaped//[$'\u200b'-$'\u200f']/\\u\{format\}}"
  escaped="${escaped//[$'\u2028'-$'\u202e']/\\u\{format\}}"
  escaped="${escaped//[$'\u2060'-$'\u2064']/\\u\{format\}}"
  escaped="${escaped//[$'\u2066'-$'\u206f']/\\u\{format\}}"
  escaped="${escaped//$'\ufeff'/\\u\{format\}}"
  escaped="${escaped//[$'\ufff9'-$'\ufffb']/\\u\{format\}}"
  escaped="${escaped//[$'\U0001bca0'-$'\U0001bca3']/\\u\{format\}}"
  escaped="${escaped//[$'\U0001d173'-$'\U0001d17a']/\\u\{format\}}"
  escaped="${escaped//$'\U000e0001'/\\u\{format\}}"
  escaped="${escaped//[$'\U000e0020'-$'\U000e007f']/\\u\{format\}}"
  print -r -- "$escaped"
}

print_safe_error() {
  local message="$1"
  shift
  local value
  for value in "$@"; do
    message+="$(terminal_safe "$value")"
  done
  print -ru2 -- "$message"
}

emit_safe_file() {
  local content
  content="$(<"$1")"
  # Sanitize the complete payload at once so embedded newlines are rendered as
  # data rather than creating spoofable terminal lines.
  print -ru2 -- "$(terminal_safe "$content")"
}

has_write_acl() {
  local candidate="$1"
  local acl_output
  if ! acl_output="$("$ls_cmd" -lde "$candidate")"; then
    print_safe_error "could not inspect ACL: " "$candidate"
    return 0
  fi
  print -r -- "$acl_output" | "$tail_cmd" -n +2 | "$grep_cmd" -Eq ' allow .*(write|append|add_file|add_subdirectory|delete|delete_child|writeattr|writeextattr|writeowner|file_inherit|directory_inherit)'
}

if (( $# != 3 )); then
  print_safe_error "usage: " "$0" " SERIAL_PORT RECOVERY_DIRECTORY ABSOLUTE_ESPFLASH"
  exit 64
fi

readonly device_port="$1"
readonly requested_recovery_dir="$2"
readonly requested_espflash="$3"
# This CH340/stub combination occasionally truncates larger response streams.
# Limit each invocation and each serial frame, then retry the individual chunk.
readonly chunk_size=$((0x10000))
readonly flash_size=$((0x2000000))
readonly chunk_count=$((flash_size / chunk_size))
readonly read_attempts=64
readonly baud=115200
readonly block_size=$((0x100))

# A backup is recovery evidence, not a resumable cache. Validate the destination
# before probing the serial device or invoking any external flashing tool.
# Requiring the parent to equal its physical path rejects symlinks in every
# ancestor (and ambiguous . / .. spellings), not only a symlink at the final
# parent component.
if [[ "$requested_recovery_dir" != /* ]]; then
  print -u2 "recovery directory must be an absolute path"
  exit 64
fi
if [[ -e "$requested_recovery_dir" || -L "$requested_recovery_dir" ]]; then
  print_safe_error "recovery directory must not already exist: " "$requested_recovery_dir"
  exit 73
fi
readonly recovery_parent="${requested_recovery_dir:h}"
readonly recovery_leaf="${requested_recovery_dir:t}"
if [[ -z "$recovery_leaf" || "$recovery_leaf" == "." || "$recovery_leaf" == ".." || "$recovery_leaf" == */* ]]; then
  print -u2 "recovery directory must end in one ordinary path component"
  exit 73
fi
if [[ ! -d "$recovery_parent" ]]; then
  print_safe_error "recovery directory parent must be an existing directory: " "$recovery_parent"
  exit 73
fi
# Enter the parent once, then validate the pinned directory inode rather than
# resolving the attacker-influenced pathname a second time.
builtin cd -P -- "$recovery_parent"
readonly recovery_parent_physical="$(builtin pwd -P)"
if [[ "$recovery_parent" != "$recovery_parent_physical" ]]; then
  print_safe_error "recovery directory parent must be a canonical path without symlinked ancestors: " "$recovery_parent"
  exit 73
fi
readonly recovery_parent_owner="$("$stat_cmd" -f %u .)"
readonly recovery_parent_mode="$("$stat_cmd" -f %Lp .)"
if [[ "$recovery_parent_owner" != "$("$id_cmd" -u)" ]] || (( (8#$recovery_parent_mode & 8#022) != 0 )); then
  print_safe_error "recovery directory parent must be operator-owned and not group/world writable: " "$recovery_parent_physical"
  exit 73
fi
if has_write_acl .; then
  print_safe_error "recovery directory parent must not grant write access through an ACL: " "$recovery_parent_physical"
  exit 73
fi
# The validated parent is now pinned before any serial operation. Directory
# creation later uses only the checked leaf relative to this working directory.

if [[ "$device_port" != /dev/cu.wchusbserial* && "$device_port" != /dev/tty.wchusbserial* ]]; then
  print_safe_error "refusing unexpected serial device: " "$device_port"
  exit 65
fi
if [[ "$requested_espflash" != /* || "$requested_espflash" != "${requested_espflash:A}" ]]; then
  print -u2 "espflash must be an explicit canonical absolute path without symlinks"
  exit 69
fi
if [[ ! -f "$requested_espflash" || -L "$requested_espflash" || ! -x "$requested_espflash" ]]; then
  print_safe_error "espflash must be an executable regular file: " "$requested_espflash"
  exit 69
fi

tool_component=/
for component in ${(s:/:)${requested_espflash#/}}; do
  tool_component="$tool_component$component"
  component_owner="$("$stat_cmd" -f %u "$tool_component")"
  component_mode="$("$stat_cmd" -f %Lp "$tool_component")"
  if [[ -L "$tool_component" ]] \
    || [[ "$component_owner" != 0 && "$component_owner" != "$("$id_cmd" -u)" ]] \
    || (( (8#$component_mode & 8#022) != 0 )) \
    || has_write_acl "$tool_component"; then
    print_safe_error "espflash path contains an untrusted owner, symlink, writable mode, or write ACL: " "$tool_component"
    exit 69
  fi
  tool_component="$tool_component/"
done
readonly espflash="$requested_espflash"
readonly espflash_device="$("$stat_cmd" -f %d "$espflash")"
readonly espflash_inode="$("$stat_cmd" -f %i "$espflash")"
readonly espflash_mode="$("$stat_cmd" -f %p "$espflash")"
readonly espflash_owner="$("$stat_cmd" -f %u "$espflash")"
readonly espflash_size="$("$stat_cmd" -f %z "$espflash")"
readonly espflash_mtime="$("$stat_cmd" -f %m "$espflash")"
readonly espflash_sha256="$("$shasum_cmd" -a 256 "$espflash" | IFS=' ' read -r digest _rest; print -r -- "$digest")"

revalidate_espflash() {
  [[ -f "$espflash" && ! -L "$espflash" && -x "$espflash" ]] \
    && [[ "$("$stat_cmd" -f %d "$espflash")" == "$espflash_device" ]] \
    && [[ "$("$stat_cmd" -f %i "$espflash")" == "$espflash_inode" ]] \
    && [[ "$("$stat_cmd" -f %p "$espflash")" == "$espflash_mode" ]] \
    && [[ "$("$stat_cmd" -f %u "$espflash")" == "$espflash_owner" ]] \
    && [[ "$("$stat_cmd" -f %z "$espflash")" == "$espflash_size" ]] \
    && [[ "$("$stat_cmd" -f %m "$espflash")" == "$espflash_mtime" ]] \
    && [[ "$("$shasum_cmd" -a 256 "$espflash" | IFS=' ' read -r digest _rest; print -r -- "$digest")" == "$espflash_sha256" ]] || {
      print -u2 "espflash identity or SHA-256 changed after validation"
      exit 69
    }
}

revalidate_espflash
# Never forward diagnostics from the caller-selected executable. Its stdout is
# compared as data and any failure is reported with a fixed local message.
if ! actual_espflash_version="$("$espflash" --version 2>/dev/null)"; then
  print -u2 "could not verify the required espflash version"
  exit 69
fi
readonly actual_espflash_version
if [[ "$actual_espflash_version" != "$expected_espflash_version" ]]; then
  print -u2 "backup requires exact $expected_espflash_version"
  exit 69
fi
revalidate_espflash

if [[ ! -c "$device_port" ]]; then
  print_safe_error "serial device is not present: " "$device_port"
  exit 66
fi
if "$lsof_cmd" "$device_port" >/dev/null 2>&1; then
  print_safe_error "serial device is already in use: " "$device_port"
  lsof_output="$($lsof_cmd "$device_port" 2>&1 || true)"
  print -ru2 -- "$(terminal_safe "$lsof_output")"
  exit 73
fi

umask 077
"$mkdir_cmd" -m 700 -- "$recovery_leaf"
# Pin the new directory as the process working directory. Every subsequent
# output is opened relative to this directory inode, so a later rename of a
# parent path cannot redirect writes.
builtin cd -P -- "$recovery_leaf"
readonly recovery_dir="."
"$mkdir_cmd" -m 700 -- "chunks-a" "chunks-b"
readonly read_log="last-read.log"
set -o noclobber
: > "$read_log"
set +o noclobber
"$chmod_cmd" 600 "$read_log"

reset_device() {
  # Reset is deliberately the only operation after the two read passes. A
  # failed/interrupted run also returns the device to its installed firmware.
  revalidate_espflash
  "$espflash" --skip-update-check reset \
    --chip esp32s3 --port "$device_port" >/dev/null 2>&1 || true
}
trap reset_device EXIT
trap 'exit 130' INT TERM

read_chunk() {
  local offset="$1"
  local output="$2"
  local partial="$output.partial"
  local attempt

  for ((attempt = 1; attempt <= read_attempts; attempt++)); do
    : > "$read_log"
    [[ ! -L "$partial" ]] || {
      print_safe_error "refusing symlinked partial chunk: " "$partial"
      return 1
    }
    "$rm_cmd" -f -- "$partial"
    revalidate_espflash
    if "$espflash" --skip-update-check read-flash \
      --chip esp32s3 \
      --port "$device_port" \
      --baud "$baud" \
      --max-in-flight 1 \
      --block-size "$block_size" \
      --after no-reset-no-stub \
      "$offset" "$chunk_size" "$partial" >"$read_log" 2>&1 \
      && [[ -f "$partial" && ! -L "$partial" ]] \
      && [[ "$("$stat_cmd" -f %z "$partial")" == "$chunk_size" ]]; then
      "$chmod_cmd" 600 "$partial"
      "$mv_cmd" -- "$partial" "$output"
      "$chmod_cmd" 600 "$output"
      return 0
    fi

    print -u2 "read failed at $(printf '0x%08x' "$offset") (attempt $attempt/$read_attempts)"
    "$tail_cmd" -20 "$read_log" > "$read_log.safe-tail" 2>/dev/null || true
    emit_safe_file "$read_log.safe-tail"
    "$rm_cmd" -f -- "$read_log.safe-tail"
  done

  print -u2 "unable to read $(printf '0x%08x' "$offset") after $read_attempts attempts"
  return 1
}

read_pass() {
  local pass_name="$1"
  local pass_dir="$2"
  local index offset name output

  for ((index = 0; index < chunk_count; index++)); do
    offset=$((index * chunk_size))
    name=$(printf '%03d.bin' "$index")
    output="$pass_dir/$name"
    # Every chunk in both passes is read during this invocation. No size-only
    # reuse is allowed, so the final comparison represents two fresh,
    # independent reads of the connected device.
    [[ ! -e "$output" && ! -L "$output" ]] || {
      print_safe_error "unexpected pre-existing chunk: " "$output"
      return 1
    }
    read_chunk "$offset" "$output"
    print "pass $pass_name: read chunk $((index + 1))/$chunk_count at $(printf '0x%08x' "$offset")"
  done
}

assemble_pass() {
  local pass_dir="$1"
  local image="$2"
  local index name

  [[ ! -e "$image" && ! -L "$image" ]] || {
    print_safe_error "refusing pre-existing output image: " "$image"
    return 1
  }
  set -o noclobber
  : > "$image"
  set +o noclobber
  "$chmod_cmd" 600 "$image"
  for ((index = 0; index < chunk_count; index++)); do
    name=$(printf '%03d.bin' "$index")
    "$dd_cmd" if="$pass_dir/$name" of="$image" \
      bs="$chunk_size" seek="$index" conv=notrunc status=none
  done
  [[ "$("$stat_cmd" -f %z "$image")" == "$flash_size" ]]
}

read_pass A "$recovery_dir/chunks-a"
read_pass B "$recovery_dir/chunks-b"

readonly first_image="e1003-full-a.bin"
readonly second_image="e1003-full-b.bin"
readonly first_partial="$first_image.partial"
readonly second_partial="$second_image.partial"
assemble_pass "$recovery_dir/chunks-a" "$first_partial"
assemble_pass "$recovery_dir/chunks-b" "$second_partial"

if ! "$cmp_cmd" -s "$first_partial" "$second_partial"; then
  print -u2 "full-flash passes do not match"
  "$cmp_cmd" -l "$first_partial" "$second_partial" | "$head_cmd" -1 >&2 || true
  exit 74
fi

"$mv_cmd" -- "$first_partial" "$first_image"
"$mv_cmd" -- "$second_partial" "$second_image"
"$chmod_cmd" 600 "$first_image" "$second_image"
print "verified two matching $flash_size-byte flash reads"
"$shasum_cmd" -a 256 "$first_image" "$second_image"
