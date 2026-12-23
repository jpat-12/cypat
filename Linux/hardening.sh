#!/usr/bin/env bash
#
# hardening.sh - three small Debian/Ubuntu hardening steps, collected from the
# older scripts in this repository:
#
#   sudo   Set safer sudo defaults in /etc/sudoers.d/90-hardening, and make every
#          sudo rule ask for a password (removes NOPASSWD: and !authenticate).
#          Give admin users a password first, or they lose sudo.
#   ipv4   Turn IPv4 forwarding off, now and after a reboot. Skip this on a
#          router, VPN server or Docker host: they need forwarding.
#   aide   Create the AIDE file-integrity baseline if there is none yet.
#          AIDE must already be installed (apt install aide). This can take a
#          long time, so it runs last.
#
# Usage: sudo ./hardening.sh [--dry-run] [--root DIR] [sudo] [ipv4] [aide]
#
#   --dry-run    Show what would change, as a diff, and change nothing.
#   --root DIR   Edit the files under DIR instead of /. Used for testing: the
#                running system is not touched and AIDE is not run.
#   (no step)    Run all three steps.
#
# Every edited file is first copied to /var/backups/cypat-hardening/<time>/.
# Sudo files are checked with visudo before they are installed, and the whole
# sudo configuration is checked again afterwards and restored if it is broken.
# Running the script twice is safe: files that are already right are left alone.

set -euo pipefail

DRY_RUN=0
ROOT=""
STEPS=()

usage() { sed -n '3,/^$/{/^$/d;s/^# \{0,1\}//;p}' "$0"; }
say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --root)
      ROOT="$(cd "${2:?--root needs a directory}" && pwd)"
      if [ "$ROOT" = / ]; then ROOT=""; fi
      shift ;;
    -h|--help) usage; exit 0 ;;
    sudo|ipv4|aide) STEPS+=("$1") ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
if [ ${#STEPS[@]} -eq 0 ]; then STEPS=(sudo ipv4 aide); fi

if [ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ]; then
  die "run as root (sudo); reading the sudo files needs it, even for --dry-run"
fi

BACKUP_DIR="$ROOT/var/backups/cypat-hardening/$(date +%Y%m%d-%H%M%S)-$$"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

check_sudoers() { visudo -cf "$1" >/dev/null; }

# put_file TARGET NEW MODE [CHECK]
# Replace TARGET with NEW if they differ. CHECK is run on NEW first and must pass.
# An existing file keeps its owner and mode; a new one gets MODE.
put_file() {
  local target="$1" new="$2" mode="$3" check="${4:-}" old="$1" tmp
  [ -e "$target" ] || old=/dev/null
  if [ "$old" != /dev/null ] && cmp -s "$target" "$new"; then
    say "  ok       $target"
    return
  fi
  if [ -n "$check" ]; then
    "$check" "$new" || die "the new $target does not pass its check; it was not changed"
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    say "  would change $target:"
    diff -u --label "$target" --label "$target (new)" "$old" "$new" | sed 's/^/    /' || true
    return
  fi
  mkdir -p "$(dirname "$target")"
  # The dot in the temporary name makes sudo ignore it inside sudoers.d.
  tmp="$(mktemp "$target.new.XXXXXX")"
  if [ "$old" = /dev/null ]; then
    chmod "$mode" "$tmp"
    printf '%s\n' "$target" >> "$WORK/created"
  else
    (umask 077; mkdir -p "$BACKUP_DIR$(dirname "${target#"$ROOT"}")")
    cp -p "$target" "$BACKUP_DIR${target#"$ROOT"}"
    printf '%s\n' "$target" >> "$WORK/changed"
    chown --reference="$target" "$tmp"
    chmod --reference="$target" "$tmp"
  fi
  cat "$new" > "$tmp"
  mv -f "$tmp" "$target"
  say "  changed  $target"
}

# Undo every change made so far in this run.
restore() {
  local f
  if [ -f "$WORK/changed" ]; then
    while read -r f; do cp -p "$BACKUP_DIR${f#"$ROOT"}" "$f"; done < "$WORK/changed"
  fi
  if [ -f "$WORK/created" ]; then
    while read -r f; do rm -f "$f"; done < "$WORK/created"
  fi
}

step_sudo() {
  say "sudo: safer defaults, always ask for a password"
  command -v visudo >/dev/null || die "visudo not found; is sudo installed?"
  local f
  cat > "$WORK/defaults" <<'CONF'
# Written by cypat Linux/hardening.sh
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults !pwfeedback
Defaults !visiblepw
Defaults passwd_timeout=1
Defaults timestamp_timeout=5
CONF
  while IFS= read -r -d '' f; do
    # Comment lines are left as they are.
    sed -E '/^[[:space:]]*#/!{s/NOPASSWD:[[:space:]]*//g; s/!authenticate/authenticate/g}' "$f" > "$WORK/new"
    put_file "$f" "$WORK/new" 0440 check_sudoers
  done < <(find "$ROOT/etc/sudoers" "$ROOT/etc/sudoers.d" -type f ! -name README ! -name 90-hardening -print0 2>/dev/null)
  put_file "$ROOT/etc/sudoers.d/90-hardening" "$WORK/defaults" 0440 check_sudoers

  if [ -z "$ROOT" ] && [ "$DRY_RUN" -eq 0 ] && ! visudo -c >/dev/null; then
    restore
    die "the sudo configuration failed visudo -c, so the old files were put back"
  fi
}

step_ipv4() {
  say "ipv4: forwarding off"
  local f
  # sysctl.conf is read last, so an old "= 1" there would win over the new file.
  while IFS= read -r -d '' f; do
    sed -E 's#^([[:space:]]*-?net[./]ipv4[./](ip_forward|conf[./]all[./]forwarding)[[:space:]]*=[[:space:]]*)[0-9]+#\10#' "$f" > "$WORK/new"
    put_file "$f" "$WORK/new" 0644
  done < <(find "$ROOT/etc/sysctl.conf" "$ROOT/etc/sysctl.d" -type f \( -name '*.conf' ! -name 99-hardening.conf \) -print0 2>/dev/null)
  printf '%s\n' '# Written by cypat Linux/hardening.sh' 'net.ipv4.ip_forward = 0' > "$WORK/new"
  put_file "$ROOT/etc/sysctl.d/99-hardening.conf" "$WORK/new" 0644

  if [ -n "$ROOT" ]; then return; fi
  if [ "$DRY_RUN" -eq 1 ]; then
    say "  would run: sysctl -w net.ipv4.ip_forward=0"
  else
    sysctl -w net.ipv4.ip_forward=0
  fi
}

step_aide() {
  say "aide: file-integrity baseline"
  if [ -e "$ROOT/var/lib/aide/aide.db" ]; then
    say "  ok       a baseline already exists; it is not replaced"
  elif [ -n "$ROOT" ]; then
    say "  skipped  AIDE is not run with --root"
  elif ! command -v aideinit >/dev/null; then
    say "  skipped  AIDE is not installed (apt install aide)"
  elif [ "$DRY_RUN" -eq 1 ]; then
    say "  would run: aideinit --yes"
  else
    aideinit --yes
  fi
}

for s in "${STEPS[@]}"; do "step_$s"; done

if [ -d "$BACKUP_DIR" ]; then say "Backups: $BACKUP_DIR"; fi
if [ "$DRY_RUN" -eq 1 ]; then say "Dry run: nothing was changed."; fi
