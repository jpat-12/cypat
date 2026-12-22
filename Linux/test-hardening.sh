#!/usr/bin/env bash
# Tests hardening.sh against a throwaway directory; the real /etc is not touched.
# Needs visudo. Usage: bash Linux/test-hardening.sh
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/hardening.sh"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
check() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; exit 1; fi; }
not() { ! "$@"; }
sum() { find "$T/etc" -type f -exec sha256sum {} + | sort; }

mkdir -p "$T/etc/sudoers.d" "$T/etc/sysctl.d"
printf '%s\n' '# NOPASSWD: stays in comments' 'root ALL=(ALL:ALL) ALL' '%sudo ALL=(ALL) NOPASSWD: ALL' > "$T/etc/sudoers"
printf '%s\n' 'Defaults:bob !authenticate' 'bob ALL=(ALL) NOPASSWD:/bin/ls' > "$T/etc/sudoers.d/bob"
chmod 0440 "$T/etc/sudoers" "$T/etc/sudoers.d/bob"
printf '%s\n' '#net.ipv4.ip_forward=1' 'net.ipv4.ip_forward=1' 'net.ipv4.tcp_syncookies=1' > "$T/etc/sysctl.conf"
printf '%s\n' 'net.ipv4.conf.all.forwarding = 1' > "$T/etc/sysctl.d/10-router.conf"
cp -Rp "$T/etc" "$T/orig"

before="$(sum)"
bash "$script" --dry-run --root "$T" > "$T/dry.log"
check "dry run changes nothing" test "$before" = "$(sum)"
check "dry run makes no backup" not test -e "$T/var/backups"
check "dry run shows the diff" grep -q -- '-%sudo ALL=(ALL) NOPASSWD: ALL' "$T/dry.log"

bash "$script" --root "$T" > /dev/null
check "NOPASSWD removed from sudoers" grep -qx '%sudo ALL=(ALL) ALL' "$T/etc/sudoers"
check "comment kept" grep -qx '# NOPASSWD: stays in comments' "$T/etc/sudoers"
check "sudoers.d rule fixed" grep -qx 'bob ALL=(ALL) /bin/ls' "$T/etc/sudoers.d/bob"
check "!authenticate fixed" grep -qx 'Defaults:bob authenticate' "$T/etc/sudoers.d/bob"
check "mode kept" test "$(stat -c %a "$T/etc/sudoers")" = 440
check "new sudo file mode" test "$(stat -c %a "$T/etc/sudoers.d/90-hardening")" = 440
check "new sudo file valid" visudo -cqf "$T/etc/sudoers.d/90-hardening"
check "sysctl.conf forwarding off" grep -qx 'net.ipv4.ip_forward=0' "$T/etc/sysctl.conf"
check "sysctl.conf comment kept" grep -qx '#net.ipv4.ip_forward=1' "$T/etc/sysctl.conf"
check "sysctl.d forwarding off" grep -qx 'net.ipv4.conf.all.forwarding = 0' "$T/etc/sysctl.d/10-router.conf"
check "new sysctl file" grep -qx 'net.ipv4.ip_forward = 0' "$T/etc/sysctl.d/99-hardening.conf"
for f in sudoers sudoers.d/bob sysctl.conf sysctl.d/10-router.conf; do
  check "backup of $f" cmp -s "$T/orig/$f" "$T"/var/backups/cypat-hardening/*/etc/"$f"
done

before="$(sum)"
bash "$script" --root "$T" > /dev/null
check "second run changes nothing" test "$before" = "$(sum)"

printf '%s\n' 'this is not a sudo rule NOPASSWD: x' > "$T/etc/sudoers.d/broken"
before="$(sum)"
# shellcheck disable=SC2016 # expanded by the inner bash
check "invalid sudo file is refused" not bash -c 'bash "$1" --root "$2" sudo >/dev/null 2>&1' _ "$script" "$T"
check "and left alone" test "$before" = "$(sum)"
check "unknown argument is refused" not bash "$script" --nope 2> /dev/null
echo "All tests passed."
