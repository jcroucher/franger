#!/bin/zsh
# M3 hardware check: YubiKey enrolment, policies and failure cases against a THROWAWAY key store.
# Run it yourself (it needs touches and Touch ID). It never touches your real Franger data or projects:
# everything lives in a new temporary folder, which is printed at the end.
#
#   app/scripts/m3/yubikey-check.sh
#
# Nothing is written to the YubiKey: credentials are non-resident (like ssh-keygen -t ed25519-sk without -O resident).
set -u
cd "${0:A:h}/../.."
swift build -q 2>/dev/null || swift build
C=$PWD/.build/debug/frangerctl
W=$(mktemp -d /private/tmp/franger-m3-check.XXXXXX)
export FRANGER_DATA_DIR=$W/data
mkdir -p $W/proj
print 'API_KEY=fake-dev-value-123' > $W/proj/.env
print 'DB_PASSWORD=fake-prod-value-456' > $W/proj/.env.production
step() { print "\n== $1"; }
expect() { local want=$1; shift; "$@"; local got=$?; if [[ $want == ok && $got == 0 || $want == fail && $got != 0 ]]; then print "   -> as expected"; else print "   -> UNEXPECTED (exit $got)"; fi; }

step "1. set up a throwaway key store (recovery code saved to $W/rc.txt)"
$C keys init | grep -E '^\s+[0-9A-Z]{4}-' | tr -d ' ' > $W/rc.txt; chmod 600 $W/rc.txt
step "2. enrol the YubiKey: Touch ID, then touch the key twice"
expect ok $C keys enroll-yubikey test-key
step "3. protect: .env under Touch ID; .env.production under Touch ID AND YubiKey"
expect ok $C protect $W/proj --file .env --apply
expect ok $C protect $W/proj --file .env.production --apply --require touch-id-and-yubikey
step "4. run dev: Touch ID only, the YubiKey should NOT blink"
expect ok $C run --project $W/proj --file .env -- /bin/sh -c 'echo "   API_KEY has ${#API_KEY} characters"'
step "5. run prod: Touch ID AND a touch"
expect ok $C run --project $W/proj --file .env.production -- /bin/sh -c 'echo "   DB_PASSWORD has ${#DB_PASSWORD} characters"'
step "6. cancel: when the key blinks, DON'T touch it (wait ~30s for the timeout)"
expect fail $C run --project $W/proj --file .env.production -- /usr/bin/true
step "7. key absent: REMOVE the YubiKey, then press return"; read -r
expect fail $C run --project $W/proj --file .env.production -- /usr/bin/true
step "8. recovery code may not launch production"
expect fail $C run --project $W/proj --file .env.production --recovery-code-file $W/rc.txt -- /usr/bin/true
step "9. downgrade with Touch ID only must fail (key still out)"
expect fail $C keys policy $W/proj --file .env.production --require touch-id
step "10. put the YubiKey back, press return; then revoke it (Touch ID)"; read -r
ID=$($C keys status | awk '/YubiKey/ {for (i=1;i<=NF;i++) if ($i=="id") print $(i+1)}')
expect ok $C keys revoke $ID
step "11. after revocation the YubiKey can't open production (only the recovery code can)"
expect fail $C run --project $W/proj --file .env.production -- /usr/bin/true
$C keys status
grep -rl "fake-dev-value-123\|fake-prod-value-456" $W/data $W/proj >/dev/null && print "\n!! plaintext found" || print "\nNo plaintext in the key store or project."
print "Throwaway folder: $W (delete it when done; the YubiKey credential was never stored on the key)"
