#!/bin/zsh
# M4 live check: run the real monitor against Apple's eslogger and simulate credential access on FAKE files.
# For you to run (needs sudo, and the terminal app needs Full Disk Access):
#
#   app/scripts/monitor/live-check.sh [seconds]     default 45
#
# Touches only /private/tmp/franger-sim (synthetic files, fake values) and keeps the monitor's database
# there too (FRANGER_DATA_DIR), so your real Franger data is never used. The simulated "home" folder gets
# the same rules as your real home via --sim-home. Real accesses elsewhere on the Mac are also reported
# (your real ~/.ssh etc.), but only to the throwaway database; nothing leaves the Mac.
set -euo pipefail
cd "${0:A:h}/../.."
DURATION=${1:-45}
SIM=/private/tmp/franger-sim-m4
OUT=$SIM/out
export FRANGER_DATA_DIR=$SIM/data

swift build -c release --product frangerctl >/dev/null
CTL=$(swift build -c release --show-bin-path)/frangerctl

[[ -d $SIM ]] && /bin/rm -rf $SIM   # -f: the last run left a root-owned pid file
mkdir -p $SIM/home/.ssh $SIM/home/.aws $SIM/project $SIM/bin $SIM/copies $OUT
print 'fake key, not real' > $SIM/home/.ssh/id_ed25519
print '[default]\naws_access_key_id=AKIAFAKEFAKEFAKEFAKE' > $SIM/home/.aws/credentials
print 'API_KEY=not-a-real-key' > $SIM/project/.env
print 'DOTENV_PRIVATE_KEY=not-a-real-key' > $SIM/project/.env.keys
# An ad-hoc signed program (no developer team), like most freshly built or downloaded tools.
print '#include <stdio.h>\nint main(int c, char **v) { for (int i = 1; i < c; i++) { FILE *f = fopen(v[i], "r"); if (f) fclose(f); } return 0; }' > $SIM/bin/reader.c
cc -o $SIM/bin/reader $SIM/bin/reader.c

sudo -v
print "Monitoring for ${DURATION}s; simulated access starts after 5s..."
# eslogger runs as root via sudo; frangerctl runs as you. The pid file lets us stop only this eslogger.
sudo /bin/sh -c "echo \$\$ > $OUT/eslogger.pid; exec /usr/bin/eslogger open exec create rename unlink clone copyfile --format json" 2>$OUT/eslogger.stderr \
  | $CTL monitor --stdin --sim-home $SIM/home --learning-hours 0 --duration $DURATION >$OUT/monitor.out 2>$OUT/monitor.err &
PIPE=$!

(
  sleep 3
  print "time command %cpu rss_kb" > $OUT/usage.txt
  while kill -0 $PIPE 2>/dev/null; do
    for p in $(pgrep -x eslogger) $(pgrep -x frangerctl); do
      print "$(date +%T) $(ps -o comm=,%cpu=,rss= -p $p 2>/dev/null)" >> $OUT/usage.txt
    done
    sleep 2
  done
) &

sleep 5
print "simulating..."
/bin/cat $SIM/project/.env >/dev/null                          # plain .env read by Apple's cat
/usr/bin/head -1 $SIM/home/.aws/credentials >/dev/null         # cloud credentials
$SIM/bin/reader $SIM/home/.ssh/id_ed25519 $SIM/home/.aws/credentials  # unsigned program, two kinds: incidents
/bin/cp $SIM/home/.ssh/id_ed25519 $SIM/copies/key              # copy: open + create, no clone event (M4 run)
/usr/bin/ditto $SIM/home/.aws/credentials $SIM/copies/aws      # copy: clone event (M4 run)
/bin/mv $SIM/project/.env.keys $SIM/copies/keys.moved          # rename
/usr/bin/python3 -c "open('$SIM/home/.ssh/id_ed25519').read(); open('$SIM/home/.aws/credentials').read()" 2>/dev/null || true
print "waiting for the run to finish..."
wait $PIPE || true
[[ -f $OUT/eslogger.pid ]] && sudo kill "$(command cat $OUT/eslogger.pid)" 2>/dev/null || true

print "\n== monitor output (unexpected accesses and incidents) =="; command cat $OUT/monitor.out | grep -F "$SIM" || true
print "\n== monitor summary ==";  command cat $OUT/monitor.err | tail -4
print "\n== eslogger stderr ==";  command cat $OUT/eslogger.stderr | tail -5
print "\n== resource use (peak) =="
awk 'NR>1 { k=$2; if ($3>cpu[k]) cpu[k]=$3; if ($4>rss[k]) rss[k]=$4 } END { for (k in cpu) printf "%-12s peak %5.1f%% CPU  %6.1f MB\n", k, cpu[k], rss[k]/1024 }' $OUT/usage.txt

print "\n== checks =="
check() { if grep -qF -- "$2" $OUT/monitor.out; then print "PASS  $1"; else print "FAIL  $1"; fi }
check "cat read of .env seen"                  "[dotenv] ${SIM#/private}/project/.env"
check "head read of aws credentials seen"      "com.apple.head"
check "unsigned reader flagged"                "Unsigned program opened SSH key"
check "one program, two kinds of credentials"  "One program opened 2 kinds of credentials"
check "cp copy of ssh key flagged"             "SSH key possibly copied by com.apple.cp"
check "mv of .env.keys flagged"                ".env.keys file moved by com.apple.mv"
check "ditto clone of aws credentials flagged" "Cloud credentials copied by com.apple.ditto"
grep -q "not-a-real-key" $SIM/data/monitor.sqlite* && print "FAIL  file contents found in the database" || print "PASS  no file contents in the database"
print "\nDetails: FRANGER_DATA_DIR=$SIM/data $CTL monitor status"
print "Please paste everything from '== monitor summary ==' down."
