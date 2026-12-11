#!/bin/zsh
# M0 eslogger spike runner. Needs sudo, and the terminal app needs Full Disk Access
# (System Settings > Privacy & Security > Full Disk Access), or eslogger fails to start.
#
#   ./run.sh [seconds]     default 60
#
# Only synthetic files under /private/tmp/franger-sim are touched. Output goes to ./out/.
set -euo pipefail
cd "${0:A:h}"
DURATION=${1:-60}
SIM=/private/tmp/franger-sim   # ES reports resolved paths: /tmp is /private/tmp
mkdir -p out

swift build -c release >/dev/null
BIN=.build/release/es-spike

# Synthetic credential files (fake values only).
rm -rf $SIM && mkdir -p $SIM/project $SIM/.aws $SIM/.ssh
print 'API_KEY=not-a-real-key' > $SIM/project/.env
print '[default]\naws_access_key_id=AKIAFAKEFAKEFAKEFAKE' > $SIM/.aws/credentials
print 'fake key' > $SIM/.ssh/id_ed25519

sudo -v
print "Running eslogger for ${DURATION}s; simulated access starts after 5s..."

sudo /usr/bin/eslogger open exec --format json 2>out/eslogger.stderr \
  | $BIN --watch $SIM --duration $DURATION >out/matches.jsonl 2>out/stats.txt &
PIPE_PID=$!

# Sample eslogger's own CPU and memory.
(
  sleep 2
  print "time pid %cpu rss_kb" > out/eslogger-usage.txt
  while kill -0 $PIPE_PID 2>/dev/null; do
    for p in $(pgrep -x eslogger); do
      print "$(date +%T) $p $(ps -o %cpu=,rss= -p $p)" >> out/eslogger-usage.txt
    done
    sleep 2
  done
) &

sleep 5
print "simulating credential access..."
/bin/cat $SIM/project/.env >/dev/null
/usr/bin/head -1 $SIM/.aws/credentials >/dev/null
/bin/cp $SIM/.ssh/id_ed25519 $SIM/.ssh/copy >/dev/null
/usr/bin/python3 -c "open('$SIM/project/.env').read()" 2>/dev/null || true
print "load burst: reading ~20k system files..."
/usr/bin/find /usr/share /System/Library/Frameworks -type f 2>/dev/null | head -20000 | /usr/bin/xargs /bin/cat >/dev/null 2>&1 || true
print "waiting for run to finish..."
wait $PIPE_PID || true
sudo pkill -x eslogger 2>/dev/null || true

print "\n== stats ==";        command cat out/stats.txt | tail -12
print "\n== matches ==";      command cat out/matches.jsonl
print "\n== eslogger usage =="; command cat out/eslogger-usage.txt | tail -8
print "\n== eslogger stderr =="; command cat out/eslogger.stderr | tail -5
