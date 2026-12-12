#!/bin/zsh
# Framework/loader compatibility check for protected projects (PLAN §11, docs/m2).
#
#   scripts/compat/run-compat.sh WORKDIR
#
# Everything happens under WORKDIR (must not exist yet): a throwaway key store (FRANGER_DATA_DIR),
# synthetic projects with fake values, and a recovery code in a 0600 file, so no Touch ID prompt
# appears and nothing outside WORKDIR is touched. Docker is used only for `docker compose config`,
# which renders the file without starting containers or pulling images.
#
# For each loader it reports whether the app sees the real value (compatible) or the ciphertext.
set -uo pipefail
WORK=${1:?usage: run-compat.sh WORKDIR}
[[ -e $WORK ]] && { print -u2 "$WORK already exists; give a new folder"; exit 2 }
ROOT=${0:A:h:h:h}
CTL=$ROOT/.build/debug/frangerctl
[[ -x $CTL ]] || (cd $ROOT && swift build --product frangerctl >/dev/null) || exit 1

mkdir -p $WORK && WORK=${WORK:A}
export FRANGER_DATA_DIR=$WORK/data
$CTL keys init | grep -E '^\s+[0-9A-Z]{4}-' | tr -d ' ' > $WORK/recovery.txt
chmod 600 $WORK/recovery.txt
FAKE="fake-secret-for-compat-test"

# make PROJECT: one .env with API_KEY, protected.
make() {
  mkdir -p $WORK/$1
  print "API_KEY=$FAKE" > $WORK/$1/.env
  $CTL protect $WORK/$1 --apply --recovery-code-file $WORK/recovery.txt >/dev/null || { print -u2 "protect failed for $1"; exit 1 }
}

# check NAME EXPECT -- CMD...: CMD must print API_KEY's value on stdout. EXPECT is ok (real value) or cipher.
typeset -i failures=0
check() {
  local name=$1 expect=$2 dir=$WORK/$3; shift 4
  local out
  out=$(cd $dir && $CTL run --project $dir --recovery-code-file $WORK/recovery.txt -- "$@" 2>/dev/null)
  local got=other
  [[ $out == *$FAKE* ]] && got=ok
  [[ $out == *encrypted:* ]] && got=cipher
  local verdict=PASS
  [[ $got == $expect ]] || { verdict=FAIL; failures+=1 }
  printf "%-4s %-52s app sees: %s\n" $verdict $name ${${got/ok/real value}/cipher/ciphertext}
}

make node
print 'console.log(process.env.API_KEY)' > $WORK/node/app.js
print 'process.loadEnvFile(); console.log(process.env.API_KEY)' > $WORK/node/load.js
check "node --env-file=.env" ok node -- node --env-file=.env app.js
check "node process.loadEnvFile()" ok node -- node load.js

if ruby -e 'require "dotenv"' 2>/dev/null; then
  make ruby
  check "ruby dotenv: Dotenv.load (dotenv-rails default)" ok ruby -- ruby -e 'require "dotenv"; Dotenv.load; puts ENV["API_KEY"]'
  check "ruby dotenv: Dotenv.overload (overwrites; expected cipher)" cipher ruby -- ruby -e 'require "dotenv"; Dotenv.overload; puts ENV["API_KEY"]'
fi

if docker compose version >/dev/null 2>&1; then
  make compose
  print 'services:\n  app:\n    image: busybox\n    environment:\n      API_KEY: ${API_KEY}' > $WORK/compose/compose.yaml
  check "docker compose: environment: \${API_KEY}" ok compose -- docker compose -f compose.yaml config
  make compose-envfile
  print 'services:\n  app:\n    image: busybox\n    env_file: .env' > $WORK/compose-envfile/compose.yaml
  check "docker compose: env_file: .env (expected cipher)" cipher compose-envfile -- docker compose -f compose.yaml config
fi

print "\n$failures unexpected result(s). Workdir: $WORK"
exit $failures
