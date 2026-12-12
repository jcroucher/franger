#!/bin/zsh
# A safe place to try Franger: fake projects with fake secrets, and a throwaway data folder for the app and CLI.
#
#   app/scripts/playground.sh            build the app, set up /private/tmp/franger-play (if missing) and open it
#   app/scripts/playground.sh --reset    start again from a fresh playground
#
# The app and frangerctl keep everything in $PLAY/data (FRANGER_DATA_DIR): the key store, history, monitor
# database and the list of project folders. Your real Franger data and preferences are never read or written.
# Secrets are random on every setup and fake: they look like tokens so the scanner finds them, nothing more.
set -euo pipefail
cd "${0:A:h}/.."
PLAY=/private/tmp/franger-play
APP=$PWD/build/Franger.app

if [[ ${1:-} == --reset && -d $PLAY ]]; then
  pkill -f "$APP/Contents/MacOS/Franger" 2>/dev/null || true
  /bin/rm -rf $PLAY
fi

print "Building Franger.app..."
scripts/build-app.sh >/dev/null 2>&1 || scripts/build-app.sh

rand() { LC_ALL=C tr -dc "${2:-A-Za-z0-9}" </dev/urandom | head -c $1 }

if [[ ! -d $PLAY ]]; then
  print "Setting up $PLAY..."
  P=$PLAY/projects
  mkdir -p $PLAY/data $P/shop-api/src $P/billing-worker/config $P/notes-site

  # Node API: a .env, a production .env, an example file, and a token pasted into source.
  print '{ "name": "shop-api", "version": "1.0.0" }' > $P/shop-api/package.json
  print "node_modules/\n.env\n.env.production" > $P/shop-api/.gitignore
  cat > $P/shop-api/.env <<EOF
PORT=3000
DATABASE_URL=postgres://shop:$(rand 20)@localhost:5432/shop
STRIPE_SECRET_KEY=sk_test_$(rand 32)
SESSION_SECRET=$(rand 48)
EOF
  cat > $P/shop-api/.env.production <<EOF
DATABASE_URL=postgres://shop:$(rand 24)@db.internal:5432/shop
GITHUB_TOKEN=ghp_$(rand 36)
SENTRY_DSN=https://$(rand 32 a-f0-9)@o0.ingest.example.invalid/1
EOF
  print "PORT=3000\nDATABASE_URL=\nSTRIPE_SECRET_KEY=\nSESSION_SECRET=" > $P/shop-api/.env.example
  print "// TODO move to env\nexport const slackToken = \"xoxb-$(rand 12 0-9)-$(rand 13 0-9)-$(rand 24)\";" > $P/shop-api/src/notify.js

  # Ruby worker: AWS-style keys, and no .gitignore at all.
  print "source 'https://rubygems.org'\ngem 'sidekiq'" > $P/billing-worker/Gemfile
  cat > $P/billing-worker/.env <<EOF
AWS_ACCESS_KEY_ID=AKIA$(rand 16 A-Z2-7)
AWS_SECRET_ACCESS_KEY=$(rand 40)
REDIS_URL=redis://localhost:6379/0
EOF
  print "production:\n  api_key: \"$(rand 40 a-f0-9)\"" > $P/billing-worker/config/secrets.yml

  # PHP site: clean, only an example file.
  print '{ "name": "example/notes-site" }' > $P/notes-site/composer.json
  print "APP_KEY=\nDB_PASSWORD=" > $P/notes-site/.env.example

  # The app reads its project folders from here in sandbox mode.
  print "[\"$P\"]" > $PLAY/data/project-roots.json
  chmod -R go-rwx $PLAY
fi

# Close a playground window that is already open, so the new build is the one you see.
pkill -f "$APP/Contents/MacOS/Franger" 2>/dev/null && sleep 1 || true
open -n --env FRANGER_DATA_DIR=$PLAY/data $APP

cat <<EOF

Franger is open on the playground (the window subtitle says "Sandbox"). Fake projects: $PLAY/projects

For the CLI, paste this into your shell first so it uses the same sandbox:
  alias fctl='FRANGER_DATA_DIR=$PLAY/data $APP/Contents/MacOS/frangerctl'

Things to try:
  fctl keys init                                         # Touch ID key + recovery code (save it somewhere for the session)
  fctl protect $PLAY/projects/shop-api                   # preview: what would be encrypted
  fctl protect $PLAY/projects/shop-api --apply           # encrypt .env and .env.production (Touch ID)
  fctl run --project $PLAY/projects/shop-api -- env | grep -c STRIPE   # decrypted only for that process
  fctl keys enroll-yubikey my-key                        # optional: then set a policy
  fctl keys policy $PLAY/projects/shop-api --require touch-id-and-yubikey --file .env.production
  # Then press ⌘R in the app: Projects, Secrets, History and Authentication update.

Live monitor (needs a terminal with Full Disk Access; shows in the app's Live Monitor page):
  sudo /usr/bin/eslogger open exec create rename unlink clone copyfile --format json \\
    | FRANGER_DATA_DIR=$PLAY/data $APP/Contents/MacOS/frangerctl monitor --stdin --watch $PLAY/projects
  # in another terminal: cat $PLAY/projects/billing-worker/.env

Start again with: app/scripts/playground.sh --reset
EOF
