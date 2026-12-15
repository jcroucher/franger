// Generated from Franger's rule source and checked with `opengrep scan --test` against
// Tests/FrangerCoreTests/CodeRuleFixtures (see CodePatternScanTests). Edit both together.
// swiftlint:disable all

extension CodePatternScan {
    /// Franger's own Opengrep rules: high-signal injection, deserialisation, TLS, CSRF, crypto and debug-mode
    /// patterns for Ruby/Rails, Python, JavaScript/TypeScript, PHP and Go. Compiled in, so a project can't change them.
    static let rules = #"""
rules:
  # ---------------- Ruby / Rails ----------------
  - id: ruby-command-injection
    languages: [ruby]
    severity: ERROR
    message: Builds a shell command from interpolated text; anything in it that came from a user runs as a command.
    metadata: {category: command-injection, cwe: "CWE-78"}
    pattern-either:
      - pattern: system("...#{...}...", ...)
      - pattern: exec("...#{...}...", ...)
      - pattern: spawn("...#{...}...", ...)
      - pattern: IO.popen("...#{...}...", ...)
      - pattern: Open3.$F("...#{...}...", ...)
      - pattern: Kernel.$F("...#{...}...", ...)
      - pattern: '`...#{...}...`'
  - id: ruby-kernel-open-params
    languages: [ruby]
    severity: ERROR
    message: Kernel#open with request data runs a command when the value starts with "|", and fetches any URL.
    metadata: {category: command-injection, cwe: "CWE-78"}
    pattern-either:
      - pattern: open(params[...], ...)
      - pattern: Kernel.open(params[...], ...)
      - pattern: URI.open(params[...], ...)
  - id: ruby-dynamic-dispatch-params
    languages: [ruby]
    severity: ERROR
    message: Lets the request choose which method or class runs.
    metadata: {category: code-injection, cwe: "CWE-94"}
    pattern-either:
      - pattern: $X.send(params[...], ...)
      - pattern: $X.public_send(params[...], ...)
      - pattern: params[...].constantize
      - pattern: params[...].safe_constantize
      - pattern: eval(params[...])
      - pattern: $X.instance_eval(params[...])
      - pattern: $X.class_eval(params[...])
  - id: ruby-eval
    languages: [ruby]
    severity: WARNING
    message: eval of a computed string runs whatever ends up in it.
    metadata: {category: code-injection, cwe: "CWE-95"}
    patterns:
      - pattern: eval($X, ...)
      - pattern-not: eval("...", ...)
  - id: ruby-unsafe-deserialization
    languages: [ruby]
    severity: WARNING
    message: Marshal.load and YAML.unsafe_load can run code when given data an attacker shaped.
    metadata: {category: deserialization, cwe: "CWE-502"}
    pattern-either:
      - pattern: Marshal.load(...)
      - pattern: Marshal.restore(...)
      - pattern: YAML.unsafe_load(...)
      - pattern: Psych.unsafe_load(...)
      - pattern: 'YAML.load(..., permitted_classes: [..., Object, ...], ...)'
  - id: rails-sql-interpolation
    languages: [ruby]
    severity: ERROR
    message: SQL built with string interpolation; use placeholders (where("name = ?", name)) instead.
    metadata: {category: sql-injection, cwe: "CWE-89"}
    pattern-either:
      - pattern: $M.where("...#{...}...", ...)
      - pattern: $M.find_by_sql("...#{...}...", ...)
      - pattern: $M.order("...#{...}...")
      - pattern: $M.reorder("...#{...}...")
      - pattern: $M.joins("...#{...}...")
      - pattern: $M.group("...#{...}...")
      - pattern: $M.having("...#{...}...")
      - pattern: $M.select("...#{...}...")
      - pattern: $M.pluck("...#{...}...")
      - pattern: $M.exists?("...#{...}...")
      - pattern: $C.execute("...#{...}...", ...)
      - pattern: $C.exec_query("...#{...}...", ...)
      - pattern: $C.select_all("...#{...}...", ...)
      - pattern: $M.order(params[...])
      - pattern: $M.where(params[...])
  - id: rails-xss
    languages: [ruby]
    severity: ERROR
    message: Marks request data as safe HTML, so a script in it runs in the page.
    metadata: {category: xss, cwe: "CWE-79"}
    pattern-either:
      - pattern: params[...].html_safe
      - pattern: raw(params[...])
      - pattern: '"...#{params[...]}...".html_safe'
  - id: rails-render-params
    languages: [ruby]
    severity: ERROR
    message: Lets the request choose what to render (any template or file, or inline code).
    metadata: {category: code-injection, cwe: "CWE-94"}
    pattern-either:
      - pattern: render(params[...], ...)
      - pattern: 'render(..., inline: $X, ...)'
      - pattern: 'render(..., file: params[...], ...)'
  - id: rails-open-redirect
    languages: [ruby]
    severity: WARNING
    message: Redirects to an address taken from the request, which phishing links use.
    metadata: {category: open-redirect, cwe: "CWE-601"}
    pattern-either:
      - pattern: redirect_to(params[...], ...)
      - pattern: 'redirect_to(..., allow_other_host: true, ...)'
  - id: rails-permit-all
    languages: [ruby]
    severity: WARNING
    message: params.permit! lets a request set any attribute, such as admin or owner.
    metadata: {category: mass-assignment, cwe: "CWE-915"}
    pattern: $P.permit!
  - id: rails-csrf-disabled
    languages: [ruby]
    severity: WARNING
    message: Turns off Rails' CSRF protection for this controller.
    metadata: {category: csrf, cwe: "CWE-352"}
    pattern-either:
      - pattern: skip_before_action :verify_authenticity_token, ...
      - pattern: skip_forgery_protection
      - pattern: 'protect_from_forgery(..., with: :null_session, ...)'
  - id: ruby-tls-verify-none
    languages: [ruby]
    severity: WARNING
    message: Turns off TLS certificate checks, so anyone on the network can read and change the traffic.
    metadata: {category: tls, cwe: "CWE-295"}
    pattern: OpenSSL::SSL::VERIFY_NONE

  # ---------------- Python ----------------
  - id: python-shell-true
    languages: [python]
    severity: ERROR
    message: Runs a computed command through the shell; pass a list of arguments without shell=True.
    metadata: {category: command-injection, cwe: "CWE-78"}
    patterns:
      - pattern: subprocess.$F($CMD, ..., shell=True, ...)
      - pattern-not: subprocess.$F("...", ..., shell=True, ...)
  - id: python-os-system
    languages: [python]
    severity: ERROR
    message: Runs a computed command through the shell.
    metadata: {category: command-injection, cwe: "CWE-78"}
    patterns:
      - pattern-either:
          - pattern: os.system($X)
          - pattern: os.popen($X, ...)
      - pattern-not: os.system("...")
      - pattern-not: os.popen("...", ...)
  - id: python-eval
    languages: [python]
    severity: WARNING
    message: eval or exec of a computed string runs whatever ends up in it.
    metadata: {category: code-injection, cwe: "CWE-95"}
    patterns:
      - pattern-either:
          - pattern: eval($X, ...)
          - pattern: exec($X, ...)
      - pattern-not: eval("...", ...)
      - pattern-not: exec("...", ...)
  - id: python-unsafe-deserialization
    languages: [python]
    severity: WARNING
    message: pickle and yaml.load without SafeLoader can run code when given data an attacker shaped.
    metadata: {category: deserialization, cwe: "CWE-502"}
    pattern-either:
      - pattern: pickle.loads(...)
      - pattern: pickle.load(...)
      - pattern: cPickle.loads(...)
      - pattern: dill.loads(...)
      - pattern: yaml.unsafe_load(...)
      - patterns:
          - pattern: yaml.load(...)
          - pattern-not: yaml.load(..., Loader=yaml.SafeLoader, ...)
          - pattern-not: yaml.load(..., Loader=yaml.CSafeLoader, ...)
          - pattern-not: yaml.load(..., Loader=SafeLoader, ...)
          - pattern-not: yaml.load(..., Loader=CSafeLoader, ...)
  - id: python-sql-formatting
    languages: [python]
    severity: ERROR
    message: SQL built with string formatting; pass values as query parameters instead.
    metadata: {category: sql-injection, cwe: "CWE-89"}
    pattern-either:
      - pattern: $C.execute(f"...", ...)
      - pattern: $C.execute("..." % $X, ...)
      - pattern: $C.execute("..." + $X, ...)
      - pattern: $C.execute("...".format(...), ...)
      - pattern: $C.executemany(f"...", ...)
  - id: python-tls-verify-false
    languages: [python]
    severity: WARNING
    message: Turns off TLS certificate checks.
    metadata: {category: tls, cwe: "CWE-295"}
    pattern-either:
      - pattern: requests.$F(..., verify=False, ...)
      - pattern: httpx.$F(..., verify=False, ...)
      - pattern: ssl._create_unverified_context(...)
  - id: python-debug-on
    languages: [python]
    severity: WARNING
    message: Debug mode shows stack traces and, in Flask and Werkzeug, an interactive console that runs code.
    metadata: {category: misconfiguration, cwe: "CWE-489"}
    pattern-either:
      - pattern: $APP.run(..., debug=True, ...)
      - patterns:
          - pattern: DEBUG = True
          - pattern-inside: |
              ALLOWED_HOSTS = ...
              ...

  # ---------------- JavaScript / TypeScript ----------------
  - id: js-command-injection
    languages: [javascript, typescript]
    severity: ERROR
    message: Builds a shell command from computed text; use execFile or spawn with an argument list.
    metadata: {category: command-injection, cwe: "CWE-78"}
    pattern-either:
      - pattern: exec(`...${...}...`, ...)
      - pattern: execSync(`...${...}...`, ...)
      - pattern: $CP.exec(`...${...}...`, ...)
      - pattern: $CP.execSync(`...${...}...`, ...)
      - pattern: exec("..." + $X, ...)
      - pattern: exec("..." + $X + $Y, ...)
      - pattern: execSync("..." + $X, ...)
      - pattern: execSync("..." + $X + $Y, ...)
      - pattern: $CP.exec("..." + $X, ...)
      - pattern: $CP.execSync("..." + $X, ...)
  - id: js-eval
    languages: [javascript, typescript]
    severity: WARNING
    message: eval or new Function of a computed string runs whatever ends up in it.
    metadata: {category: code-injection, cwe: "CWE-95"}
    patterns:
      - pattern-either:
          - pattern: eval($X)
          - pattern: new Function(..., $X)
      - pattern-not: eval("...")
      - pattern-not: new Function(..., "...")
  - id: js-sql-template
    languages: [javascript, typescript]
    severity: ERROR
    message: SQL built from a template string or concatenation; pass values as query parameters instead.
    metadata: {category: sql-injection, cwe: "CWE-89"}
    patterns:
      - pattern-either:
          - pattern: $DB.query(`...${...}...`, ...)
          - pattern: $DB.query("..." + $X, ...)
          - pattern: $DB.query("..." + $X + $Y, ...)
          - pattern: $DB.raw(`...${...}...`, ...)
          - pattern: $DB.$queryRawUnsafe(...)
          - pattern: $DB.$executeRawUnsafe(...)
      - metavariable-regex:
          metavariable: $DB
          regex: (?i).*(db|pool|conn|client|knex|sequelize|prisma|connection|sql|database|pg|mysql).*
  - id: js-tls-reject-unauthorized
    languages: [javascript, typescript]
    severity: WARNING
    message: Turns off TLS certificate checks.
    metadata: {category: tls, cwe: "CWE-295"}
    pattern-either:
      - pattern: '{..., rejectUnauthorized: false, ...}'
      - pattern: process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"
  - id: js-jwt-none-algorithm
    languages: [javascript, typescript]
    severity: ERROR
    message: Accepts unsigned JWTs ("none"), so anyone can write their own token.
    metadata: {category: authentication, cwe: "CWE-347"}
    pattern: '$JWT.verify($T, $K, {..., algorithms: [..., "none", ...], ...}, ...)'
  - id: js-cors-any-origin-with-credentials
    languages: [javascript, typescript]
    severity: WARNING
    message: Reflects any origin and allows credentials, so any website can make logged-in requests and read the answers.
    metadata: {category: cors, cwe: "CWE-942"}
    pattern: 'cors({..., origin: true, ..., credentials: true, ...})'
  - id: js-unsafe-deserialization
    languages: [javascript, typescript]
    severity: ERROR
    message: node-serialize's unserialize runs functions embedded in the data.
    metadata: {category: deserialization, cwe: "CWE-502"}
    pattern-either:
      - pattern: require("node-serialize").unserialize(...)
      - patterns:
          - pattern-inside: |
              $S = require("node-serialize");
              ...
          - pattern: $S.unserialize(...)

  # ---------------- PHP ----------------
  - id: php-command-injection
    languages: [php]
    severity: ERROR
    message: Puts request data into a shell command.
    metadata: {category: command-injection, cwe: "CWE-78"}
    patterns:
      - pattern-either:
          - pattern: $F(..., <... $_GET ...>, ...)
          - pattern: $F(..., <... $_POST ...>, ...)
          - pattern: $F(..., <... $_REQUEST ...>, ...)
          - pattern: $F(..., <... $_COOKIE ...>, ...)
      - metavariable-regex:
          metavariable: $F
          regex: ^(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)$
  - id: php-code-injection
    languages: [php]
    severity: ERROR
    message: Runs or includes code chosen by the request.
    metadata: {category: code-injection, cwe: "CWE-94"}
    pattern-either:
      - pattern: eval(<... $_GET ...>)
      - pattern: eval(<... $_POST ...>)
      - pattern: eval(<... $_REQUEST ...>)
      - pattern: include(<... $_GET ...>)
      - pattern: include_once(<... $_GET ...>)
      - pattern: require(<... $_GET ...>)
      - pattern: require_once(<... $_GET ...>)
      - pattern: include(<... $_REQUEST ...>)
      - pattern: require_once(<... $_REQUEST ...>)
  - id: php-unserialize-request
    languages: [php]
    severity: ERROR
    message: unserialize of request data can build objects whose methods run code.
    metadata: {category: deserialization, cwe: "CWE-502"}
    pattern-either:
      - pattern: unserialize(<... $_GET ...>, ...)
      - pattern: unserialize(<... $_POST ...>, ...)
      - pattern: unserialize(<... $_REQUEST ...>, ...)
      - pattern: unserialize(<... $_COOKIE ...>, ...)
  - id: php-sql-request
    languages: [php]
    severity: ERROR
    message: Puts request data straight into SQL; use prepared statements ($wpdb->prepare, PDO placeholders).
    metadata: {category: sql-injection, cwe: "CWE-89"}
    patterns:
      - pattern-either:
          - pattern: $F(..., <... $_GET ...>, ...)
          - pattern: $F(..., <... $_POST ...>, ...)
          - pattern: $F(..., <... $_REQUEST ...>, ...)
          - pattern: $DB->$F(..., <... $_GET ...>, ...)
          - pattern: $DB->$F(..., <... $_POST ...>, ...)
          - pattern: $DB->$F(..., <... $_REQUEST ...>, ...)
      - metavariable-regex:
          metavariable: $F
          regex: ^(mysqli_query|mysql_query|pg_query|query|get_results|get_row|get_var|get_col|exec)$
  - id: php-tls-verify-off
    languages: [php]
    severity: WARNING
    message: Turns off TLS certificate checks.
    metadata: {category: tls, cwe: "CWE-295"}
    pattern-either:
      - pattern: curl_setopt($C, CURLOPT_SSL_VERIFYPEER, false)
      - pattern: curl_setopt($C, CURLOPT_SSL_VERIFYPEER, 0)
      - pattern: curl_setopt($C, CURLOPT_SSL_VERIFYHOST, 0)
      - pattern: curl_setopt($C, CURLOPT_SSL_VERIFYHOST, false)

  # ---------------- Go ----------------
  - id: go-tls-insecure-skip-verify
    languages: [go]
    severity: WARNING
    message: Turns off TLS certificate checks.
    metadata: {category: tls, cwe: "CWE-295"}
    pattern: 'tls.Config{..., InsecureSkipVerify: true, ...}'
  - id: go-sql-sprintf
    languages: [go]
    severity: ERROR
    message: SQL built with fmt.Sprintf or concatenation; pass values as query arguments instead.
    metadata: {category: sql-injection, cwe: "CWE-89"}
    patterns:
      - pattern-either:
          - pattern: $DB.$M(fmt.Sprintf(...), ...)
          - pattern: $DB.$M($CTX, fmt.Sprintf(...), ...)
          - pattern: $DB.$M("..." + $X, ...)
          - pattern: $DB.$M($CTX, "..." + $X, ...)
      - metavariable-regex: {metavariable: $M, regex: ^(Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext)$}
  - id: go-shell-command
    languages: [go]
    severity: WARNING
    message: Runs a computed command through a shell.
    metadata: {category: command-injection, cwe: "CWE-78"}
    patterns:
      - pattern-either:
          - pattern: exec.Command("sh", "-c", $X)
          - pattern: exec.Command("bash", "-c", $X)
          - pattern: exec.CommandContext($CTX, "sh", "-c", $X)
          - pattern: exec.CommandContext($CTX, "bash", "-c", $X)
      - pattern-not: exec.Command($S, "-c", "...")
      - pattern-not: exec.CommandContext($CTX, $S, "-c", "...")

  # ---------------- Weak crypto (any language) ----------------
  - id: weak-cipher-python
    languages: [python]
    severity: WARNING
    message: ECB mode, DES and RC4 don't protect data; use AES-GCM or ChaCha20-Poly1305.
    metadata: {category: crypto, cwe: "CWE-327"}
    pattern-either:
      - pattern: $AES.new($K, $AES.MODE_ECB, ...)
      - pattern: DES.new(...)
      - pattern: ARC4.new(...)
  - id: weak-cipher-js
    languages: [javascript, typescript]
    severity: WARNING
    message: ECB mode, DES and RC4 don't protect data, and createCipher derives a weak key; use AES-GCM with createCipheriv.
    metadata: {category: crypto, cwe: "CWE-327"}
    pattern-either:
      - pattern: crypto.createCipher(...)
      - patterns:
          - pattern: $C.createCipheriv("$ALG", ...)
          - metavariable-regex: {metavariable: $ALG, regex: '(?i).*(ecb|des|rc4|rc2|bf-|blowfish).*'}
  - id: weak-cipher-ruby
    languages: [ruby]
    severity: WARNING
    message: ECB mode, DES and RC4 don't protect data; use AES-GCM.
    metadata: {category: crypto, cwe: "CWE-327"}
    patterns:
      - pattern: OpenSSL::Cipher.new("$ALG")
      - metavariable-regex: {metavariable: $ALG, regex: '(?i).*(ecb|des|rc4|rc2|bf-|blowfish).*'}
  - id: weak-cipher-go
    languages: [go]
    severity: WARNING
    message: DES and RC4 don't protect data; use AES-GCM or ChaCha20-Poly1305.
    metadata: {category: crypto, cwe: "CWE-327"}
    pattern-either:
      - pattern: des.NewCipher(...)
      - pattern: des.NewTripleDESCipher(...)
      - pattern: rc4.NewCipher(...)
"""#
}
