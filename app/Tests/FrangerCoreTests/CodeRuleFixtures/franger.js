const { exec, execFile } = require("child_process");
const serialize = require("node-serialize");

function handle(req, db, pool, jwt, crypto) {
  // ruleid: js-command-injection
  exec(`convert ${req.query.file} out.png`);
  // ok: js-command-injection
  execFile("convert", [req.query.file, "out.png"]);
  // ruleid: js-command-injection
  require("child_process").execSync("ls " + req.query.dir);
  // ok: js-command-injection
  /ab+c/.exec(text);
  // ruleid: js-eval
  eval(req.body.code);
  // ok: js-eval
  eval("2 + 2");
  // ruleid: js-sql-template
  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
  // ok: js-sql-template
  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
  // ruleid: js-sql-template
  pool.query("SELECT * FROM t WHERE name = '" + req.query.name + "'");
  // ruleid: js-tls-reject-unauthorized
  const agent = new https.Agent({ rejectUnauthorized: false });
  // ruleid: js-jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ["HS256", "none"] });
  // ok: js-jwt-none-algorithm
  jwt.verify(token, key, { algorithms: ["HS256"] });
  // ruleid: js-cors-any-origin-with-credentials
  app.use(cors({ origin: true, credentials: true }));
  // ok: js-cors-any-origin-with-credentials
  app.use(cors({ origin: "https://example.com", credentials: true }));
  // ruleid: js-unsafe-deserialization
  serialize.unserialize(req.cookies.profile);
  // ruleid: weak-cipher-js
  crypto.createCipheriv("aes-128-ecb", key, null);
  // ok: weak-cipher-js
  crypto.createCipheriv("aes-256-gcm", key, iv);
}
