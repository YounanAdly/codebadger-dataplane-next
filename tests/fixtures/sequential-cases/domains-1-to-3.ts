// tests/fixtures/sequential-cases/domains-1-to-3.ts
import type { RuleSequentialTestSpec } from "./types.ts";

// Synthetic credential fragments assembled at runtime so no live/literal secrets appear in source.
const FAKE_PEM = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
const FAKE_AWS = ["AKIA", "Z7Q9M2P4X8N6L3K5"].join("");
const FAKE_AWS_EX = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const FAKE_GH = ["ghp_", "9xK2mP4qR7sT0vW3yZ6aB8cD1eF4gH7j"].join("");
const FAKE_STRIPE = ["sk_", "live_", "51N9xK2mP4qR7sT0vW3yZ6aB"].join("");
const FAKE_NPM = ["npm_", "9xK2mP4qR7sT0vW3yZ6aB8cD1eF4gH7jK9mN"].join("");
const FAKE_AZ_KEY = ["AccountKey", "=", "R9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2hI5jK8lM="].join("");
const FAKE_AZURITE = ["AccountKey", "=", "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="].join("");
const FAKE_BEARER = ["Bearer ", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.K9mP4qR7sT0vW3yZ6aB8"].join("");
const FAKE_DB_PASS = ["P@ss", "W0rd_Prod99"].join("");

export const DOMAINS_1_TO_3_SPECS: RuleSequentialTestSpec[] = [
  // ── DOMAIN 1: SECRETS (15 rules) ─────────────────────────────────────────
  {
    ruleId: "sec-secret-private-key",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded PEM private key",
    positives: [
      { label: "RSA private key in TS", file: "src/tls.ts", content: `const key = "${FAKE_PEM}";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Private key loaded from env", file: "src/tls.ts", content: `const key = process.env.TLS_PRIVATE_KEY;` },
    ],
    edges: [
      { label: "PEM key inside comment still caught", file: "src/tls.ts", content: `// ${FAKE_PEM}`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-secret-aws-access-key",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded AWS Access Key ID",
    positives: [
      { label: "AKIA key literal", file: "src/aws.ts", content: `const awsKey = "${FAKE_AWS}";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Env lookup", file: "src/aws.ts", content: `const awsKey = process.env.AWS_ACCESS_KEY_ID;` },
    ],
    edges: [
      { label: "AWS documented EXAMPLE key ignored", file: "src/aws.ts", content: `const docKey = "${FAKE_AWS_EX}";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-github-token",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded GitHub PAT/OAuth token",
    positives: [
      { label: "ghp_ token literal", file: "src/gh.ts", content: `const gh = "${FAKE_GH}";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Token from env", file: "src/gh.ts", content: `const gh = process.env.GITHUB_TOKEN;` },
    ],
    edges: [
      { label: "Placeholder token ignored", file: "src/gh.ts", content: `const gh = "ghp_exampleplaceholdervalue123456";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-provider-api-key",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded live third-party API key",
    positives: [
      { label: "Stripe live secret key", file: "src/billing.ts", content: `const stripeKey = "${FAKE_STRIPE}";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Stripe key from env", file: "src/billing.ts", content: `const stripeKey = process.env.STRIPE_SECRET_KEY;` },
    ],
    edges: [
      { label: "Test fixture file skipped", file: "tests/billing.test.ts", content: `const stripeKey = "${FAKE_STRIPE}";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-registry-messaging-token",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded npm/PyPI/GitLab/HF/Mailgun token",
    positives: [
      { label: "npm_ token literal", file: "src/publish.ts", content: `const tok = "${FAKE_NPM}";`, expectedLine: 1 },
      { label: "Twilio API Key SID in credential context", file: "src/sms.py", content: `TWILIO_API_KEY = "SK" + "0123456789abcdef0123456789abcdef"\nTWILIO_SID = "${["SK", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"].join("")}"`, expectedLine: 2 },
    ],
    negatives: [
      { label: "npm token from env", file: "src/publish.ts", content: `const tok = process.env.NPM_TOKEN;` },
      { label: "Twilio key from os.environ", file: "src/sms.py", content: `TWILIO_SID = os.environ["TWILIO_API_KEY"]` },
    ],
    edges: [
      { label: "Placeholder npm token ignored", file: "src/publish.ts", content: `const tok = "npm_exampleplaceholder12345678901234567890";`, expectHit: false },
      { label: "GitLab glpat- token caught", file: "src/ci.rb", content: `TOKEN = "${["glpat-", "9xK2mP4qR7sT0vW3yZ6aB"].join("")}"`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-secret-azure-connection-string",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded Azure AccountKey/SharedAccessKey",
    positives: [
      { label: "Azure storage AccountKey", file: "src/storage.ts", content: `const conn = "DefaultEndpointsProtocol=https;AccountName=prod;${FAKE_AZ_KEY}";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Managed identity credential", file: "src/storage.ts", content: `const cred = new DefaultAzureCredential();` },
    ],
    edges: [
      { label: "Azurite well-known local emulator key ignored", file: "src/storage.ts", content: `const conn = "AccountName=devstoreaccount1;${FAKE_AZURITE}";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-gcp-service-account",
    domain: "secrets",
    kind: "code",
    vulnerability: "Committed GCP service_account JSON",
    positives: [
      { label: "GCP service account JSON", file: "config/gcp-key.json", content: `{\n  "type": "service_account",\n  "private_key_id": "abc1234567890"\n}`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Regular app config JSON", file: "config/app.json", content: `{\n  "type": "web_app",\n  "name": "portal"\n}` },
    ],
    edges: [
      { label: "type service_account without key fields", file: "config/schema.json", content: `{\n  "type": "service_account",\n  "description": "schema"\n}`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-db-connection-uri",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded DB URI with credentials",
    positives: [
      { label: "Remote Postgres URI", file: "src/db.ts", content: `const dbUrl = "postgresql://admin:${FAKE_DB_PASS}@prod-db.internal:5432/app";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "DB URL from env", file: "src/db.ts", content: `const dbUrl = process.env.DATABASE_URL;` },
    ],
    edges: [
      { label: "Localhost dev DB URI ignored", file: "src/db.ts", content: `const dbUrl = "postgresql://postgres:${FAKE_DB_PASS}@localhost:5432/dev";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-basic-auth-header-or-url",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded Authorization header / credentialed URL",
    positives: [
      { label: "Hardcoded Bearer header", file: "src/client.ts", content: `const headers = { Authorization: "${FAKE_BEARER}" };`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Dynamic Bearer from env", file: "src/client.ts", content: "const headers = { Authorization: `Bearer ${process.env.API_TOKEN}` };" },
    ],
    edges: [
      { label: "Credentialed remote URL also caught", file: "src/client.ts", content: `const url = "https://svc:${FAKE_DB_PASS}@api.partner.io/v1";`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-secret-hardcoded-credential",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded secret/password variable assignment",
    positives: [
      { label: "Hardcoded webhookSecret", file: "src/hooks.ts", content: `const webhook_secret = "whsec_r9K2mP4qR7sT0vW3yZ6";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Env variable assignment", file: "src/hooks.ts", content: `const webhook_secret = process.env.WEBHOOK_SECRET ?? "";` },
    ],
    edges: [
      { label: "Placeholder literal ignored", file: "src/hooks.ts", content: `const webhook_secret = "your-placeholder-secret";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-jwt-hardcoded-key",
    domain: "secrets",
    kind: "code",
    vulnerability: "Hardcoded JWT signing secret",
    positives: [
      { label: "jwt.sign with string literal (TS)", file: "src/auth.ts", content: `const tok = jwt.sign(payload, "super-hardcoded-jwt-secret-99");`, expectedLine: 1 },
      { label: "PyJWT jwt.encode with hardcoded secret (Python)", file: "app/auth.py", content: `tok = jwt.encode({"sub": uid}, "hardcoded-pyjwt-key", algorithm="HS256")`, expectedLine: 1 },
    ],
    negatives: [
      { label: "jwt.sign with env variable", file: "src/auth.ts", content: `const tok = jwt.sign(payload, process.env.JWT_SECRET!, { algorithm: "HS256" });` },
      { label: "PyJWT with env key", file: "app/auth.py", content: `tok = jwt.encode({"sub": uid}, os.environ["JWT_SECRET"], algorithm="HS256")` },
    ],
    edges: [
      { label: "Commented jwt.sign ignored", file: "src/auth.ts", content: `// const tok = jwt.sign(payload, "super-hardcoded-jwt-secret-99");`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-nextjs-public-secret-env",
    domain: "secrets",
    kind: "code",
    vulnerability: "Server secret prefixed with NEXT_PUBLIC_/VITE_",
    positives: [
      { label: "NEXT_PUBLIC_SERVICE_ROLE_KEY", file: "src/env.ts", content: `const key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;`, expectedLine: 1 },
      { label: "Vue VITE_WEBHOOK_SECRET", file: "src/App.vue", content: `<script setup>\nconst k = import.meta.env.VITE_WEBHOOK_SECRET;\n</script>`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Public non-secret NEXT_PUBLIC_API_URL", file: "src/env.ts", content: `const url = process.env.NEXT_PUBLIC_API_URL;` },
    ],
    edges: [
      { label: "VITE_JWT_SECRET also caught", file: "src/env.ts", content: `const s = import.meta.env.VITE_JWT_SECRET;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-secret-env-file-committed",
    domain: "secrets",
    kind: "code",
    vulnerability: "Real secret committed inside .env file",
    positives: [
      { label: ".env.production with secret", file: ".env.production", content: `JWT_SECRET=r9K2mP4qR7sT0vW3yZ6aB8cD1`, expectedLine: 1 },
    ],
    negatives: [
      { label: ".env.example template ignored", file: ".env.example", content: `JWT_SECRET=r9K2mP4qR7sT0vW3yZ6aB8cD1` },
    ],
    edges: [
      { label: "Placeholder value in .env ignored", file: ".env", content: `JWT_SECRET=changeme_placeholder`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-secret-sensitive-logging",
    domain: "secrets",
    kind: "code",
    vulnerability: "Sensitive token/password/auth header logged",
    positives: [
      { label: "Logging Authorization header (TS)", file: "src/auth.ts", content: `logger.info("auth header", req.headers.authorization);`, expectedLine: 1 },
      { label: "Logging password in Python logging.info", file: "app/auth.py", content: `logging.info(f"login failed: {password}")`, expectedLine: 1 },
      { label: "Logging accessToken in Go fmt.Println", file: "internal/auth.go", content: `fmt.Println("tok:", accessToken)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Logging correlation ID only", file: "src/auth.ts", content: `logger.info("auth succeeded", { userId, requestId });` },
      { label: "Static password-reset log message without value", file: "src/auth.ts", content: `logger.info("User requested password reset", { userId });` },
    ],
    edges: [
      { label: "Logging password variable in console.log", file: "src/auth.ts", content: "console.log(`login failed for ${password}`);", expectHit: true },
    ],
  },
  {
    ruleId: "sec-secret-url-query-token",
    domain: "secrets",
    kind: "code",
    vulnerability: "Sensitive token/password passed in URL query string",
    positives: [
      { label: "access_token in template URL (TS)", file: "src/fetch.ts", content: "const u = `https://api.example.com/v1/me?access_token=${token}`;", expectedLine: 1 },
      { label: "api_key in Python f-string URL", file: "app/client.py", content: `u = f"https://api.example.com/v1/me?api_key={key}"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Token sent in Authorization header", file: "src/fetch.ts", content: "fetch('https://api.example.com/v1/me', { headers: { Authorization: `Bearer ${token}` } });" },
    ],
    edges: [
      { label: "Non-sensitive page query parameter", file: "src/fetch.ts", content: "const u = `https://api.example.com/v1/items?page=${page}`;", expectHit: false },
    ],
  },

  // ── DOMAIN 2: INJECTION (31 rules) ───────────────────────────────────────
  {
    ruleId: "sec-sqli-js-template",
    domain: "injection",
    kind: "code",
    vulnerability: "SQLi via JS/TS template literal",
    positives: [
      { label: "db.query template interpolation", file: "src/repo.ts", content: "await db.query(`SELECT * FROM users WHERE email = '${email}'`);", expectedLine: 1 },
    ],
    negatives: [
      { label: "Parameterized pg query", file: "src/repo.ts", content: "await db.query('SELECT * FROM users WHERE email = $1', [email]);" },
    ],
    edges: [
      { label: "Safe Prisma tagged template skipped", file: "src/repo.ts", content: "await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;", expectHit: false },
    ],
  },
  {
    ruleId: "sec-sqli-js-concat",
    domain: "injection",
    kind: "code",
    vulnerability: "SQLi via JS/TS string concatenation",
    positives: [
      { label: "SQL concat with embedded single quote", file: "src/repo.ts", content: `await db.query("SELECT * FROM users WHERE name = '" + name + "'");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Bound parameter array", file: "src/repo.ts", content: `await db.query("SELECT * FROM users WHERE name = ?", [name]);` },
    ],
    edges: [
      { label: "Pure string literal concat ignored", file: "src/repo.ts", content: `await db.query("SELECT * FROM users " + "WHERE active = true");`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-sqli-prisma-raw-unsafe",
    domain: "injection",
    kind: "code",
    vulnerability: "Prisma $queryRawUnsafe / $executeRawUnsafe",
    positives: [
      { label: "$queryRawUnsafe with dynamic var", file: "src/repo.ts", content: `await prisma.$queryRawUnsafe(userQuery);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe $queryRaw tagged template", file: "src/repo.ts", content: "await prisma.$queryRaw`SELECT id FROM users WHERE id = ${id}`;" },
    ],
    edges: [
      { label: "$executeRawUnsafe with template literal", file: "src/repo.ts", content: "await prisma.$executeRawUnsafe(`DELETE FROM logs WHERE id = ${id}`);", expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-python-format",
    domain: "injection",
    kind: "code",
    vulnerability: "Python SQLi via f-string / format / %",
    positives: [
      { label: "Python f-string SQL SELECT ... FROM", file: "app/db.py", content: `cursor.execute(f"SELECT * FROM orders WHERE id = '{order_id}'")`, expectedLine: 1 },
      { label: "Python f-string SQL UPDATE ... SET", file: "app/db.py", content: `q = f"UPDATE accounts SET role = '{role}' WHERE id = {uid}"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "DB-API tuple parameter", file: "app/db.py", content: `cursor.execute("SELECT * FROM orders WHERE id = %s", (order_id,))` },
      { label: "Ordinary English f-string containing SELECT (FP regression)", file: "app/ui.py", content: `msg = f"Please SELECT your plan for {user_name}"` },
    ],
    edges: [
      { label: "Python % formatting SQL caught", file: "app/db.py", content: `cursor.execute("DELETE FROM orders WHERE id = %s" % order_id)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-java-concat",
    domain: "injection",
    kind: "code",
    vulnerability: "Java JDBC/JPA SQLi via concatenation",
    positives: [
      { label: "Statement executeQuery concat", file: "src/UserDao.java", content: `stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "PreparedStatement placeholder", file: "src/UserDao.java", content: `PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");` },
    ],
    edges: [
      { label: "String.format SQL caught", file: "src/UserDao.java", content: `em.createNativeQuery(String.format("SELECT * FROM users WHERE id = %s", userId));`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-kotlin-concat",
    domain: "injection",
    kind: "code",
    vulnerability: "Kotlin SQLi via $var template interpolation",
    positives: [
      { label: "Room rawQuery with $userId", file: "src/UserRepo.kt", content: `db.rawQuery("SELECT * FROM users WHERE id = $userId", null)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Parameterized rawQuery args", file: "src/UserRepo.kt", content: `db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(userId))` },
    ],
    edges: [
      { label: "execSQL with ${expr} interpolation", file: "src/UserRepo.kt", content: "db.execSQL(\"DELETE FROM items WHERE owner = '${req.owner}'\")", expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-dotnet-raw",
    domain: "injection",
    kind: "code",
    vulnerability: ".NET EF Core FromSqlRaw / SqlCommand SQLi",
    positives: [
      { label: "FromSqlRaw interpolated string", file: "src/OrderRepo.cs", content: `ctx.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE Id = {id}");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe FromSqlInterpolated", file: "src/OrderRepo.cs", content: `ctx.Orders.FromSqlInterpolated($"SELECT * FROM Orders WHERE Id = {id}");` },
    ],
    edges: [
      { label: "SqlCommand concat caught", file: "src/OrderRepo.cs", content: `new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-php-concat",
    domain: "injection",
    kind: "code",
    vulnerability: "PHP SQLi via unbound $variable",
    positives: [
      { label: "mysqli_query with $id", file: "src/users.php", content: `mysqli_query($conn, "SELECT * FROM users WHERE id = $id");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "PDO prepared statement", file: "src/users.php", content: `$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); $stmt->execute([$id]);` },
    ],
    edges: [
      { label: "Laravel DB::select concat caught", file: "src/users.php", content: `DB::select("SELECT * FROM users WHERE email = '" . $email . "'");`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-go-fmt",
    domain: "injection",
    kind: "code",
    vulnerability: "Go database/sql SQLi via fmt.Sprintf",
    positives: [
      { label: "db.Query with fmt.Sprintf", file: "internal/store.go", content: `db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Parameterized QueryContext", file: "internal/store.go", content: `db.QueryContext(ctx, "SELECT * FROM users WHERE id = $1", id)` },
    ],
    edges: [
      { label: "String concat in ExecContext", file: "internal/store.go", content: `db.ExecContext(ctx, "DELETE FROM sessions WHERE token = '" + tok + "'")`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-sqli-ruby-interp",
    domain: "injection",
    kind: "code",
    vulnerability: "Ruby ActiveRecord SQLi via #{} interpolation",
    positives: [
      { label: "User.where interpolation", file: "app/models/user.rb", content: `User.where("email = '#{params[:email]}'")`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Hash condition", file: "app/models/user.rb", content: `User.where(email: params[:email])` },
    ],
    edges: [
      { label: "Placeholder array safe", file: "app/models/user.rb", content: `User.where("email = ?", params[:email])`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-sqli-rust-format",
    domain: "injection",
    kind: "code",
    vulnerability: "Rust SQLi via format! macro",
    positives: [
      { label: "format! SELECT interpolation", file: "src/db.rs", content: `let q = format!("SELECT * FROM accounts WHERE id = {}", user_id);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "sqlx bound query", file: "src/db.rs", content: `sqlx::query("SELECT * FROM accounts WHERE id = $1").bind(user_id)` },
    ],
    edges: [
      { label: "Non-SQL format! string ignored", file: "src/db.rs", content: `let msg = format!("Loaded account {}", user_id);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-sqli-order-by-dynamic",
    domain: "injection",
    kind: "code",
    vulnerability: "Dynamic ORDER BY clause from request input",
    positives: [
      { label: "ORDER BY with req.query.sort (TS)", file: "src/list.ts", content: "const sql = `SELECT id FROM items ORDER BY ${req.query.sort}`;", expectedLine: 1 },
      { label: "GROUP BY with request.args (Python)", file: "app/list.py", content: `sql = f"SELECT count(*) FROM items GROUP BY {request.args['col']}"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Allow-listed column map", file: "src/list.ts", content: "const col = ALLOWED_SORTS[sortKey] ?? 'created_at';" },
    ],
    edges: [
      { label: "Rails .order(params[:sort]) caught", file: "app/controllers/items.rb", content: `Item.order(params[:sort])`, expectHit: true },
      { label: "Rails .group(params[:col]) caught", file: "app/controllers/items.rb", content: `Item.group(params[:col])`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-nosqli-mongo-where",
    domain: "injection",
    kind: "code",
    vulnerability: "MongoDB NoSQL injection ($where / raw req.body)",
    positives: [
      { label: "Raw req.body in findOne", file: "src/login.ts", content: `await Users.findOne(req.body);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Explicit string coerced filter", file: "src/login.ts", content: `await Users.findOne({ email: String(parsed.email) });` },
    ],
    edges: [
      { label: "$where operator also caught", file: "src/login.ts", content: `await Users.find({ "$where": "this.name == '" + name + "'" });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-cmdi-js-exec",
    domain: "injection",
    kind: "code",
    vulnerability: "Node.js OS command injection (exec / shell: true)",
    positives: [
      { label: "execSync template interpolation", file: "src/tools.ts", content: "execSync(`convert ${filename} out.png`);", expectedLine: 1 },
    ],
    negatives: [
      { label: "execFileSync with argument array", file: "src/tools.ts", content: `execFileSync("convert", [filename, "out.png"], { shell: false });` },
    ],
    edges: [
      { label: "spawn with shell: true caught", file: "src/tools.ts", content: `spawn("git", ["log", ref], { shell: true });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-cmdi-python-shell",
    domain: "injection",
    kind: "code",
    vulnerability: "Python OS command injection (shell=True / os.system)",
    positives: [
      { label: "subprocess.run shell=True", file: "app/run.py", content: `subprocess.run(f"tar -xf {archive}", shell=True)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "subprocess.run arg list shell=False", file: "app/run.py", content: `subprocess.run(["tar", "-xf", archive], shell=False, check=True)` },
    ],
    edges: [
      { label: "os.system with dynamic var caught", file: "app/run.py", content: `os.system(cmd_line)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-cmdi-php-exec",
    domain: "injection",
    kind: "code",
    vulnerability: "PHP OS command injection",
    positives: [
      { label: "shell_exec with $host", file: "src/ping.php", content: `$out = shell_exec("ping -c 1 " . $host);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Escaped with escapeshellarg", file: "src/ping.php", content: `$out = shell_exec("ping -c 1 " . escapeshellarg($host));` },
    ],
    edges: [
      { label: "system($cmd) caught", file: "src/ping.php", content: `system($userCmd);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-cmdi-go-java-ruby",
    domain: "injection",
    kind: "code",
    vulnerability: "OS command injection in Go / Java / Ruby",
    positives: [
      { label: "Go exec.Command sh -c dynamic", file: "cmd/run.go", content: `exec.Command("sh", "-c", userCmd)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Go direct binary argv", file: "cmd/run.go", content: `exec.Command("git", "status", "--short")` },
    ],
    edges: [
      { label: "Java Runtime.exec concat caught", file: "src/Run.java", content: `Runtime.getRuntime().exec("ls " + dir);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-dotnet-process-shell",
    domain: "injection",
    kind: "code",
    vulnerability: ".NET Process.Start shell command injection",
    positives: [
      { label: "Process.Start cmd.exe /c interpolated", file: "src/Runner.cs", content: `Process.Start("cmd.exe", $"/c dir {folder}");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "UseShellExecute = false with ArgumentList", file: "src/Runner.cs", content: `psi.UseShellExecute = false; psi.ArgumentList.Add(folder);` },
    ],
    edges: [
      { label: "Bare UseShellExecute = true with fixed executable not flagged", file: "src/Runner.cs", content: `psi.UseShellExecute = true;`, expectHit: false },
      { label: "UseShellExecute = true with dynamic Arguments flagged", file: "src/Runner.cs", content: `psi.Arguments = "/c " + Request.Query["cmd"];\npsi.UseShellExecute = true;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-codei-js-eval",
    domain: "injection",
    kind: "code",
    vulnerability: "JS/TS dynamic code evaluation (eval / new Function / vm)",
    positives: [
      { label: "eval on user expression", file: "src/calc.ts", content: `const result = eval(userExpr);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "JSON.parse safe parsing", file: "src/calc.ts", content: `const result = JSON.parse(userExpr);` },
    ],
    edges: [
      { label: "vm.runInNewContext caught", file: "src/calc.ts", content: `vm.runInNewContext(script, sandbox);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-js-settimeout-string",
    domain: "injection",
    kind: "code",
    vulnerability: "String-evaluated setTimeout / setInterval",
    positives: [
      { label: "setTimeout with interpolated template", file: "src/timer.ts", content: "setTimeout(`run(${action})`, 100);", expectedLine: 1 },
    ],
    negatives: [
      { label: "setTimeout with arrow function", file: "src/timer.ts", content: `setTimeout(() => run(action), 100);` },
    ],
    edges: [
      { label: "setInterval with string concat caught", file: "src/timer.ts", content: `setInterval("tick(" + id + ")", 1000);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-codei-python-eval",
    domain: "injection",
    kind: "code",
    vulnerability: "Python eval / exec code injection",
    positives: [
      { label: "eval(formula)", file: "app/calc.py", content: `res = eval(formula)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "ast.literal_eval safe", file: "app/calc.py", content: `res = ast.literal_eval(formula)` },
    ],
    edges: [
      { label: "PyTorch model.eval() ignored", file: "app/model.py", content: `model.eval()`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-injection-php-eval-preg",
    domain: "injection",
    kind: "code",
    vulnerability: "PHP eval / assert / create_function / preg_replace /e",
    positives: [
      { label: "PHP eval($code)", file: "src/plugin.php", content: `eval($userCode);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "preg_replace_callback safe", file: "src/plugin.php", content: `preg_replace_callback('/\\d+/', fn($m) => $m[0], $text);` },
    ],
    edges: [
      { label: "preg_replace /e modifier caught", file: "src/plugin.php", content: `preg_replace('/foo/e', $rep, $str);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-ruby-eval-send",
    domain: "injection",
    kind: "code",
    vulnerability: "Ruby eval / unsafe send / constantize",
    positives: [
      { label: "params[:model].constantize", file: "app/controllers/records.rb", content: `klass = params[:model].constantize`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Allow-list hash lookup", file: "app/controllers/records.rb", content: `klass = ALLOWED_MODELS.fetch(params[:model])` },
    ],
    edges: [
      { label: "public_send(params[:action]) caught", file: "app/controllers/records.rb", content: `obj.public_send(params[:op])`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-ssti-template",
    domain: "injection",
    kind: "code",
    vulnerability: "Server-Side Template Injection (SSTI)",
    positives: [
      { label: "Flask render_template_string f-string", file: "app/views.py", content: `return render_template_string(f"<h1>Hello {name}</h1>")`, expectedLine: 1 },
      { label: "Jinja2 Template(user_tpl)", file: "app/views.py", content: `from jinja2 import Template\nhtml = Template(user_tpl).render()`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Static file render_template", file: "app/views.py", content: `return render_template("hello.html", name=name)` },
      { label: "Python stdlib string.Template safe_substitute (FP regression)", file: "app/fmt.py", content: `from string import Template\nmsg = Template(user_fmt).safe_substitute(name=name)` },
    ],
    edges: [
      { label: "EJS render with req.body caught", file: "src/views.ts", content: `ejs.render(req.body.template, data);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-proto-pollution",
    domain: "injection",
    kind: "code",
    vulnerability: "Prototype pollution via unvalidated deep merge",
    positives: [
      { label: "_.merge(config, req.body)", file: "src/settings.ts", content: `_.merge(config, req.body);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Validated Zod fields", file: "src/settings.ts", content: `const clean = SettingsSchema.parse(req.body);` },
    ],
    edges: [
      { label: "defaultsDeep with req.query caught", file: "src/settings.ts", content: `lodash.defaultsDeep(target, req.query);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-ldap",
    domain: "injection",
    kind: "code",
    vulnerability: "LDAP filter injection",
    positives: [
      { label: "Interpolated LDAP uid filter", file: "src/ldap.ts", content: "const filter = `(uid=${username})`;", expectedLine: 1 },
    ],
    negatives: [
      { label: "Escaped LDAP filter", file: "src/ldap.ts", content: "const filter = `(uid=${escapeLdap(username)})`;" },
    ],
    edges: [
      { label: "Python LDAP format filter caught", file: "app/ldap.py", content: `f = f"(sAMAccountName={user})"`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-xpath",
    domain: "injection",
    kind: "code",
    vulnerability: "XPath injection",
    positives: [
      { label: "Concatenated XPath query", file: "src/xml.ts", content: "const nodes = xpath.evaluate(`//user[name='${user}']`, doc);", expectedLine: 1 },
    ],
    negatives: [
      { label: "Parameterized lxml xpath", file: "app/xml.py", content: `tree.xpath("//user[name=$n]", n=user)` },
    ],
    edges: [
      { label: "C# SelectNodes concat caught", file: "src/Xml.cs", content: `doc.SelectNodes("//user[@id='" + id + "']");`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-header-crlf",
    domain: "injection",
    kind: "code",
    vulnerability: "HTTP response header / CRLF injection",
    positives: [
      { label: "res.setHeader with req.query", file: "src/download.ts", content: `res.setHeader("X-Custom", req.query.val);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Static allow-listed header", file: "src/download.ts", content: `res.setHeader("X-Content-Type-Options", "nosniff");` },
    ],
    edges: [
      { label: "PHP header() with $_GET caught", file: "src/dl.php", content: `header("Location: " . $_GET["next"]);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-spring-spel-jndi",
    domain: "injection",
    kind: "code",
    vulnerability: "Java Spring SpEL / JNDI injection",
    positives: [
      { label: "SpEL parseExpression without SimpleEvaluationContext", file: "src/Eval.java", content: `parser.parseExpression(userExpr).getValue();`, expectedLine: 1 },
    ],
    negatives: [
      { label: "SpEL with SimpleEvaluationContext", file: "src/Eval.java", content: `var ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();\nparser.parseExpression(userExpr).getValue(ctx);` },
    ],
    edges: [
      { label: "Dynamic InitialContext.lookup caught", file: "src/Jndi.java", content: `new InitialContext().lookup(reqName);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-log-forging",
    domain: "injection",
    kind: "code",
    vulnerability: "Log injection / CRLF log forging",
    positives: [
      { label: "logger.info template with req.query", file: "src/app.ts", content: "logger.info(`User requested ${req.query.path}`);", expectedLine: 1 },
    ],
    negatives: [
      { label: "Structured JSON object logging", file: "src/app.ts", content: `logger.info({ event: "request", path: sanitizedPath });` },
    ],
    edges: [
      { label: "Python f-string logging with request.args caught", file: "app/views.py", content: `logging.info(f"lookup {request.args['q']}")`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-injection-smtp-header",
    domain: "injection",
    kind: "code",
    vulnerability: "Email / SMTP header injection",
    positives: [
      { label: "sendMail subject directly from req.body", file: "src/mail.ts", content: `mailer.sendMail({ to, subject: req.body.subject, text });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Sanitized subject variable", file: "src/mail.ts", content: `mailer.sendMail({ to, subject: cleanSubject, text });` },
    ],
    edges: [
      { label: "PHP mail() with $_POST caught", file: "src/mail.php", content: `mail($to, $_POST["subject"], $body);`, expectHit: true },
    ],
  },

  // ── DOMAIN 3: XSS & BROWSER SECURITY (15 rules) ──────────────────────────
  {
    ruleId: "sec-xss-react-dangerous-html",
    domain: "xss",
    kind: "code",
    vulnerability: "React unsanitized dangerouslySetInnerHTML",
    positives: [
      { label: "Raw bio in dangerouslySetInnerHTML", file: "src/Bio.tsx", content: `<div dangerouslySetInnerHTML={{ __html: user.bio }} />`, expectedLine: 1 },
    ],
    negatives: [
      { label: "JSX escaped rendering", file: "src/Bio.tsx", content: `<div>{user.bio}</div>` },
    ],
    edges: [
      { label: "Sanitized with DOMPurify skipped", file: "src/Bio.tsx", content: `<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(user.bio) }} />`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-dom-sink",
    domain: "xss",
    kind: "code",
    vulnerability: "DOM XSS via innerHTML / outerHTML / document.write",
    positives: [
      { label: "el.innerHTML = comment", file: "src/view.ts", content: `el.innerHTML = commentHtml;`, expectedLine: 1 },
      { label: "Template literal HTML interpolation", file: "src/view.ts", content: "el.innerHTML = `<span>${userName}</span>`;", expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe textContent assignment", file: "src/view.ts", content: `el.textContent = commentText;` },
      { label: "Static SVG literal innerHTML (FP regression)", file: "src/icon.tsx", content: `el.innerHTML = "<svg></svg>";` },
    ],
    edges: [
      { label: "Empty innerHTML clear ignored", file: "src/view.ts", content: `el.innerHTML = "";`, expectHit: false },
      { label: "document.write(html) caught", file: "src/view.ts", content: `document.write(userBanner);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xss-angular-bypass",
    domain: "xss",
    kind: "code",
    vulnerability: "Angular DomSanitizer.bypassSecurityTrust*",
    positives: [
      { label: "Unsanitized bypassSecurityTrustHtml", file: "src/app/card.component.ts", content: `this.safe = this.sanitizer.bypassSecurityTrustHtml(rawHtml);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Plain text property binding", file: "src/app/card.component.ts", content: `this.title = rawTitle;` },
    ],
    edges: [
      { label: "DOMPurify wrapped bypassSecurityTrustHtml skipped", file: "src/app/card.component.ts", content: `this.safe = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(rawHtml));`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-vue-vhtml",
    domain: "xss",
    kind: "code",
    vulnerability: "Vue unsanitized v-html directive",
    positives: [
      { label: "v-html on raw content", file: "src/Card.vue", content: `<div v-html="comment.body"></div>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Auto-escaped Vue mustache", file: "src/Card.vue", content: `<div>{{ comment.body }}</div>` },
    ],
    edges: [
      { label: "Sanitized v-html skipped", file: "src/Card.vue", content: `<div v-html="DOMPurify.sanitize(comment.body)"></div>`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-template-raw",
    domain: "xss",
    kind: "code",
    vulnerability: "Unescaped template output (Blade/Rails/Jinja/EJS)",
    positives: [
      { label: "Jinja | safe filter", file: "templates/post.html", content: `<div>{{ post.body | safe }}</div>`, expectedLine: 1 },
      { label: "Rails .html_safe in ERB", file: "app/views/posts/show.html.erb", content: `<%= @post.body.html_safe %>`, expectedLine: 1 },
      { label: "EJS unescaped <%- output", file: "views/post.ejs", content: `<div><%- post.body %></div>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Auto-escaped Jinja output", file: "templates/post.html", content: `<div>{{ post.body }}</div>` },
      { label: "Auto-escaped EJS <%= output", file: "views/post.ejs", content: `<div><%= post.body %></div>` },
    ],
    edges: [
      { label: "Laravel Blade {!! $bio !!} caught", file: "resources/views/profile.blade.php", content: `<div>{!! $bio !!}</div>`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xss-go-text-template-html",
    domain: "xss",
    kind: "code",
    vulnerability: "Go text/template in HTTP handler or template.HTML escaping bypass",
    positives: [
      { label: "template.HTML(userBio)", file: "internal/render.go", content: `data := template.HTML(userBio)`, expectedLine: 1 },
      { label: 'text/template imported in net/http handler', file: "internal/web.go", content: `import (\n  "net/http"\n  "text/template"\n)\nfunc h(w http.ResponseWriter, r *http.Request) {}`, expectedLine: 3 },
    ],
    negatives: [
      { label: "Plain string passed to html/template", file: "internal/render.go", content: `data := userBio` },
      { label: "text/template used in non-HTTP CLI generator", file: "internal/codegen.go", content: `import "text/template"\nfunc gen() {}` },
    ],
    edges: [
      { label: "Static literal template.HTML ignored", file: "internal/render.go", content: `data := template.HTML("<b>Notice</b>")`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-dotnet-html-raw",
    domain: "xss",
    kind: "code",
    vulnerability: ".NET Razor @Html.Raw / MarkupString XSS",
    positives: [
      { label: "@Html.Raw(Model.Bio)", file: "Views/Profile.cshtml", content: `<div>@Html.Raw(Model.Bio)</div>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Auto-encoded Razor expression", file: "Views/Profile.cshtml", content: `<div>@Model.Bio</div>` },
    ],
    edges: [
      { label: "HtmlSanitizer-guarded Html.Raw skipped", file: "Views/Profile.cshtml", content: `<div>@Html.Raw(HtmlSanitizer.Sanitize(Model.Bio))</div>`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-django-mark-safe",
    domain: "xss",
    kind: "code",
    vulnerability: "Django mark_safe / format_html(f'...') XSS",
    positives: [
      { label: "mark_safe with f-string", file: "app/templatetags/fmt.py", content: `return mark_safe(f"<span>{username}</span>")`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe format_html positional args", file: "app/templatetags/fmt.py", content: `return format_html("<span>{}</span>", username)` },
    ],
    edges: [
      { label: "bleach.clean wrapped mark_safe skipped", file: "app/templatetags/fmt.py", content: `return mark_safe(bleach.clean(user_html))`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-postmessage-origin",
    domain: "xss",
    kind: "code",
    vulnerability: "postMessage listener without event.origin check",
    positives: [
      { label: "Unverified message listener", file: "src/bridge.ts", content: `window.addEventListener("message", (event) => {\n  applyConfig(event.data);\n});`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Verified event.origin check", file: "src/bridge.ts", content: `window.addEventListener("message", (event) => {\n  if (event.origin !== TRUSTED_ORIGIN) return;\n  applyConfig(event.data);\n});` },
    ],
    edges: [
      { label: "Click listener unaffected", file: "src/bridge.ts", content: `window.addEventListener("click", handleClick);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-xss-postmessage-wildcard-target",
    domain: "xss",
    kind: "code",
    vulnerability: "postMessage sending sensitive token to '*' origin",
    positives: [
      { label: "postMessage auth token to '*'", file: "src/bridge.ts", content: `iframe.contentWindow.postMessage({ authToken }, "*");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Explicit target origin", file: "src/bridge.ts", content: `iframe.contentWindow.postMessage({ authToken }, "https://app.example.com");` },
      { label: "Unrelated author metadata to '*' (FP regression)", file: "src/embed.ts", content: `window.parent.postMessage({ author: "Alice" }, "*");` },
    ],
    edges: [
      { label: "Non-sensitive resize message to '*' ignored", file: "src/bridge.ts", content: `parent.postMessage({ height: 420 }, "*");`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-open-redirect",
    domain: "xss",
    kind: "code",
    vulnerability: "Unvalidated open redirect",
    positives: [
      { label: "Express res.redirect(req.query.next)", file: "src/auth.ts", content: `return res.redirect(req.query.next);`, expectedLine: 1 },
      { label: "Flask redirect(request.args['next'])", file: "app/auth.py", content: `return redirect(request.args["next"])`, expectedLine: 1 },
      { label: "Rails redirect_to(params[:next])", file: "app/controllers/sessions.rb", content: `redirect_to(params[:next])`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Static redirect target", file: "src/auth.ts", content: `return res.redirect("/dashboard");` },
      { label: "Fixed single-slash prefix + encodeURIComponent (FP regression)", file: "src/nav.ts", content: `res.redirect("/users/" + encodeURIComponent(req.params.id));` },
    ],
    edges: [
      { label: "Guarded with isSafeRedirect skipped", file: "src/auth.ts", content: `if (!isSafeRedirect(req.query.next)) return res.status(400).end();\nreturn res.redirect(req.query.next);`, expectHit: false },
      { label: "Protocol-relative // prefix still caught", file: "src/nav.ts", content: `res.redirect("//" + req.query.host);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xss-javascript-protocol-url",
    domain: "xss",
    kind: "code",
    vulnerability: "javascript: URI scheme in href/src/window.open",
    positives: [
      { label: "href javascript: URI", file: "src/Link.tsx", content: `<a href="javascript:void(0)">Click</a>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "HTTPS link", file: "src/Link.tsx", content: `<a href="https://example.com">Click</a>` },
    ],
    edges: [
      { label: "window.open javascript: caught", file: "src/Link.tsx", content: `window.open("javascript:alert(1)");`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xss-csp-unsafe",
    domain: "xss",
    kind: "code",
    vulnerability: "Weak CSP allowing unsafe-inline + unsafe-eval or *",
    positives: [
      { label: "script-src with unsafe-inline and unsafe-eval", file: "src/headers.ts", content: `const csp = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Strict nonce-based CSP", file: "src/headers.ts", content: `const csp = "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic'";` },
    ],
    edges: [
      { label: "script-src * wildcard caught", file: "src/headers.ts", content: `const csp = "script-src *";`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xss-clickjacking-frame",
    domain: "xss",
    kind: "code",
    vulnerability: "Clickjacking protection disabled",
    positives: [
      { label: "Helmet frameguard: false", file: "src/server.ts", content: `app.use(helmet({ frameguard: false }));`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Helmet frameguard deny", file: "src/server.ts", content: `app.use(helmet({ frameguard: { action: "deny" } }));` },
    ],
    edges: [
      { label: "X-Frame-Options ALLOWALL caught", file: "nginx.conf", content: `add_header X-Frame-Options ALLOWALL;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xss-target-blank-noopener",
    domain: "xss",
    kind: "code",
    vulnerability: "External target='_blank' missing rel='noopener noreferrer'",
    positives: [
      { label: "External link without rel", file: "src/Footer.tsx", content: `<a href="https://partner.example.com" target="_blank">Partner</a>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "External link with noopener noreferrer", file: "src/Footer.tsx", content: `<a href="https://partner.example.com" target="_blank" rel="noopener noreferrer">Partner</a>` },
    ],
    edges: [
      { label: "Internal relative path ignored", file: "src/Footer.tsx", content: `<a href="/docs" target="_blank">Docs</a>`, expectHit: false },
    ],
  },
];
