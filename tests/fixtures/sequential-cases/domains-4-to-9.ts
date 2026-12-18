// tests/fixtures/sequential-cases/domains-4-to-9.ts
import type { RuleSequentialTestSpec } from "./types.ts";

export const DOMAINS_4_TO_9_SPECS: RuleSequentialTestSpec[] = [
  // ── DOMAIN 4: AUTHENTICATION (13 rules) ──────────────────────────────────
  {
    ruleId: "sec-jwt-verify-bypass",
    domain: "auth",
    kind: "code",
    vulnerability: "JWT signature verification bypassed / alg: none",
    positives: [
      { label: "PyJWT verify_signature: False", file: "app/auth.py", content: `claims = jwt.decode(tok, options={"verify_signature": False})`, expectedLine: 1 },
      { label: "Server-side bare jwt.decode(authToken)", file: "src/api/auth.ts", content: `const claims = jwt.decode(authToken);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Verified jwt.verify with RS256", file: "src/auth.ts", content: `const claims = jwt.verify(tok, publicKey, { algorithms: ["RS256"] });` },
      { label: "Client UI JWT expiry helper (FP regression)", file: "src/ui/tokenExpiry.ts", content: `const decoded = jwt.decode(accessToken);` },
    ],
    edges: [
      { label: "algorithms: ['none'] caught even in UI file", file: "src/ui/tokenExpiry.ts", content: `jwt.verify(tok, key, { algorithms: ["none"] });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-dotnet-jwt-validation-disabled",
    domain: "auth",
    kind: "code",
    vulnerability: ".NET JWT TokenValidationParameters validation flag disabled",
    positives: [
      { label: "ValidateIssuerSigningKey = false", file: "Services/JwtSetup.cs", content: `options.TokenValidationParameters = new TokenValidationParameters { ValidateIssuerSigningKey = false };`, expectedLine: 1 },
      { label: "RequireSignedTokens = false", file: "Services/JwtSetup.cs", content: `params.RequireSignedTokens = false;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "All validation flags enabled", file: "Services/JwtSetup.cs", content: `var p = new TokenValidationParameters { ValidateIssuerSigningKey = true, ValidateLifetime = true, RequireSignedTokens = true };` },
    ],
    edges: [
      { label: "ValidateLifetime=false on separate line caught", file: "Services/JwtSetup.cs", content: `var p = new TokenValidationParameters();\np.ValidateLifetime = false;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-dotnet-readjwttoken-unvalidated",
    domain: "auth",
    kind: "code",
    vulnerability: ".NET ReadJwtToken / ReadJsonWebToken without signature validation",
    positives: [
      { label: "JwtSecurityTokenHandler.ReadJwtToken on request token", file: "Controllers/AuthController.cs", content: `var jwt = handler.ReadJwtToken(Request.Headers["Authorization"]);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "ValidateToken with TokenValidationParameters", file: "Controllers/AuthController.cs", content: `var principal = handler.ValidateToken(token, validationParameters, out var validatedToken);` },
    ],
    edges: [
      { label: "JsonWebTokenHandler.ReadJsonWebToken caught", file: "Services/TokenParser.cs", content: `var token = jsonHandler.ReadJsonWebToken(rawToken);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-jwt-missing-algorithms",
    domain: "auth",
    kind: "code",
    vulnerability: "jwt.verify missing explicit algorithms allow-list",
    positives: [
      { label: "2-arg jwt.verify", file: "src/auth.ts", content: `const user = jwt.verify(token, publicKey);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "3-arg jwt.verify with algorithms", file: "src/auth.ts", content: `const user = jwt.verify(token, publicKey, { algorithms: ["RS256"] });` },
    ],
    edges: [
      { label: "algorithms option on next line skipped", file: "src/auth.ts", content: `const user = jwt.verify(token, publicKey,\n  { algorithms: ["ES256"] }\n);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-cookie-insecure-flags",
    domain: "auth",
    kind: "code",
    vulnerability: "Auth/session cookie missing HttpOnly / Secure / SameSite",
    positives: [
      { label: "httpOnly: false on cookie (TS)", file: "src/session.ts", content: `res.cookie("sid", sid, { httpOnly: false, secure: true });`, expectedLine: 1 },
      { label: "Django SESSION_COOKIE_HTTPONLY = False (Python)", file: "app/settings.py", content: `SESSION_COOKIE_HTTPONLY = False`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Hardened session cookie", file: "src/session.ts", content: `res.cookie("sid", sid, { httpOnly: true, secure: true, sameSite: "lax" });` },
      { label: "SameSite=None paired with Secure: true", file: "src/session.ts", content: `res.cookie("sid", sid, { httpOnly: true, secure: true, sameSite: "none" });` },
    ],
    edges: [
      { label: "sameSite: 'none' without secure caught", file: "src/session.ts", content: `res.cookie("sid", sid, { sameSite: "none" });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-csrf-disabled",
    domain: "auth",
    kind: "code",
    vulnerability: "Framework CSRF protection explicitly disabled",
    positives: [
      { label: "Django @csrf_exempt", file: "app/views.py", content: `@csrf_exempt\ndef transfer(request): pass`, expectedLine: 1 },
    ],
    negatives: [
      { label: "CSRF-protected view", file: "app/views.py", content: `@csrf_protect\ndef transfer(request): pass` },
    ],
    edges: [
      { label: "Spring csrf().disable() caught", file: "src/SecurityConfig.java", content: `http.csrf().disable();`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-spoofable-identity-header",
    domain: "auth",
    kind: "code",
    vulnerability: "Identity/role trusted from spoofable HTTP header",
    positives: [
      { label: "Express req.headers['x-user-role']", file: "src/middleware.ts", content: `const role = req.headers["x-user-role"];`, expectedLine: 1 },
      { label: "Django request.META['HTTP_X_USER_ID']", file: "app/views.py", content: `uid = request.META["HTTP_X_USER_ID"]`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Role from verified session", file: "src/middleware.ts", content: `const role = session.user.role;` },
    ],
    edges: [
      { label: "Next headers.get('x-tenant-id') caught", file: "src/route.ts", content: `const tenant = request.headers.get("x-tenant-id");`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-timing-or-loose-secret-compare",
    domain: "auth",
    kind: "code",
    vulnerability: "Non-constant-time secret compare / PHP loose equality",
    positives: [
      { label: "=== on expectedSignature (TS)", file: "src/webhook.ts", content: `if (expectedSignature === incomingSig) return true;`, expectedLine: 1 },
      { label: "Python == on hmac_digest", file: "app/webhook.py", content: `if computed_hmac == header_sig: return True`, expectedLine: 1 },
    ],
    negatives: [
      { label: "crypto.timingSafeEqual", file: "src/webhook.ts", content: `if (crypto.timingSafeEqual(bufA, bufB)) return true;` },
      { label: "Metadata field apiKeyName comparison (FP regression)", file: "src/cfg.ts", content: `if (apiKeyName === "primary") return true;` },
    ],
    edges: [
      { label: "PHP loose $token == compare caught", file: "src/auth.php", content: `if ($token == $expected) { login(); }`, expectHit: true },
      { label: "Empty string presence check ignored", file: "src/auth.ts", content: `if (apiKey === "") return false;`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-auth-browser-token-storage",
    domain: "auth",
    kind: "code",
    vulnerability: "Auth token/JWT persisted in localStorage/sessionStorage",
    positives: [
      { label: "localStorage.setItem access_token (TS)", file: "src/auth.ts", content: `localStorage.setItem("access_token", res.token);`, expectedLine: 1 },
      { label: "Vue component localStorage refresh_token", file: "src/Login.vue", content: `<script setup>\nlocalStorage.setItem("refresh_token", tok);\n</script>`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Non-secret UI theme in localStorage", file: "src/theme.ts", content: `localStorage.setItem("theme", "dark");` },
      { label: "Author preference key ignored (FP regression)", file: "src/prefs.ts", content: `localStorage.setItem("author_filter", "all");` },
    ],
    edges: [
      { label: "sessionStorage jwt caught", file: "src/auth.ts", content: `sessionStorage.setItem("jwt", data.jwt);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-oauth-missing-state",
    domain: "auth",
    kind: "code",
    vulnerability: "OAuth authorize URL missing state/PKCE parameter",
    positives: [
      { label: "TS authorize URL with response_type=code only", file: "src/oauth.ts", content: `const url = "https://idp.example.com/authorize?response_type=code&client_id=123";`, expectedLine: 1 },
      { label: "Python authorize URL missing state", file: "app/oauth.py", content: `auth_url = "https://idp.example.com/authorize?response_type=code&client_id=123"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "authorize URL with state and code_challenge", file: "src/oauth.ts", content: `const url = "https://idp.example.com/authorize?response_type=code&state=" + state + "&code_challenge=" + challenge;` },
    ],
    edges: [
      { label: "state added on following line skipped", file: "src/oauth.ts", content: `params.set("response_type", "code");\nparams.set("state", csrfState);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-auth-oauth-implicit-flow",
    domain: "auth",
    kind: "code",
    vulnerability: "Deprecated OAuth 2.0 Implicit Grant (response_type=token)",
    positives: [
      { label: "TS response_type=token URL", file: "src/oauth.ts", content: `const url = "https://idp.example.com/auth?response_type=token&client_id=abc";`, expectedLine: 1 },
      { label: "Go response_type=token URL", file: "internal/oauth.go", content: `u := "https://idp.example.com/auth?response_type=token&client_id=abc"`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Authorization Code flow", file: "src/oauth.ts", content: `const url = "https://idp.example.com/auth?response_type=code&state=" + st;` },
    ],
    edges: [
      { label: "Config object responseType: 'token' caught", file: "src/oauth.ts", content: `const cfg = { responseType: "token", scope: "openid" };`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-plaintext-password-compare",
    domain: "auth",
    kind: "code",
    vulnerability: "Plaintext password comparison",
    positives: [
      { label: "user.password === req.body.password", file: "src/login.ts", content: `if (user.password === req.body.password) return ok();`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Argon2 verification", file: "src/login.ts", content: `if (await argon2.verify(user.passwordHash, req.body.password)) return ok();` },
    ],
    edges: [
      { label: "account.password == password caught", file: "app/login.py", content: `if account.password == password: return True`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-password-reset-weak-token",
    domain: "auth",
    kind: "code",
    vulnerability: "Predictable password reset / OTP token",
    positives: [
      { label: "resetToken from Date.now()", file: "src/reset.ts", content: `const resetToken = String(Date.now());`, expectedLine: 1 },
    ],
    negatives: [
      { label: "CSPRNG randomBytes resetToken", file: "src/reset.ts", content: `const resetToken = crypto.randomBytes(32).toString("hex");` },
    ],
    edges: [
      { label: "Python uuid.uuid1() reset token caught", file: "app/reset.py", content: `reset_token = str(uuid.uuid1())`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-session-fixation",
    domain: "auth",
    kind: "code",
    vulnerability: "Session ID adopted from request query/body or fixation disabled",
    positives: [
      { label: "PHP session_id($_GET['sid'])", file: "src/session.php", content: `session_id($_GET["sid"]);`, expectedLine: 1 },
      { label: "Java Spring sessionFixation().none()", file: "src/SecurityConfig.java", content: `http.sessionManagement(s -> s.sessionFixation().none());`, expectedLine: 1 },
      { label: "Python session_key from request.GET", file: "app/auth.py", content: `request.session.session_key = request.GET["sid"]`, expectedLine: 1 },
    ],
    negatives: [
      { label: "PHP session_regenerate_id(true)", file: "src/session.php", content: `session_regenerate_id(true);` },
      { label: "Java Spring sessionFixation().migrateSession()", file: "src/SecurityConfig.java", content: `http.sessionManagement(s -> s.sessionFixation().migrateSession());` },
    ],
    edges: [
      { label: "Express req.sessionID override caught", file: "src/session.ts", content: `req.sessionID = req.query.sid;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-auth-saml-signature-disabled",
    domain: "auth",
    kind: "code",
    vulnerability: "SAML signature validation disabled",
    positives: [
      { label: "wantAssertionsSigned: false", file: "src/saml.ts", content: `const samlCfg = { wantAssertionsSigned: false, issuer: "app" };`, expectedLine: 1 },
    ],
    negatives: [
      { label: "wantAssertionsSigned: true", file: "src/saml.ts", content: `const samlCfg = { wantAssertionsSigned: true, wantResponseSigned: true };` },
    ],
    edges: [
      { label: "skipSignatureValidation: true caught", file: "src/saml.ts", content: `const opts = { skipSignatureValidation: true };`, expectHit: true },
    ],
  },

  // ── DOMAIN 5: AUTHORIZATION & TENANT ISOLATION (7 rules) ─────────────────
  {
    ruleId: "sec-auth-dotnet-jwt-https-metadata-disabled",
    domain: "auth",
    kind: "code",
    vulnerability: "ASP.NET Core JWT bearer RequireHttpsMetadata disabled",
    positives: [
      { label: "RequireHttpsMetadata = false", file: "src/Auth.cs", content: `options.RequireHttpsMetadata = false;`, expectedLine: 1 },
      { label: "Spaced assignment false", file: "src/Program.cs", content: `services.AddAuthentication().AddJwtBearer(o => { o.RequireHttpsMetadata=false; });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "RequireHttpsMetadata = true", file: "src/Auth.cs", content: `options.RequireHttpsMetadata = true;` },
      { label: "Comment mention only", file: "src/Auth.cs", content: `// options.RequireHttpsMetadata = false;` },
    ],
    edges: [
      { label: "Commented assignment ignored", file: "src/Auth.cs", content: `// options.RequireHttpsMetadata = false;`, expectHit: false },
      { label: "True value flag not raised", file: "src/Program.cs", content: `o.RequireHttpsMetadata = true;`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-authz-permit-all-sensitive",
    domain: "authz",
    kind: "code",
    vulnerability: "Sensitive admin/actuator endpoint marked permitAll / AllowAnonymous",
    positives: [
      { label: "Spring permitAll on /admin/**", file: "src/SecurityConfig.java", content: `auth.requestMatchers("/admin/**").permitAll();`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Spring hasRole ADMIN on /admin/**", file: "src/SecurityConfig.java", content: `auth.requestMatchers("/admin/**").hasRole("ADMIN");` },
    ],
    edges: [
      { label: ".NET [AllowAnonymous] on DeleteUser caught", file: "src/AdminController.cs", content: `[AllowAnonymous]\npublic IActionResult DeleteUser(int id) => Ok();`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-authz-dotnet-client-supplied-tenant-id",
    domain: "authz",
    kind: "code",
    vulnerability: ".NET tenant/customer/requester identifier taken from request input",
    positives: [
      { label: "RequesterId bound from Request.Query", file: "Controllers/OrdersController.cs", content: `var requesterId = Request.Query["requesterId"];`, expectedLine: 1 },
      { label: "[FromQuery] customerId action parameter", file: "Controllers/OrdersController.cs", content: `public IActionResult List([FromQuery] int customerId) => Ok();`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Customer id derived from validated User claims", file: "Controllers/OrdersController.cs", content: `var customerId = int.Parse(User.FindFirstValue("customerId"));` },
      { label: "Request tenant id validated by explicit membership helper nearby", file: "Controllers/OrdersController.cs", content: `var customerId = int.Parse(Request.Query["customerId"]);\nif (!await _tenantMembership.ValidateMembershipAsync(User, customerId)) return Forbid();` },
    ],
    edges: [
      { label: "X-Tenant-Id header read directly caught", file: "Controllers/OrdersController.cs", content: `var tenantId = HttpContext.Request.Headers["X-Tenant-Id"].ToString();`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-authz-idor-unscoped-delete-update",
    domain: "authz",
    kind: "code",
    vulnerability: "IDOR/BOLA unscoped delete/update by req.params.id",
    positives: [
      { label: "findByIdAndDelete(req.params.id) without owner check", file: "src/orders.ts", content: `await Order.findByIdAndDelete(req.params.id);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Tenant+owner scoped delete", file: "src/orders.ts", content: `await prisma.order.deleteMany({ where: { id: req.params.id, tenantId: session.tenantId } });` },
    ],
    edges: [
      { label: "Explicit checkOwnership guard nearby skipped", file: "src/orders.ts", content: `await checkOwnership(session.userId, req.params.id);\nawait Order.findByIdAndDelete(req.params.id);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-authz-client-role-override",
    domain: "authz",
    kind: "code",
    vulnerability: "Privilege escalation via req.body.role / isAdmin",
    positives: [
      { label: "role assigned from req.body.role", file: "src/register.ts", content: `const role = req.body.role;`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Hardcoded default role member", file: "src/register.ts", content: `const role = "member";` },
    ],
    edges: [
      { label: "Admin-guarded role update skipped", file: "src/admin.ts", content: `requireAdmin(req);\nconst role = req.body.role;`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-authz-django-allowany-sensitive",
    domain: "authz",
    kind: "code",
    vulnerability: "DRF AllowAny on sensitive Admin/Billing/User ViewSet",
    positives: [
      { label: "AdminUserViewSet with AllowAny", file: "app/views.py", content: `class AdminUserViewSet(ModelViewSet):\n    permission_classes = [AllowAny]`, expectedLine: 2 },
    ],
    negatives: [
      { label: "AdminUserViewSet with IsAdminUser", file: "app/views.py", content: `class AdminUserViewSet(ModelViewSet):\n    permission_classes = [IsAdminUser]` },
    ],
    edges: [
      { label: "Public HealthCheckView with AllowAny ignored", file: "app/views.py", content: `class HealthCheckView(APIView):\n    permission_classes = [AllowAny]`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-authz-nextjs-middleware-bypass",
    domain: "authz",
    kind: "code",
    vulnerability: "Next.js x-middleware-subrequest bypass handling",
    positives: [
      { label: "Forwarding x-middleware-subrequest header", file: "src/proxy.ts", content: `headers.set("x-middleware-subrequest", incoming);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Normal request header forwarding", file: "src/proxy.ts", content: `headers.set("x-request-id", reqId);` },
    ],
    edges: [
      { label: "Explicitly stripping x-middleware-subrequest skipped", file: "src/proxy.ts", content: `headers.delete("x-middleware-subrequest");`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-authz-rails-skip-auth",
    domain: "authz",
    kind: "code",
    vulnerability: "Rails skip_before_action :authenticate_user! without only:",
    positives: [
      { label: "Unscoped skip_before_action", file: "app/controllers/orders_controller.rb", content: `skip_before_action :authenticate_user!`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Scoped with only:", file: "app/controllers/orders_controller.rb", content: `skip_before_action :authenticate_user!, only: [:health]` },
    ],
    edges: [
      { label: "except: still flagged (not allow-listed)", file: "app/controllers/orders_controller.rb", content: `skip_before_action :authenticate_user!, except: [:destroy]`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-authz-spring-security-permit-any",
    domain: "authz",
    kind: "code",
    vulnerability: "Spring Security anyRequest().permitAll()",
    positives: [
      { label: "anyRequest().permitAll()", file: "src/SecurityConfig.java", content: `http.authorizeHttpRequests(a -> a.anyRequest().permitAll());`, expectedLine: 1 },
    ],
    negatives: [
      { label: "anyRequest().authenticated()", file: "src/SecurityConfig.java", content: `http.authorizeHttpRequests(a -> a.anyRequest().authenticated());` },
    ],
    edges: [
      { label: "Kotlin Spring DSL anyRequest().permitAll() caught", file: "src/SecurityConfig.kt", content: `auth.anyRequest().permitAll()`, expectHit: true },
    ],
  },

  // ── DOMAIN 6: API SECURITY (10 rules) ────────────────────────────────────
  {
    ruleId: "sec-cors-wildcard-credentials",
    domain: "api-security",
    kind: "code",
    vulnerability: "Wildcard/reflected CORS origin with credentials=true",
    positives: [
      { label: "Express origin: '*' + credentials: true", file: "src/cors.ts", content: `app.use(cors({\n  origin: "*",\n  credentials: true,\n}));`, expectedLine: 2 },
      { label: "FastAPI allow_origins=['*'] + allow_credentials=True", file: "app/main.py", content: `app.add_middleware(CORSMiddleware,\n  allow_origins=["*"],\n  allow_credentials=True)`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Allow-listed CORS origin", file: "src/cors.ts", content: `app.use(cors({ origin: ["https://app.example.com"], credentials: true }));` },
    ],
    edges: [
      { label: "Public wildcard CORS without credentials skipped", file: "src/cors.ts", content: `app.use(cors({ origin: "*", credentials: false }));`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-mass-assignment",
    domain: "api-security",
    kind: "code",
    vulnerability: "Mass assignment via unfiltered request payload",
    positives: [
      { label: "prisma.user.create({ data: req.body })", file: "src/users.ts", content: `await prisma.user.create({ data: req.body });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Validated explicit fields", file: "src/users.ts", content: `await prisma.user.create({ data: { name: parsed.name, email: parsed.email } });` },
    ],
    edges: [
      { label: "Rails params.permit! caught", file: "app/controllers/users.rb", content: `User.create(params.permit!)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-api-graphql-introspection",
    domain: "api-security",
    kind: "code",
    vulnerability: "Unconditional GraphQL introspection / playground",
    positives: [
      { label: "introspection: true literal", file: "src/graphql.ts", content: `const cfg = { typeDefs, resolvers, introspection: true };`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Env-gated introspection", file: "src/graphql.ts", content: `const cfg = { typeDefs, resolvers, introspection: process.env.NODE_ENV !== "production" };` },
    ],
    edges: [
      { label: "Python graphiql=True caught", file: "app/schema.py", content: `GraphQLView.as_view(graphiql=True)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-api-graphql-no-depth-limit",
    domain: "api-security",
    kind: "code",
    vulnerability: "ApolloServer without query depth/complexity limits",
    positives: [
      { label: "new ApolloServer without validationRules", file: "src/graphql.ts", content: `const server = new ApolloServer({\n  typeDefs,\n  resolvers,\n});`, expectedLine: 1 },
    ],
    negatives: [
      { label: "ApolloServer with depthLimit validationRules", file: "src/graphql.ts", content: `const server = new ApolloServer({\n  typeDefs,\n  validationRules: [depthLimit(5)],\n});` },
    ],
    edges: [
      { label: "EnvelopArmor guard skipped", file: "src/graphql.ts", content: `const armor = new EnvelopArmor();\nconst server = new ApolloServer({ typeDefs, plugins: [armor] });`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-redos-dynamic-regex",
    domain: "api-security",
    kind: "code",
    vulnerability: "ReDoS via user-controlled RegExp construction",
    positives: [
      { label: "new RegExp(req.query.q)", file: "src/search.ts", content: `const re = new RegExp(req.query.q);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Escaped RegExp input", file: "src/search.ts", content: `const re = new RegExp(escapeRegExp(req.query.q));` },
    ],
    edges: [
      { label: "Python re.compile(request.args['q']) caught", file: "app/search.py", content: `pat = re.compile(request.args["q"])`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-info-stack-or-debug-exposure",
    domain: "api-security",
    kind: "code",
    vulnerability: "Raw stack trace in HTTP response or unconditional DEBUG=True",
    positives: [
      { label: "res.json({ stack: err.stack })", file: "src/errors.ts", content: `res.status(500).json({ error: err.message, stack: err.stack });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Generic error response", file: "src/errors.ts", content: `res.status(500).json({ error: "Internal server error", requestId });` },
    ],
    edges: [
      { label: "IsDevelopment()-guarded UseDeveloperExceptionPage skipped", file: "src/Program.cs", content: `if (app.Environment.IsDevelopment()) {\n  app.UseDeveloperExceptionPage();\n}`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-api-unbounded-body-limit",
    domain: "api-security",
    kind: "code",
    vulnerability: "Excessively large HTTP request body limit",
    positives: [
      { label: "express.json limit 500mb", file: "src/app.ts", content: `app.use(express.json({ limit: "500mb" }));`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Tight 100kb JSON limit", file: "src/app.ts", content: `app.use(express.json({ limit: "100kb" }));` },
    ],
    edges: [
      { label: "Nginx client_max_body_size 0 caught", file: "nginx.conf", content: `client_max_body_size 0;`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-api-sensitive-object-exposure",
    domain: "api-security",
    kind: "code",
    vulnerability: "Password hash / MFA secret serialized in API JSON response",
    positives: [
      { label: "res.json returning passwordHash", file: "src/users.ts", content: `res.json({ id: u.id, email: u.email, passwordHash: u.passwordHash });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe public DTO response", file: "src/users.ts", content: `res.json({ id: u.id, email: u.email, displayName: u.displayName });` },
    ],
    edges: [
      { label: "NextResponse.json exposing totpSecret caught", file: "src/route.ts", content: `return NextResponse.json({ totpSecret: user.totpSecret });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-api-webhook-missing-sig-verify",
    domain: "api-security",
    kind: "code",
    vulnerability: "Webhook parses body without HMAC signature verification",
    positives: [
      { label: "Unverified Stripe webhook handler", file: "src/routes/stripe-webhook.ts", content: `export async function POST(req: Request) {\n  const event = await req.json();\n  await activatePlan(event.data);\n}`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Verified stripe.webhooks.constructEvent", file: "src/routes/stripe-webhook.ts", content: `export async function POST(req: Request) {\n  const sig = req.headers.get("stripe-signature");\n  const event = stripe.webhooks.constructEvent(raw, sig, secret);\n}` },
    ],
    edges: [
      { label: "Non-webhook file unaffected", file: "src/routes/profile.ts", content: `const body = await req.json();`, expectHit: false },
      { label: "Webhook with verifyGitLabToken guard skipped", file: "src/routes/gitlab-webhook.ts", content: `if (!verifyGitLabToken(hdr)) return 401;\nconst payload = JSON.parse(rawBody);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-api-jwt-query-param-accepted",
    domain: "api-security",
    kind: "code",
    vulnerability: "JWT / Bearer token accepted via URL query parameter",
    positives: [
      { label: "ExtractJwt.fromUrlQueryParameter", file: "src/passport.ts", content: `jwtFromRequest: ExtractJwt.fromUrlQueryParameter("token"),`, expectedLine: 1 },
    ],
    negatives: [
      { label: "ExtractJwt.fromAuthHeaderAsBearerToken", file: "src/passport.ts", content: `jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),` },
    ],
    edges: [
      { label: "jwt.verify(req.query.token, key) caught", file: "src/auth.ts", content: `jwt.verify(req.query.token, key, { algorithms: ["HS256"] });`, expectHit: true },
    ],
  },

  // ── DOMAIN 7: SSRF & FILESYSTEM SECURITY (10 rules) ──────────────────────
  {
    ruleId: "sec-config-dotnet-debug-errors-exposed",
    domain: "api-security",
    kind: "code",
    vulnerability: "ASP.NET Web.config debug compilation or customErrors Off",
    positives: [
      { label: "compilation debug=true", file: "Web.config", content: `<configuration><system.web><compilation debug="true" targetFramework="4.8" /></system.web></configuration>`, expectedLine: 1 },
      { label: "customErrors mode=Off", file: "Web.config", content: `<customErrors mode="Off" />`, expectedLine: 1 },
    ],
    negatives: [
      { label: "compilation debug=false", file: "Web.config", content: `<compilation debug="false" targetFramework="4.8" />` },
      { label: "customErrors RemoteOnly", file: "Web.config", content: `<customErrors mode="RemoteOnly" />` },
    ],
    edges: [
      { label: "Commented customErrors Off ignored", file: "Web.config", content: `<!-- <customErrors mode="Off" /> -->`, expectHit: false },
      { label: "Debug false with debug symbol suffix ignored", file: "Web.config", content: `<compilation debug="false" />`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-ssrf-dotnet-httpclient",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "ASP.NET Core SSRF via HttpClient URL from request input",
    positives: [
      { label: "GetStringAsync(Request.Query['url'])", file: "Controllers/PreviewController.cs", content: `var body = await _client.GetStringAsync(Request.Query["url"]);`, expectedLine: 1 },
      { label: "GetAsync with interpolated Request input", file: "Controllers/PreviewController.cs", content: `var resp = await _client.GetAsync($"{baseUrl}{Request.Query["path"]}");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "HttpClient receives validated absolute allow-listed URI", file: "Controllers/PreviewController.cs", content: `var body = await _client.GetStringAsync(approvedUri);` },
      { label: "Guarded by IsAllowedUri helper (FP regression)", file: "Controllers/PreviewController.cs", content: `if (!IsAllowedUri(Request.Query["url"])) return BadRequest();\nvar body = await _client.GetStringAsync(Request.Query["url"]);` },
    ],
    edges: [
      { label: "PostAsync with request header URL caught", file: "Controllers/PreviewController.cs", content: `await _client.PostAsync(HttpContext.Request.Headers["X-Target-Url"], content);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-ssrf-outbound-request",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Outbound HTTP SSRF from request parameter",
    positives: [
      { label: "Node fetch(req.body.url) unvalidated", file: "src/proxy.ts", content: `const resp = await fetch(req.body.url);`, expectedLine: 1 },
      { label: "Python requests.get(request.args['url'])", file: "app/proxy.py", content: `r = requests.get(request.args["url"])`, expectedLine: 1 },
      { label: "PHP file_get_contents($_GET['url'])", file: "src/proxy.php", content: `$body = file_get_contents($_GET["url"]);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Static trusted API URL", file: "src/proxy.ts", content: `const resp = await fetch("https://api.stripe.com/v1/prices");` },
    ],
    edges: [
      { label: "Guarded by validateOutboundUrl skipped", file: "src/proxy.ts", content: `validateOutboundUrl(req.body.url);\nconst resp = await fetch(req.body.url);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-ssrf-metadata-endpoint",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Direct plaintext call to cloud metadata service (169.254.169.254)",
    positives: [
      { label: "Direct fetch to 169.254.169.254", file: "src/meta.ts", content: `const r = await fetch("http://169.254.169.254/latest/meta-data/iam/");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "AWS SDK default credential provider", file: "src/meta.ts", content: `const client = new S3Client({ region: "us-east-1" });` },
    ],
    edges: [
      { label: "Metadata IP inside SSRF blocklist skipped", file: "src/ssrf.ts", content: `const blockedIps = ["http://169.254.169.254"];`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-ssrf-headless-browser-url",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Headless browser page.goto / page.setContent / wkhtmltopdf SSRF",
    positives: [
      { label: "page.goto(req.query.url)", file: "src/pdf.ts", content: `await page.goto(req.query.url);`, expectedLine: 1 },
      { label: "page.setContent(req.body.html)", file: "src/pdf.ts", content: `await page.setContent(req.body.html);`, expectedLine: 1 },
      { label: "Python pdfkit.from_url(request.args)", file: "app/pdf.py", content: `pdfkit.from_url(request.args["url"], "out.pdf")`, expectedLine: 1 },
    ],
    negatives: [
      { label: "page.goto on static internal template", file: "src/pdf.ts", content: `await page.goto("https://docs.internal.example/report");` },
    ],
    edges: [
      { label: "Guarded by isSafeUrl skipped", file: "src/pdf.ts", content: `if (!isSafeUrl(req.query.url)) throw new Error("blocked");\nawait page.goto(req.query.url);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-path-traversal-dotnet-request-file",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "ASP.NET Core path traversal via request-controlled file path",
    positives: [
      { label: "Path.Combine with Request.Query['file']", file: "Controllers/FilesController.cs", content: `var content = File.ReadAllText(Path.Combine(root, Request.Query["file"]));`, expectedLine: 1 },
      { label: "PhysicalFile with request input", file: "Controllers/FilesController.cs", content: `return PhysicalFile(Request.Query["path"], "application/octet-stream");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Server-generated safe file path", file: "Controllers/FilesController.cs", content: `var content = File.ReadAllText(Path.Combine(root, storedFileName));` },
      { label: "GetFullPath containment guard nearby skipped", file: "Controllers/FilesController.cs", content: `var full = Path.GetFullPath(Request.Query["file"]);\nif (!full.StartsWith(root)) return BadRequest();\nreturn PhysicalFile(full, "text/plain");` },
    ],
    edges: [
      { label: "new FileStream with Request.Form caught", file: "Controllers/FilesController.cs", content: `using var stream = new FileStream(Request.Form["file"], FileMode.Open);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-path-traversal",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Path traversal via unvalidated request filename",
    positives: [
      { label: "Node fs.readFileSync with req.params.file", file: "src/files.ts", content: `const data = fs.readFileSync(path.join(UPLOAD_DIR, req.params.file));`, expectedLine: 1 },
      { label: "Python open(os.path.join(..., request.args['f']))", file: "app/files.py", content: `data = open(os.path.join(BASE_DIR, request.args["f"])).read()`, expectedLine: 1 },
      { label: "PHP file_get_contents($_GET['file'])", file: "src/files.php", content: `$data = file_get_contents($_GET["file"]);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Static file read", file: "src/files.ts", content: `const data = fs.readFileSync(path.join(UPLOAD_DIR, "logo.png"));` },
    ],
    edges: [
      { label: "Guarded by path.basename skipped", file: "src/files.ts", content: `const safe = path.basename(req.params.file);\nconst data = fs.readFileSync(path.join(UPLOAD_DIR, safe));`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-file-zip-slip",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Zip Slip unsafe archive extraction",
    positives: [
      { label: "Python tar.extractall() unfiltered", file: "app/archive.py", content: `tar.extractall(dest_dir)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Python 3.12+ filter='data' safe", file: "app/archive.py", content: `tar.extractall(dest_dir, filter="data")` },
    ],
    edges: [
      { label: "adm-zip extractAllTo() caught", file: "src/zip.ts", content: `zip.extractAllTo(outDir, true);`, expectHit: true },
      { label: "Non-archive spec.extract(data) ignored", file: "src/transport.ts", content: `const extracted = spec.extract(data);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-file-php-lfi-rfi",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "PHP Local / Remote File Inclusion",
    positives: [
      { label: "include $_GET['page']", file: "src/index.php", content: `include($_GET["page"] . ".php");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Allow-list mapped template include", file: "src/index.php", content: `include($ALLOWED_PAGES[$key]);` },
    ],
    edges: [
      { label: "require_once $_POST['tpl'] caught", file: "src/index.php", content: `require_once $_POST["tpl"];`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-file-unsafe-temp-file",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Insecure temporary file creation (mktemp / File.createTempFile / fixed /tmp)",
    positives: [
      { label: "Python tempfile.mktemp()", file: "app/tmp.py", content: `tmp_path = tempfile.mktemp(suffix=".csv")`, expectedLine: 1 },
      { label: "Java File.createTempFile()", file: "src/Export.java", content: `File tmp = File.createTempFile("exp", ".csv");`, expectedLine: 1 },
      { label: "Node hardcoded /tmp writeFileSync", file: "src/export.ts", content: `fs.writeFileSync("/tmp/report.csv", data);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Safe Python NamedTemporaryFile", file: "app/tmp.py", content: `with tempfile.NamedTemporaryFile(delete=True) as f: pass` },
      { label: "Safe Java Files.createTempFile with PosixFilePermissions", file: "src/Export.java", content: `Path p = Files.createTempFile("exp", ".csv", ownerOnlyAttr);` },
    ],
    edges: [
      { label: "C mktemp() caught", file: "src/io.c", content: `char *p = mktemp(tmpl);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-file-world-writable-chmod",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "World-writable file permissions (chmod 777 / 0o777)",
    positives: [
      { label: "fs.chmodSync 0o777", file: "src/setup.ts", content: `fs.chmodSync(secretPath, 0o777);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Least-privilege 0o600", file: "src/setup.ts", content: `fs.chmodSync(secretPath, 0o600);` },
    ],
    edges: [
      { label: "Shell chmod -R 777 caught", file: "scripts/init.sh", content: `chmod -R 777 /var/app/data`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-file-upload-original-filename",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "File upload persisted under untrusted client originalname",
    positives: [
      { label: "Multer cb(null, file.originalname)", file: "src/upload.ts", content: `filename: (_req, file, cb) => cb(null, file.originalname),`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Server-generated randomUUID filename", file: "src/upload.ts", content: `filename: (_req, _file, cb) => cb(null, randomUUID() + ".bin"),` },
    ],
    edges: [
      { label: "PHP move_uploaded_file with $_FILES['f']['name'] caught", file: "src/upload.php", content: `move_uploaded_file($tmp, "/uploads/" . $_FILES["f"]["name"]);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-file-express-static-root",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "express.static serving project root / __dirname",
    positives: [
      { label: "express.static('.')", file: "src/server.ts", content: `app.use(express.static("."));`, expectedLine: 1 },
    ],
    negatives: [
      { label: "express.static dedicated public dir", file: "src/server.ts", content: `app.use(express.static(path.join(__dirname, "public"), { dotfiles: "deny" }));` },
    ],
    edges: [
      { label: "express.static(process.cwd()) caught", file: "src/server.ts", content: `app.use(express.static(process.cwd()));`, expectHit: true },
    ],
  },

  // ── DOMAIN 8: DESERIALIZATION & XML SECURITY (9 rules) ───────────────────
  {
    ruleId: "sec-fileupload-dotnet-client-filename",
    domain: "ssrf-filesystem",
    kind: "code",
    vulnerability: "Client-supplied IFormFile.FileName used in server write path",
    positives: [
      { label: "Path.Combine with file.FileName", file: "src/Upload.cs", content: `var target = Path.Combine(uploadDir, file.FileName);`, expectedLine: 1 },
      { label: "File.Create with formFile.FileName", file: "src/Upload.cs", content: `using var stream = System.IO.File.Create(Path.Combine(uploadDir, formFile.FileName));`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Server-generated random filename", file: "src/Upload.cs", content: `var target = Path.Combine(uploadDir, Path.GetRandomFileName());` },
      { label: "Guid filename with metadata-only original name", file: "src/Upload.cs", content: `var original = file.FileName;\nvar target = Path.Combine(uploadDir, Guid.NewGuid().ToString("N"));` },
    ],
    edges: [
      { label: "Two-step client filename variable caught", file: "src/Upload.cs", content: `var name = file.FileName;\nvar target = Path.Combine(uploadDir, name);`, expectHit: true },
      { label: "Client filename stored but not used in path sink ignored", file: "src/Upload.cs", content: `var original = file.FileName;\nvar target = Path.Combine(uploadDir, safeId);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-deser-python-pickle-yaml",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Python unsafe pickle / yaml.load deserialization",
    positives: [
      { label: "pickle.loads(raw)", file: "app/cache.py", content: `obj = pickle.loads(raw_bytes)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "yaml.safe_load", file: "app/cache.py", content: `cfg = yaml.safe_load(raw_yaml)` },
    ],
    edges: [
      { label: "yaml.load with SafeLoader allowed", file: "app/cache.py", content: `cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-deser-php-java-dotnet-ruby",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Unsafe native deserialization (PHP/Java/.NET/Ruby)",
    positives: [
      { label: "PHP unserialize($cookie)", file: "src/state.php", content: `$data = unserialize($_COOKIE["state"]);`, expectedLine: 1 },
      { label: "Java ObjectInputStream", file: "src/Loader.java", content: `var ois = new ObjectInputStream(inputStream);`, expectedLine: 1 },
      { label: "Ruby Marshal.load", file: "app/cache.rb", content: `obj = Marshal.load(raw)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "PHP unserialize with allowed_classes => false", file: "src/state.php", content: `$data = unserialize($raw, ["allowed_classes" => false]);` },
      { label: "Ruby YAML.safe_load", file: "app/cache.rb", content: `obj = YAML.safe_load(raw)` },
    ],
    edges: [
      { label: ".NET TypeNameHandling.All caught", file: "src/Json.cs", content: `new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-deser-js-unsafe-lib",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Unsafe JS deserialization (node-serialize / DEFAULT_FULL_SCHEMA)",
    positives: [
      { label: "node-serialize require", file: "src/state.ts", content: `const serialize = require("node-serialize");`, expectedLine: 1 },
    ],
    negatives: [
      { label: "JSON.parse safe", file: "src/state.ts", content: `const data = JSON.parse(raw);` },
    ],
    edges: [
      { label: "js-yaml DEFAULT_FULL_SCHEMA caught", file: "src/cfg.ts", content: `yaml.load(text, { schema: yaml.DEFAULT_FULL_SCHEMA });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-deser-java-snakeyaml-xstream",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Java SnakeYAML / XStream / Kryo unsafe deserialization",
    positives: [
      { label: "new Yaml() default constructor", file: "src/Cfg.java", content: `Yaml yaml = new Yaml();`, expectedLine: 1 },
      { label: "Kryo setRegistrationRequired(false)", file: "src/Ser.java", content: `kryo.setRegistrationRequired(false);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "new Yaml(new SafeConstructor(...))", file: "src/Cfg.java", content: `Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));` },
      { label: "Kryo setRegistrationRequired(true)", file: "src/Ser.java", content: `kryo.setRegistrationRequired(true);` },
    ],
    edges: [
      { label: "new XStream() without allowTypes caught", file: "src/Xml.java", content: `XStream xs = new XStream();\nObject o = xs.fromXML(input);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-deser-python-torch-joblib",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Unsafe ML model deserialization (torch.load / joblib.load)",
    positives: [
      { label: "torch.load without weights_only=True", file: "app/ml.py", content: `model = torch.load(checkpoint_path)`, expectedLine: 1 },
    ],
    negatives: [
      { label: "torch.load with weights_only=True", file: "app/ml.py", content: `model = torch.load(checkpoint_path, weights_only=True)` },
    ],
    edges: [
      { label: "numpy.load allow_pickle=True caught", file: "app/ml.py", content: `arr = np.load(path, allow_pickle=True)`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xxe-xml-parser",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "XML External Entity (XXE) injection",
    positives: [
      { label: "lxml resolve_entities=True", file: "app/xml.py", content: `parser = etree.XMLParser(resolve_entities=True)`, expectedLine: 1 },
      { label: "PHP LIBXML_NOENT", file: "src/xml.php", content: `$dom->loadXML($xml, LIBXML_NOENT);`, expectedLine: 1 },
      { label: ".NET DtdProcessing.Parse", file: "src/Xml.cs", content: `var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Java DocumentBuilderFactory disallow-doctype-decl", file: "src/Xml.java", content: `var dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);` },
      { label: "Java DocumentBuilderFactory hardened 8 lines later (FP regression)", file: "src/Xml.java", content: `var dbf = DocumentBuilderFactory.newInstance();\ndbf.setNamespaceAware(true);\ndbf.setValidating(false);\ndbf.setIgnoringComments(true);\ndbf.setIgnoringElementContentWhitespace(true);\ndbf.setCoalescing(true);\ndbf.setExpandEntityReferences(false);\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);` },
    ],
    edges: [
      { label: "Unconfigured Java DocumentBuilderFactory caught", file: "src/Xml.java", content: `var dbf = DocumentBuilderFactory.newInstance();\nvar doc = dbf.newDocumentBuilder().parse(stream);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xml-python-stdlib-parser",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Python stdlib xml.etree/minidom vulnerable to XXE/XML bomb",
    positives: [
      { label: "import xml.etree.ElementTree", file: "app/parser.py", content: `import xml.etree.ElementTree as ET`, expectedLine: 1 },
    ],
    negatives: [
      { label: "import defusedxml.ElementTree", file: "app/parser.py", content: `import defusedxml.ElementTree as ET` },
    ],
    edges: [
      { label: "from xml.dom.minidom import parseString caught", file: "app/parser.py", content: `from xml.dom.minidom import parseString`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-xml-xslt-untrusted",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: "Unsafe XSLT transformation (script extensions / unsecured TransformerFactory)",
    positives: [
      { label: "PHP XSLTProcessor registerPHPFunctions()", file: "src/xsl.php", content: `$proc->registerPHPFunctions();`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Java TransformerFactory with FEATURE_SECURE_PROCESSING", file: "src/Xsl.java", content: `var tf = TransformerFactory.newInstance();\ntf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);` },
    ],
    edges: [
      { label: ".NET XsltSettings EnableScript = true caught", file: "src/Xsl.cs", content: `var settings = new XsltSettings { EnableScript = true };`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-deser-dotnet-json-typename",
    domain: "deserialization-xml",
    kind: "code",
    vulnerability: ".NET SimpleTypeResolver / AssemblyNameHandling / DataContractResolver RCE",
    positives: [
      { label: "new SimpleTypeResolver()", file: "src/LegacyJson.cs", content: `var ser = new JavaScriptSerializer(new SimpleTypeResolver());`, expectedLine: 1 },
      { label: "Custom DataContractResolver", file: "src/XmlSer.cs", content: `var settings = new DataContractSerializerSettings { DataContractResolver = new CustomResolver() };`, expectedLine: 1 },
    ],
    negatives: [
      { label: "System.Text.Json.JsonSerializer", file: "src/Json.cs", content: `var dto = JsonSerializer.Deserialize<OrderDto>(payload);` },
    ],
    edges: [
      { label: "Commented SimpleTypeResolver ignored", file: "src/LegacyJson.cs", content: `// var ser = new JavaScriptSerializer(new SimpleTypeResolver());`, expectHit: false },
    ],
  },

  // ── DOMAIN 9: BUSINESS LOGIC & CONCURRENCY (6 rules) ─────────────────────
  {
    ruleId: "sec-biz-client-trusted-price",
    domain: "business-logic",
    kind: "code",
    vulnerability: "Client-supplied price/amount passed to payment charge",
    positives: [
      { label: "paymentIntents.create({ amount: req.body.amount })", file: "src/checkout.ts", content: `await stripe.paymentIntents.create({ amount: req.body.amount, currency: "usd" });`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Server-computed totalCents", file: "src/checkout.ts", content: `await stripe.paymentIntents.create({ amount: serverTotalCents, currency: "usd" });` },
    ],
    edges: [
      { label: "charges.create with req.body.price caught", file: "src/checkout.ts", content: `await stripe.charges.create({ price: req.body.price });`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-biz-fail-open-auth-catch",
    domain: "business-logic",
    kind: "code",
    vulnerability: "Fail-open catch/except block in auth/verification",
    positives: [
      { label: "catch block calls next() after jwt.verify", file: "src/auth.ts", content: `try {\n  jwt.verify(token, key, { algorithms: ["RS256"] });\n} catch (e) {\n  return next();\n}`, expectedLine: 3 },
    ],
    negatives: [
      { label: "Fail-closed 401 response in catch", file: "src/auth.ts", content: `try {\n  jwt.verify(token, key, { algorithms: ["RS256"] });\n} catch (e) {\n  return res.status(401).json({ error: "unauthorized" });\n}` },
    ],
    edges: [
      { label: "Non-auth catch block ignored", file: "src/metrics.ts", content: `try {\n  sendTelemetry();\n} catch (e) {\n  return true;\n}`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-biz-non-atomic-balance-check",
    domain: "business-logic",
    kind: "code",
    vulnerability: "TOCTOU race condition in balance/credit deduction",
    positives: [
      { label: "Non-atomic balance check and subtract", file: "src/wallet.ts", content: `if (wallet.balance >= amount) {\n  wallet.balance -= amount;\n  await save(wallet);\n}`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Inside prisma.$transaction lock", file: "src/wallet.ts", content: `await prisma.$transaction(async (tx) => {\n  if (wallet.balance >= amount) {\n    wallet.balance -= amount;\n  }\n});` },
    ],
    edges: [
      { label: "Read-only balance check without deduction ignored", file: "src/wallet.ts", content: `const canAfford = wallet.balance >= amount;`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-biz-prototype-unsafe-object-assign",
    domain: "business-logic",
    kind: "code",
    vulnerability: "Unvalidated Object.assign(entity, req.body)",
    positives: [
      { label: "Object.assign(user, req.body)", file: "src/profile.ts", content: `Object.assign(user, req.body);`, expectedLine: 1 },
    ],
    negatives: [
      { label: "Explicit field pick", file: "src/profile.ts", content: `user.displayName = parsed.displayName;` },
    ],
    edges: [
      { label: "Cloning into empty object skipped", file: "src/profile.ts", content: `const copy = Object.assign({}, req.body);`, expectHit: false },
    ],
  },
  {
    ruleId: "sec-biz-unsafe-integer-money",
    domain: "business-logic",
    kind: "code",
    vulnerability: "Unchecked negative/NaN financial amount from req.body",
    positives: [
      { label: "Number(req.body.transferAmount) without bounds check", file: "src/transfer.ts", content: `const amt = Number(req.body.transferAmount);\nawait debit(userId, amt);`, expectedLine: 1 },
      { label: "z.number().int() without .positive() still allows negatives", file: "src/pay.ts", content: `const schema = z.object({ amount: z.number().int() });\nconst amt = Number(req.body.amount);`, expectedLine: 2 },
    ],
    negatives: [
      { label: "Bounded with > 0 and isSafeInteger", file: "src/transfer.ts", content: `const amt = Number(req.body.transferAmount);\nif (!Number.isSafeInteger(amt) || amt <= 0) throw new Error("invalid");` },
      { label: "Zod schema with .positive() guard", file: "src/pay.ts", content: `const schema = z.object({ amount: z.number().int().positive() });\nconst amt = Number(req.body.amount);` },
    ],
    edges: [
      { label: "parseFloat(req.body.refundAmount) without guard caught", file: "src/refund.ts", content: `const r = parseFloat(req.body.refundAmount);`, expectHit: true },
    ],
  },
  {
    ruleId: "sec-biz-empty-catch-security",
    domain: "business-logic",
    kind: "code",
    vulnerability: "Swallowed empty catch/except after security/payment call",
    positives: [
      { label: "Empty catch after verifySignature (TS)", file: "src/pay.ts", content: `try {\n  await verifySignature(req);\n} catch {}`, expectedLine: 3 },
      { label: "Python except: pass after authorize_user", file: "app/auth.py", content: `try:\n  authorize_user(req)\nexcept Exception: pass`, expectedLine: 3 },
    ],
    negatives: [
      { label: "Explicit error handling in catch", file: "src/pay.ts", content: `try {\n  await verifySignature(req);\n} catch (err) { logger.error(err); return res.status(401).end(); }` },
      { label: "Unrelated authorName identifier near catch {} (FP regression)", file: "src/ui.ts", content: `const authorName = getAuthor();\ntry { render(authorName); } catch {}` },
    ],
    edges: [
      { label: "Empty catch on unrelated UI focus call ignored", file: "src/ui.ts", content: `try {\n  inputEl.focus();\n} catch {}`, expectHit: false },
    ],
  },
];
