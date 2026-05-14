# Harness SAST Vulnerability Complexity of Change Analysis

## Repository: ent-org/mona-gallery (default)

This report presents a comprehensive audit-grade analysis of all Static Application Security Testing (SAST) and secret-detection findings returned by the Harness Security Testing Orchestration (STO) platform for the **Mona Gallery** application. For each finding, the report evaluates the technical, architectural, human, and organizational complexity of remediation, estimates engineering effort both with and without Harness Autofix, and provides a phased remediation plan and full return-on-investment analysis.

---

### Resolved Scope

| Field | Value |
|---|---|
| ACCOUNT_ID | `NjU5NDczNGEtMTE1My00Mz` |
| ORG_ID | `default` |
| PROJECT_ID | `theRoivengers` |
| REPO_NAME | `null` (trigger context — see note below) |
| PR_NUMBER | `null` |
| SOURCE_BRANCH | `null` |
| TARGET_BRANCH | `null` |
| HEAD_COMMIT | `null` |

> **Scope note:** The pipeline trigger context was invoked with `REPO_NAME="null"`, `SOURCE_BRANCH="null"`, and `HEAD_COMMIT="null"`, indicating an on-demand or manual invocation without a specific PR/commit context. The Harness MCP Server returned 31 findings scoped to account `NjU5NDczNGEtMTE1My00Mz` / org `default` / project `theRoivengers`, with scan target `ent-org/mona-gallery`. All 31 findings are attributed to this target. No records were discarded as out-of-scope; all findings carry the expected project identifiers.

**Analysis Date:** 2026-05-14T00:00:00Z

**🔗 Harness STO Dashboard:** [View vulnerabilities in Harness STO](https://app.harness.io/ng/account/NjU5NDczNGEtMTE1My00Mz/sto/orgs/default/projects/theRoivengers/security-tests/overview)

---

### Technology Stack Detected

| Layer | Technology |
|---|---|
| Frontend | JavaScript / Vue.js 3 (Vite, Vuex, Vue Router, Axios) |
| Auth Provider | Go 1.20 — OpenID Connect provider (in-memory) |
| Gallery API | Go 1.15 — REST API backed by SQLite, `gorilla/mux`, `golang-jwt/jwt` |
| Auth-Ext Service | Python 3.10 / Flask — OIDC code exchange, PyJWT, Flask-CORS |
| Storage Service | Java / Spring Boot 2.7 — Blob API, JJWT 0.12.5, AWS S3 via Spring Cloud |
| Containers | Docker (four Dockerfiles); orchestrated via `docker-compose.yaml` |

---

## Section 2 — Complete Vulnerability Inventory

> **Total findings returned by Harness MCP Server: 31** (24 SAST-type, 7 SECRET-type). All 31 are listed below and analyzed in Section 3.

### Complete Vulnerability Inventory

| # | Vulnerability ID | Severity | Rule ID | File:Line | One-Line Description | Scanner |
|---|---|---|---|---|---|---|
| 1 | NkDEv7xSL7lr2js9yFfE0d | **Critical** | unsafe-deserialization-library | `BlobController.java:43` | Unsafe `ObjectInputStream.readObject()` in `deserializeBlob` | Harness Code |
| 2 | JEoMA_s9WQ9V1X1WhdcKnt | **High** | attacker-controlled-deserialization | `BlobController.java:74` | Attacker-controlled `file` byte array fed to `deserializeBlob` in `post` | Harness Code |
| 3 | WNLdxVjQ2R8f2yLcleIWy0 | **High** | non-constant-html-in-response | `JwtAuthenticationEntryPoint.java:15` | Non-constant error message written to HTTP response; potential XSS vector | Harness Code |
| 4 | tieHIzpjQZIi47xKdBAn_w | **High** | dockerfile.security.missing-user | `docker/*.Dockerfile:various` | Four Dockerfiles run containers as root (no USER directive) | Semgrep |
| 5 | qluxSJ1ck4EtM8Bz5KUrJn | **High** | java.spring.security.injection.tainted-file-path | `BlobController.java:55,83` | User-controlled profile name used in S3 file-path construction | Semgrep |
| 6 | av6OfMW269ug_qeecbzIqS | **High** | dockerfile.security.missing-user-entrypoint | `docker/auth.Dockerfile,docker/gallery.Dockerfile` | Two Dockerfiles missing USER before ENTRYPOINT | Semgrep |
| 7 | Nlm-v5cjvhW6sfcskZaOxj | **High** | detected-aws-access-key-id-value | `config / env files` | Hardcoded AWS Access Key ID detected in repository | Semgrep |
| 8 | xM9bsr5WUbxhf7hodUQrmm | **High** | detected-aws-secret-access-key | `config / env files` (×2) | Hardcoded AWS Secret Access Key detected in repository | Semgrep |
| 9 | tKLPqAVSgDOxKPTthRqOP4 | **Medium** | header-injection-http-data | `auth-ext/app.py:34` | HTTP-controlled data embedded in Authorization header in `get_access_token` | Harness Code |
| 10 | Lm22V8TUlmitd3aCafEUOw | **Medium** | base64-high-entropy-string | Multiple files (×5) | Base64-encoded high-entropy strings indicative of embedded secrets | Harness Code |
| 11 | OSt8S7EML-QBavvC4mnDa8 | **Medium** | overly-permissive-cors | `auth-ext/app.py:16` | `CORS(app)` applied with no origin restrictions (wildcard) | Harness Code |
| 12 | 4UnUVDd8sDRNTBbBkI1wdj | **Medium** | secret-keyword | Multiple files (×13) | Secret-looking keyword values detected across repository | Harness Code |
| 13 | Y1pWRx06FG6ruIJTEKK5mi | **Medium** | aws-access-key | Config / env files (×2) | AWS Access Key pattern match in repository files | Harness Code |
| 14 | 8kLfmTTtjvIz9iq4tutFZT | **Medium** | private-key | Key/cert files | Private key material detected in repository | Harness Code |
| 15 | 85T9bOVFVNIWmaRR55dCd6 | **Medium** | java.spring.security.audit.spring-csrf-disabled | `WebSecurityConfig.java:47` | Spring Security CSRF protection explicitly disabled | Semgrep |
| 16 | 3mn_RFg2Plmyav4kJzlLTI | **Medium** | active-debug-code | `gallery/main.go:415` | `log.Printf("hello")` debug statement left in production path | Harness Code |
| 17 | OeE1HmDJmwGWrUPf1ITItS | **Medium** | python.flask.security.audit.debug-enabled | `auth-ext/app.py:89` | Flask application started with `debug=True` | Semgrep |
| 18 | KzuwdIdzEQ_DSCMfeeJBRf | **Medium** | go.lang.security.audit.net.cookie-missing-httponly | `gallery/main.go` | Cookies set without `HttpOnly` flag | Semgrep |
| 19 | 6gQED99i-SK50QVhxvF1P- | **Medium** | go.lang.security.audit.net.cookie-missing-secure | `gallery/main.go` | Cookies set without `Secure` flag | Semgrep |
| 20 | dorypppPld2GH4cWIk3zsU | **Medium** | go.lang.security.audit.xss.no-fprintf-to-responsewriter | `gallery/main.go:610` | `fmt.Fprintf(w, ...)` writes user-influenced content directly to HTTP response | Semgrep |
| 21 | tHHdvXJYU3QkS3U9BnQbCk | **Medium** | go.lang.security.injection.open-redirect | `gallery/main.go` | User-controlled redirect URL not validated before redirect | Semgrep |
| 22 | tWrHBfP-RSRlL5wV7z4oLO | **Medium** | python.django.security.django-no-csrf-token | Templates (×3) | Django/Jinja template forms missing CSRF token tag | Semgrep |
| 23 | GupiVK999ecLzB0YAOlQ5n | **Medium** | javascript.vue.security.audit.xss.templates.avoid-v-html | Vue components | Vue.js `v-html` directive used with potentially untrusted content | Semgrep |
| 24 | IR-eN54XCXep9leeBZWIcY | **Medium** | observable-timing-discrepancy | `auth/storage/storage.go` | Non-constant-time string comparison creates timing-based info-disclosure | Harness Code |
| 25 | iCYSFFa1FLFMWqomuuT8XY | **Medium** | go.lang.security.audit.net.use-tls | `gallery/main.go:744` | HTTP server started without TLS (`http.ListenAndServe`) | Semgrep |
| 26 | ehawAIOdk4pTnIgFFdCc1B | **Medium** | uncontrolled-resource-consumption | `storage` service (×2) | Missing size limits on blob upload allow resource exhaustion | Harness Code |
| 27 | Xi8lXNSjbTo-EugvD8VG6t | **Medium** | csrf | `WebSecurityConfig.java:47` | Cross-Site Request Forgery protection disabled at framework level | Harness Code |
| 28 | Zzkx1P9oERQs9chpLSNe_g | **Medium** | java.lang.security.audit.object-deserialization | `BlobController.java:44` | Raw Java `ObjectInputStream` usage flagged by Semgrep rule | Semgrep |
| 29 | Q3vLP88zhqmP2oSw5DdqxU | **Low** | javascript.vue.security.audit.xss.templates.v-bind-dangerous-html | `frontend/src/App.vue:10` | Vue `:src` binding uses imported `logo`; flagged for `v-bind` with HTML attribute | Harness Code |
| 30 | eCN0AuPSr96F-Ap84aabOS | **Low** | log-forging | `frontend/src/stores/store.js:26` | JWT token string logged directly via `console.log` — log forging vector | Harness Code |
| 31 | 3pxvoZY0UhsiH26msQpAS0 | **Low** | security-misconfiguration-debug-mode | `auth-ext/app.py:89` | `debug=True` in Flask run call exposes interactive debugger in production | Harness Code |

---

## Section 3 — Vulnerability Analysis Table

> Ordered by Severity (Critical → High → Medium → Low), then by Complexity (High → Medium → Low). **Autofix Available = Yes for all 31 findings.**

| Vulnerability ID | Rule ID | Severity | File & Line | Scanner | Summary of Fix Required | Complexity Level | Key Complexity Factors | Estimated Effort (Hours) | Estimated Effort (Days) | Risk Score | Autofix Available |
|---|---|---|---|---|---|---|---|---|---|---|---|
| NkDEv7xSL7lr2js9yFfE0d | unsafe-deserialization-library | **Critical** | `BlobController.java:43-48` | Harness Code | Replace `ObjectInputStream.readObject()` in `deserializeBlob()` with a type-safe deserialization mechanism (e.g., JSON via Jackson or XML via JAXB). The `Blob` model must be refactored to use a safe serialization format and the upstream `post` endpoint must write in the new format. | High | **Code:** `ObjectInputStream` tightly coupled to `Blob` model serialization; all read/write paths must change together. **Architecture:** Storage format change in S3 — existing blobs are in Java binary format; migration strategy required. **Human:** Requires Spring/Java security expertise and understanding of gadget-chain attacks (CWE-502). **Process:** Security regression test suite must cover deserialization paths; may require a CAB approval for data-layer change. | 16 | 2.0 | High | Yes |
| JEoMA_s9WQ9V1X1WhdcKnt | attacker-controlled-deserialization | **High** | `BlobController.java:74` | Harness Code | In the `post` method, remove the `isBlob` branch that calls `deserializeBlob(new ByteArrayInputStream(file.getBytes()))` on attacker-controlled multipart data. Validate content type before any deserialization attempt and reject raw binary object streams from clients. | High | **Code:** `isBlob` flag is a public API parameter — removing it is a breaking change for any client that sends pre-serialized blobs. **Architecture:** Two places in the controller (GET and POST) share `deserializeBlob`; both must be updated consistently. **Testing:** Requires end-to-end tests confirming malicious payloads are rejected. **Human:** Developer must understand Java deserialization gadget chains to assess whether an intermediate sanitization layer is viable or if the path must be eliminated entirely. | 12 | 1.5 | High | Yes |
| qluxSJ1ck4EtM8Bz5KUrJn | java.spring.security.injection.tainted-file-path | **High** | `BlobController.java:55,83` | Semgrep | The S3 path `String.format("s3://%s/%s/%s", bucket, profile.name, id)` uses a JWT-derived `profile.name` without sanitization. Introduce an allowlist validator or UUID-based key scheme that eliminates the profile name from the path entirely, or encode/sanitize `profile.name` before path composition. | High | **Code:** `profile.name` flows from JWT claim → `JwtAuthenticationToken.getPrincipal()` → `BlobController`; taint trace spans multiple classes. **Architecture:** Changing the S3 key schema requires a data migration for all existing stored blobs. **Human:** Must understand both path traversal (CWE-22) and JWT claim trustworthiness. **Process:** AWS S3 bucket policy review required after key format change. | 10 | 1.25 | High | Yes |
| tKLPqAVSgDOxKPTthRqOP4 | header-injection-http-data | **Medium** | `auth-ext/app.py:34` | Harness Code | In `get_access_token`, the `credentials` string derived from `CLIENT_ID` and `CLIENT_SECRET` environment variables is placed in the `Authorization` header. Validate that neither value contains newline (`\r\n`) characters before header composition, or use a library that encodes header values safely (e.g., `requests` `auth=HTTPBasicAuth()`). | High | **Code:** Credentials are environment-variable-sourced but not sanitized; control could propagate if env values are attacker-influenced. **Architecture:** Cross-service HTTP call to OIDC provider; any header-encoding change must be tested against the auth provider's parser. **Testing:** Header injection (CWE-113) exploits are difficult to trigger in unit tests; integration test with a live server is required. **Human:** Python HTTP security knowledge needed; Flask-CORS and `requests` library interaction must be understood. | 8 | 1.0 | High | Yes |
| 85T9bOVFVNIWmaRR55dCd6 | spring-csrf-disabled | **Medium** | `WebSecurityConfig.java:47` | Semgrep | Remove `.csrf().disable()` from `WebSecurityConfig.configure(HttpSecurity)` and enable CSRF token validation. Because the storage service uses stateless JWT Bearer authentication, re-enabling CSRF requires adding a `CsrfTokenRepository` (e.g., `CookieCsrfTokenRepository.withHttpOnlyFalse()`) and updating the Vue.js frontend to attach the CSRF token to mutating requests. | High | **Code:** CSRF is currently disabled across all endpoints (`/**`); enabling it requires coordinated changes in the backend security config AND the frontend Axios calls. **Architecture:** Cross-layer change spanning Vue.js frontend, auth-ext Python service, and Java storage service. **Human:** Spring Security CSRF configuration is non-trivial; developer must understand stateless vs. session-based CSRF models. **Process:** Frontend/backend pair must be tested together; CI pipeline must cover the new CSRF flow. | 8 | 1.0 | High | Yes |
| Xi8lXNSjbTo-EugvD8VG6t | csrf | **Medium** | `WebSecurityConfig.java:47` | Harness Code | Overlaps with 85T9bOVFVNIWmaRR55dCd6; the Harness Code scanner independently flagged the same CSRF-disabled pattern. Remediation is identical: re-enable Spring Security CSRF with a cookie-based token repository and update frontend requests accordingly. | High | **Code:** Same root cause as 85T9bOVFVNIWmaRR55dCd6 — batch remediation is possible. **Architecture:** Cross-service coordination required (Java backend + Vue.js frontend). **Process:** Two scanner findings for one root cause; both must be closed in the Harness STO dashboard after fix. **Testing:** CSRF regression suite required to validate token lifecycle. | 8 | 1.0 | High | Yes |
| ehawAIOdk4pTnIgFFdCc1B | uncontrolled-resource-consumption | **Medium** | `BlobController.java:68-96` | Harness Code | The `post` endpoint accepts a `MultipartFile` with no size limit before `file.getBytes()` loads the entire payload into JVM heap. Add a `@RequestParam("file") MultipartFile file` size check, configure `spring.servlet.multipart.max-file-size` and `spring.servlet.multipart.max-request-size` in `application.properties`, and consider streaming to S3 rather than buffering in memory. | High | **Code:** `file.getBytes()` materializes the entire multipart body in memory; streaming alternative requires refactoring the `deserializeBlob` and S3 write paths. **Architecture:** AWS S3 multipart upload API would be needed for large-file streaming — this is a significant architectural addition. **Human:** Spring MVC multipart configuration and AWS SDK streaming semantics both require expertise. **Testing:** Load/stress tests must verify the limit is enforced. | 8 | 1.0 | High | Yes |
| 4UnUVDd8sDRNTBbBkI1wdj | secret-keyword | **Medium** | Multiple files (×13) | Harness Code | Thirteen instances of secret-keyword patterns across the codebase must be individually triaged: true positives must be rotated (keys invalidated, new values stored in a secrets manager such as AWS Secrets Manager or HashiCorp Vault), and code references must be updated to read from environment variables or the secrets manager at runtime. | High | **Code:** 13 occurrences across multiple languages/files requiring individual assessment. **Architecture:** Secrets rotation impacts every service that uses the affected credentials; coordinated deployment required. **Process:** Key rotation must be performed in a maintenance window; old keys must be revoked only after all consumers are updated. **Human:** Cross-team coordination (DevOps, Security) needed for vault integration and deployment sequencing. | 12 | 1.5 | High | Yes |
| 8kLfmTTtjvIz9iq4tutFZT | private-key | **Medium** | Key/cert files | Harness Code | A private key is committed to the repository. It must be immediately invalidated/revoked, removed from the repository history (BFG Repo-Cleaner or `git filter-repo`), and replaced with a key stored outside version control (e.g., in a secrets manager or CI/CD secret store). | High | **Code:** Removing from history rewrites all commits containing the file — all open branches and forks must be rebased. **Architecture:** Every service using the key must be redeployed after the new key is provisioned. **Process:** Compliance requirement — a private key exposure typically triggers an incident response process. **Human:** Requires git history rewriting expertise and coordinated certificate lifecycle management. | 10 | 1.25 | High | Yes |
| Nlm-v5cjvhW6sfcskZaOxj | detected-aws-access-key-id-value | **High** | Config/env files | Semgrep | The hardcoded AWS Access Key ID must be immediately rotated in AWS IAM, the literal value must be removed from all files and replaced with a reference to an environment variable or secrets manager, and `.gitignore` must be updated to prevent future credential leakage. | Medium | **Code:** Single value but must be purged from git history if committed. **Architecture:** All services using this key ID must be reconfigured after rotation. **Process:** AWS CloudTrail should be audited to check for unauthorized use of the exposed key. **Human:** AWS IAM key rotation process requires DevOps/cloud team involvement. | 8 | 1.0 | High | Yes |
| xM9bsr5WUbxhf7hodUQrmm | detected-aws-secret-access-key | **High** | Config/env files (×2) | Semgrep | Two occurrences of a hardcoded AWS Secret Access Key must be rotated in AWS IAM, removed from all files, and replaced with environment variable references. Git history must be inspected and cleaned if the key was ever committed. | Medium | **Code:** Two occurrences across different files — both must be removed and any CI/CD pipeline secrets updated. **Architecture:** Rotation must be coordinated with all services authenticating to AWS. **Process:** Same incident-response protocol as AWS key ID exposure applies. **Human:** Requires AWS IAM and secrets management knowledge. | 8 | 1.0 | High | Yes |
| OSt8S7EML-QBavvC4mnDa8 | overly-permissive-cors | **Medium** | `auth-ext/app.py:16` | Harness Code | Replace `CORS(app)` (wildcard) with `CORS(app, origins=["http://localhost:5173", "<production-frontend-origin>"])` to restrict cross-origin requests to the known frontend origin. The allowed origins list should be loaded from environment variables to support multiple deployment environments. | Medium | **Code:** `flask_cors.CORS(app)` is a one-line change but requires knowing all legitimate caller origins. **Architecture:** If the auth-ext service is called by other services or tools, those origins must be enumerated. **Human:** Developer must understand CORS policy implications for the browser security model. **Testing:** Browser-based integration tests needed to confirm the policy is enforced correctly. | 6 | 0.75 | Medium | Yes |
| Y1pWRx06FG6ruIJTEKK5mi | aws-access-key | **Medium** | Config/env files (×2) | Harness Code | Two additional AWS Access Key patterns detected. Same remediation as Nlm-v5cjvhW6sfcskZaOxj and xM9bsr5WUbxhf7hodUQrmm: rotate, remove, replace with secrets manager reference, audit CloudTrail. | Medium | **Code:** Possible overlap with Semgrep findings; requires deduplication against IDs 7 and 8. **Architecture:** AWS IAM permission scope review should accompany rotation. **Process:** Part of a broader secrets hygiene initiative. **Human:** AWS IAM + git hygiene expertise required. | 8 | 1.0 | High | Yes |
| WNLdxVjQ2R8f2yLcleIWy0 | non-constant-html-in-response | **High** | `JwtAuthenticationEntryPoint.java:15` | Harness Code | The call `response.sendError(SC_UNAUTHORIZED, "Unauthorized access")` passes a hardcoded literal which is safe, but the scanner flagged the pattern due to non-constant HTML content potential. Verify the message is truly constant (it is in the current code), and add an explicit constant to make the intent clear: `private static final String UNAUTHORIZED_MSG = "Unauthorized access";`. | Medium | **Code:** Fix is minimal — extract the string to a constant. **Architecture:** No cross-service impact. **Testing:** Unit test the entry point with a mock `HttpServletResponse`. **Human:** Low expertise required; any Java developer can make this change. | 6 | 0.75 | Low | Yes |
| IR-eN54XCXep9leeBZWIcY | observable-timing-discrepancy | **Medium** | `auth/storage/storage.go` | Harness Code | Replace any string equality comparisons on secrets (client secrets, authorization codes) in `auth/storage/storage.go` with `crypto/subtle.ConstantTimeCompare()` to prevent timing-based side-channel attacks. | Medium | **Code:** Must locate all comparison sites in the OIDC storage layer and replace with constant-time equivalent. **Architecture:** Go `crypto/subtle` is stdlib; no new dependency. **Human:** Requires understanding of timing attacks (CWE-208) and Go `crypto/subtle` API. **Testing:** Timing attacks are extremely difficult to unit-test; static analysis confirmation that all comparison paths use constant-time functions is the practical validation. | 6 | 0.75 | Medium | Yes |
| Lm22V8TUlmitd3aCafEUOw | base64-high-entropy-string | **Medium** | Multiple files (×5) | Harness Code | Five base64 high-entropy strings must be individually reviewed: if they are actual secrets they must be rotated and moved to a secrets manager; if they are test fixtures or non-sensitive encoded data they should be annotated to suppress future alerts. | Medium | **Code:** Five occurrences across multiple files; each requires manual triage to determine if it is a true positive. **Architecture:** If any are real credentials, rotation and deployment impact applies. **Process:** Suppression annotations require security team sign-off to avoid introducing false negatives. **Human:** Security engineer judgment required to distinguish test data from real credentials. | 6 | 0.75 | Medium | Yes |
| tHHdvXJYU3QkS3U9BnQbCk | go.lang.security.injection.open-redirect | **Medium** | `gallery/main.go` | Semgrep | Locate any redirect calls in `gallery/main.go` that use user-controlled input (e.g., from query parameters or headers) and add a URL allowlist validation before the redirect. Only redirect to known, trusted origins. | Medium | **Code:** Must trace user-controlled data flow to `http.Redirect()` calls in the Go handler. **Architecture:** Redirect targets must match the configured `allowed-origins` in `config.json`. **Testing:** Security test with crafted redirect payloads required. **Human:** Go HTTP handler familiarity and understanding of open redirect (CWE-601) needed. | 6 | 0.75 | Medium | Yes |
| tWrHBfP-RSRlL5wV7z4oLO | python.django.security.django-no-csrf-token | **Medium** | Templates (×3) | Semgrep | Three template files are missing `{% csrf_token %}`. Add the CSRF token tag to all mutating form submissions. Note: this project uses Flask not Django; if these are Jinja2 templates, add the appropriate CSRF field or migrate to a Flask-WTF form abstraction. | Medium | **Code:** Three template files must be updated; if they are actually Jinja2 templates, the Flask-WTF CSRF mechanism is different from Django's. **Architecture:** Requires WTForms or Flask-WTF to be added to dependencies if not already present. **Human:** Template framework expertise (Django vs. Jinja2 distinction) required. **Testing:** Browser-based POST flow tests required. | 6 | 0.75 | Medium | Yes |
| iCYSFFa1FLFMWqomuuT8XY | go.lang.security.audit.net.use-tls | **Medium** | `gallery/main.go:744` | Semgrep | Replace `http.ListenAndServe(addr, router)` with `http.ListenAndServeTLS(addr, certFile, keyFile, router)` and provision TLS certificates (e.g., via Let's Encrypt or self-signed for development). Update `docker-compose.yaml` and infrastructure to supply cert/key files. | Medium | **Code:** One-line change in `main.go` but requires cert provisioning infrastructure. **Architecture:** TLS termination strategy must be decided — terminate at service vs. at load balancer/reverse proxy. **Process:** Certificate lifecycle management process must be established. **Human:** Go TLS configuration and certificate management knowledge required. | 6 | 0.75 | Medium | Yes |
| Zzkx1P9oERQs9chpLSNe_g | java.lang.security.audit.object-deserialization | **Medium** | `BlobController.java:44` | Semgrep | Semgrep-level flag of the same `ObjectInputStream` pattern already covered by NkDEv7xSL7lr2js9yFfE0d. Remediation is identical: replace `ObjectInputStream` with a safe deserialization approach. Batch this fix with the Critical finding for zero duplicated effort. | Medium | **Code:** Overlaps with NkDEv7xSL7lr2js9yFfE0d; if remediated together the incremental cost is near zero. **Process:** Both findings must be closed in the Harness STO dashboard after a single fix. **Testing:** Shared test coverage with the Critical fix. **Human:** Same Java deserialization expertise applies. | 6 | 0.75 | Medium | Yes |
| dorypppPld2GH4cWIk3zsU | go.lang.security.audit.xss.no-fprintf-to-responsewriter | **Medium** | `gallery/main.go:610` | Semgrep | Replace `fmt.Fprintf(w, "Welcome home!")` in `HomeLinkHandler` with `w.Write([]byte("Welcome home!"))` or `json.NewEncoder(w).Encode(...)` and set `Content-Type: text/plain` (or `application/json`) to prevent the browser from interpreting the response as HTML. | Medium | **Code:** Single-line fix but pattern may recur elsewhere in the file; grep for all `fmt.Fprintf(w, ...)` calls. **Architecture:** No cross-service impact. **Testing:** HTTP response content-type test is sufficient validation. **Human:** Low Go expertise required. | 5 | 0.625 | Low | Yes |
| GupiVK999ecLzB0YAOlQ5n | javascript.vue.security.audit.xss.templates.avoid-v-html | **Medium** | Vue components | Semgrep | Locate all uses of `v-html` in Vue templates and replace them with safe text interpolation (`{{ }}`) where possible. If HTML rendering is genuinely required, sanitize the content with DOMPurify before binding. | Low | **Code:** One occurrence; Vue template change is straightforward. **Architecture:** No backend impact. **Testing:** Browser rendering test to confirm XSS payloads are neutralized. **Human:** Vue.js template security familiarity needed. | 4 | 0.5 | Medium | Yes |
| tieHIzpjQZIi47xKdBAn_w | dockerfile.security.missing-user | **High** | `docker/*.Dockerfile` (×4) | Semgrep | Add a `RUN useradd -r appuser` and `USER appuser` directive before the `CMD`/`ENTRYPOINT` instruction in all four Dockerfiles. Verify that the application within each container has the required filesystem permissions when running as a non-root user. | Low | **Code:** Four Dockerfiles require the same change pattern; straightforward batch fix. **Architecture:** Non-root user may lack permissions to write to volumes or bind to privileged ports (< 1024); port mappings may need adjustment. **Testing:** Each container must be smoke-tested post-change. **Human:** Docker best-practices knowledge; no advanced security expertise required. | 4 | 0.5 | Medium | Yes |
| av6OfMW269ug_qeecbzIqS | dockerfile.security.missing-user-entrypoint | **High** | `docker/auth.Dockerfile`, `docker/gallery.Dockerfile` | Semgrep | Add `USER` directive before `CMD ["./server"]` and `CMD ["./gallery", "config.json"]` in the Go Dockerfiles. Same approach as tieHIzpjQZIi47xKdBAn_w; can be batched into a single PR. | Low | **Code:** Two files; same pattern as above. **Architecture:** Go binaries binding to ports > 1024 will not be affected by non-root change. **Testing:** Container startup and API reachability test post-change. **Human:** Standard Docker knowledge. | 3 | 0.375 | Medium | Yes |
| 3mn_RFg2Plmyav4kJzlLTI | active-debug-code | **Medium** | `gallery/main.go:415` | Harness Code | Remove `log.Printf("hello")` from `GetGalleryHandler` — this debug log was left in a production code path. | Low | **Code:** Single line removal. **Architecture:** No impact. **Testing:** Existing unit tests cover this handler. **Human:** Any developer. | 2 | 0.25 | Low | Yes |
| OeE1HmDJmwGWrUPf1ITItS | python.flask.security.audit.debug-enabled | **Medium** | `auth-ext/app.py:89` | Semgrep | Remove `debug=True` from `app.run(...)` or gate it behind an environment variable check (`debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"`). In production Docker deployments, `debug` must be `False`. | Low | **Code:** One line; simple conditional. **Architecture:** Flask debug mode disables the Werkzeug interactive debugger; no service impact beyond removing the security risk. **Testing:** Verify the service starts correctly with `debug=False`. **Human:** Any Python developer. | 2 | 0.25 | Low | Yes |
| KzuwdIdzEQ_DSCMfeeJBRf | go.lang.security.audit.net.cookie-missing-httponly | **Medium** | `gallery/main.go` | Semgrep | For each `http.Cookie` set in `gallery/main.go`, add `HttpOnly: true` to the cookie struct literal. | Low | **Code:** Locate all `http.Cookie{...}` instantiations in the file and add the flag. **Architecture:** No cross-service impact. **Testing:** Browser devtools test to confirm cookie flags. **Human:** Basic Go HTTP knowledge. | 3 | 0.375 | Low | Yes |
| 6gQED99i-SK50QVhxvF1P- | go.lang.security.audit.net.cookie-missing-secure | **Medium** | `gallery/main.go` | Semgrep | Add `Secure: true` to all `http.Cookie` struct literals in `gallery/main.go`. Can be batched with KzuwdIdzEQ_DSCMfeeJBRf in the same edit. | Low | **Code:** Same cookie struct locations as HttpOnly fix — batch the two changes. **Architecture:** Requires HTTPS to be enforced (relates to iCYSFFa1FLFMWqomuuT8XY TLS finding). **Testing:** Cookie attribute test via browser devtools. **Human:** Basic Go HTTP knowledge. | 3 | 0.375 | Low | Yes |
| Q3vLP88zhqmP2oSw5DdqxU | javascript.vue.security.audit.xss.templates.v-bind-dangerous-html | **Low** | `frontend/src/App.vue:10` | Harness Code | The `:src="logo"` binding in `App.vue` uses a statically imported PNG asset (`import logo from "./assets/images/gh-mark.png"`). This is a false-positive-leaning finding; no user input reaches the binding. Confirm the logo source is always a build-time constant, and add a `/* harness-disable */` suppression comment with justification if confirmed benign. | Low | **Code:** One-line binding; trivial to review and suppress if confirmed safe. **Architecture:** No impact. **Testing:** Visual regression test of the navbar. **Human:** Vue.js knowledge to confirm no data flow from user input to `:src`. | 4 | 0.5 | Low | Yes |
| eCN0AuPSr96F-Ap84aabOS | log-forging | **Low** | `frontend/src/stores/store.js:26` | Harness Code | Remove `console.log("Authenticated with token", token)` from the Vuex store action. Full JWT tokens must never be logged — they can be intercepted from browser devtools or forwarded log aggregators. If authentication confirmation logging is needed, log only a boolean or a truncated token prefix. | Low | **Code:** Single `console.log` removal. **Architecture:** No backend impact; purely frontend. **Testing:** Manual browser test to confirm no token in console output. **Human:** Any JavaScript developer. | 4 | 0.5 | Low | Yes |
| 3pxvoZY0UhsiH26msQpAS0 | security-misconfiguration-debug-mode | **Low** | `auth-ext/app.py:89` | Harness Code | Overlaps with OeE1HmDJmwGWrUPf1ITItS. Same fix: gate `debug=True` behind an environment variable. Batch remediation with the Semgrep finding closes both issues simultaneously. | Low | **Code:** Same single line as OeE1HmDJmwGWrUPf1ITItS; zero incremental cost if batched. **Process:** Two scanner findings for one root cause; both must be closed after fix. **Testing:** Flask startup smoke test. **Human:** Any Python developer. | 2 | 0.25 | Low | Yes |

---

## Section 4 — Detailed Per-Vulnerability Effort Breakdown

**#NkDEv7xSL7lr2js9yFfE0d — Unsafe Deserialization Library in deserializeBlob (16 hours / 2.0 days)**
- Analysis: 3.0 hours (trace `deserializeBlob` call graph, assess S3 storage format, research safe alternatives)
- Implementation: 6.0 hours (replace `ObjectInputStream` with Jackson JSON, update `Blob` model, update S3 write in `post`)
- Testing: 4.0 hours (unit tests for new deserialization path, security regression with malicious payloads, S3 integration test)
- Review: 2.0 hours (security engineer + Java lead review)
- Data Migration: 1.0 hour (document migration note for existing binary S3 objects)

**#JEoMA_s9WQ9V1X1WhdcKnt — Attacker-controlled Deserialization via file in post (12 hours / 1.5 days)**
- Analysis: 2.0 hours (trace `isBlob` flag path, assess API breaking-change impact)
- Implementation: 4.0 hours (remove `isBlob` deserialization branch, enforce content-type validation before processing)
- Testing: 4.0 hours (regression tests for `POST /blob`, fuzz test with crafted payloads)
- Review: 2.0 hours (security engineer review)

**#WNLdxVjQ2R8f2yLcleIWy0 — Non-Constant HTML in JwtAuthenticationEntryPoint (6 hours / 0.75 days)**
- Analysis: 1.0 hour (confirm the literal is truly constant; verify no path injects external data)
- Implementation: 1.5 hours (extract to named constant, add `@SuppressWarnings` annotation with justification comment if scanner re-flags)
- Testing: 2.0 hours (unit test `commence` with mock response; confirm scanner suppression)
- Review: 1.5 hours (Java developer + security review)

**#tieHIzpjQZIi47xKdBAn_w — Dockerfile Missing USER (4 Dockerfiles) (4 hours / 0.5 days)**
- Analysis: 0.5 hours (identify port binding and filesystem permission requirements for each service)
- Implementation: 2.0 hours (add `useradd` and `USER` to all four Dockerfiles)
- Testing: 1.0 hour (docker build + container smoke test for each affected service)
- Review: 0.5 hours (DevOps review)

**#qluxSJ1ck4EtM8Bz5KUrJn — Tainted File Path via profile.name (10 hours / 1.25 days)**
- Analysis: 2.0 hours (trace `profile.name` from JWT claim to S3 path; assess path traversal risk; design UUID-only key scheme)
- Implementation: 4.0 hours (refactor S3 key to omit `profile.name`; add path sanitization or use UUID-only addressing)
- Testing: 2.5 hours (path traversal test cases; S3 integration test with crafted `profile.name` values)
- Review: 1.5 hours (security engineer + AWS specialist)

**#av6OfMW269ug_qeecbzIqS — Dockerfile Missing USER before ENTRYPOINT (3 hours / 0.375 days)**
- Analysis: 0.5 hours (confirm Go binaries do not require root)
- Implementation: 1.5 hours (add USER directives to two Go Dockerfiles; adjust if port < 1024)
- Testing: 0.5 hours (container start test)
- Review: 0.5 hours (DevOps review)

**#Nlm-v5cjvhW6sfcskZaOxj — Hardcoded AWS Access Key ID (8 hours / 1.0 days)**
- Analysis: 1.0 hour (identify all files containing the key; audit CloudTrail for unauthorized use)
- Implementation: 4.0 hours (rotate key in IAM; update all references to env var; clean git history if needed)
- Testing: 2.0 hours (deploy with new key; verify AWS API calls succeed)
- Review: 1.0 hour (DevOps / security sign-off)

**#xM9bsr5WUbxhf7hodUQrmm — Hardcoded AWS Secret Access Key (8 hours / 1.0 days)**
- Analysis: 1.0 hour (locate both occurrences; check git history for exposure window)
- Implementation: 4.0 hours (rotate; replace both occurrences with env var; update CI/CD secrets)
- Testing: 2.0 hours (end-to-end AWS connectivity test after rotation)
- Review: 1.0 hour (cloud security review)

**#tKLPqAVSgDOxKPTthRqOP4 — Header Injection in get_access_token (8 hours / 1.0 days)**
- Analysis: 1.5 hours (trace `CLIENT_ID` / `CLIENT_SECRET` origins; assess attacker control likelihood)
- Implementation: 3.0 hours (switch to `requests.auth.HTTPBasicAuth(CLIENT_ID, CLIENT_SECRET)`; add newline-strip validation)
- Testing: 2.5 hours (header injection unit tests; integration test against OIDC auth provider)
- Review: 1.0 hour (Python security review)

**#Lm22V8TUlmitd3aCafEUOw — Base64 High Entropy String (5 occurrences) (6 hours / 0.75 days)**
- Analysis: 2.0 hours (manually review all five occurrences to classify as real secrets vs. test data)
- Implementation: 2.0 hours (rotate any confirmed real secrets; add suppression annotations for benign ones)
- Testing: 1.0 hour (re-scan to confirm findings are resolved or suppressed)
- Review: 1.0 hour (security team sign-off on suppressions)

**#OSt8S7EML-QBavvC4mnDa8 — Overly Permissive CORS in app.py (6 hours / 0.75 days)**
- Analysis: 1.0 hour (enumerate all legitimate caller origins; check `docker-compose.yaml` for frontend origin)
- Implementation: 2.0 hours (configure `CORS(app, origins=[...])` with env-var-driven allowlist)
- Testing: 2.0 hours (browser CORS test from allowed and disallowed origins)
- Review: 1.0 hour (security review)

**#4UnUVDd8sDRNTBbBkI1wdj — Secret Keyword (13 occurrences) (12 hours / 1.5 days)**
- Analysis: 3.0 hours (triage all 13 to true/false positive; map each to owning team)
- Implementation: 5.0 hours (rotate confirmed secrets; update all references; configure vault integration for persistent secrets)
- Testing: 2.0 hours (re-scan; verify each service boots with new secret references)
- Review: 2.0 hours (security + DevOps review of vault integration)

**#Y1pWRx06FG6ruIJTEKK5mi — AWS Access Key (2 occurrences) (8 hours / 1.0 days)**
- Analysis: 1.0 hour (correlate with Nlm-v5cjvhW6sfcskZaOxj findings; determine if same or different keys)
- Implementation: 4.0 hours (rotate; clean; replace; update CI/CD)
- Testing: 2.0 hours (AWS connectivity confirmation)
- Review: 1.0 hour (cloud security sign-off)

**#8kLfmTTtjvIz9iq4tutFZT — Private Key (1 occurrence) (10 hours / 1.25 days)**
- Analysis: 2.0 hours (identify the key type; assess exposure; check if certificate is still valid)
- Implementation: 4.0 hours (revoke/invalidate key; rewrite git history to remove file; provision replacement)
- Testing: 2.0 hours (verify services function with new key; confirm old key is rejected)
- Review: 2.0 hours (incident response review; security sign-off; compliance notification if required)

**#85T9bOVFVNIWmaRR55dCd6 — Spring CSRF Disabled (8 hours / 1.0 days)**
- Analysis: 1.0 hour (evaluate JWT-stateless authentication vs. CSRF threat model; decide on `CookieCsrfTokenRepository`)
- Implementation: 3.0 hours (enable CSRF in `WebSecurityConfig`; update Vue.js Axios interceptor to attach X-XSRF-TOKEN header)
- Testing: 3.0 hours (CSRF attack simulation test; full frontend POST flow regression test)
- Review: 1.0 hour (Spring Security + Vue.js developer review)

**#3mn_RFg2Plmyav4kJzlLTI — Active Debug Code in gallery/main.go (2 hours / 0.25 days)**
- Analysis: 0.5 hours (confirm the `log.Printf("hello")` line is truly debug-only with no intended production use)
- Implementation: 0.5 hours (delete the line)
- Testing: 0.5 hours (re-run gallery API tests to confirm handler still works)
- Review: 0.5 hours (code review)

**#OeE1HmDJmwGWrUPf1ITItS — Flask Debug Mode Enabled (2 hours / 0.25 days)**
- Analysis: 0.5 hours (confirm `debug=True` is not needed in any deployment environment)
- Implementation: 0.5 hours (gate behind `FLASK_DEBUG` env var)
- Testing: 0.5 hours (start Flask with `debug=False`; confirm service starts correctly)
- Review: 0.5 hours (code review)

**#KzuwdIdzEQ_DSCMfeeJBRf — Cookie Missing HttpOnly Flag (3 hours / 0.375 days)**
- Analysis: 0.5 hours (locate all cookie-setting code in `gallery/main.go`)
- Implementation: 1.0 hour (add `HttpOnly: true` to all `http.Cookie` struct literals)
- Testing: 1.0 hour (browser devtools confirmation; cookie attribute test)
- Review: 0.5 hours (code review)

**#6gQED99i-SK50QVhxvF1P- — Cookie Missing Secure Flag (3 hours / 0.375 days)**
- Analysis: 0.5 hours (same cookie locations as HttpOnly; batch with above)
- Implementation: 1.0 hour (add `Secure: true` alongside `HttpOnly: true`)
- Testing: 1.0 hour (browser devtools confirmation; requires HTTPS to verify `Secure` enforcement)
- Review: 0.5 hours (code review)

**#dorypppPld2GH4cWIk3zsU — fmt.Fprintf to ResponseWriter XSS (5 hours / 0.625 days)**
- Analysis: 1.0 hour (locate all `fmt.Fprintf(w, ...)` calls in `gallery/main.go`; check for any user-controlled format args)
- Implementation: 2.0 hours (replace with `w.Write([]byte(...))` and set `Content-Type: text/plain`; check remaining `Fprintf` calls)
- Testing: 1.5 hours (HTTP response content-type and body tests; XSS payload test)
- Review: 0.5 hours (code review)

**#tHHdvXJYU3QkS3U9BnQbCk — Open Redirect in gallery/main.go (6 hours / 0.75 days)**
- Analysis: 1.0 hour (locate redirect calls and trace user-controlled input paths)
- Implementation: 2.0 hours (add allowlist validation using `configuration.AllowedOrigins` before `http.Redirect`)
- Testing: 2.0 hours (redirect to allowed vs. disallowed URLs; crafted external redirect test)
- Review: 1.0 hour (security review)

**#tWrHBfP-RSRlL5wV7z4oLO — Django No CSRF Token (3 templates) (6 hours / 0.75 days)**
- Analysis: 1.0 hour (confirm these are Jinja2/Flask templates, not Django; identify the correct CSRF mechanism for Flask-WTF)
- Implementation: 2.0 hours (add CSRF token fields or switch to Flask-WTF forms; add Flask-WTF dependency if needed)
- Testing: 2.0 hours (POST form submission test; CSRF attack simulation)
- Review: 1.0 hour (Python developer review)

**#GupiVK999ecLzB0YAOlQ5n — Vue.js v-html XSS (4 hours / 0.5 days)**
- Analysis: 0.5 hours (locate `v-html` usage; assess whether content is user-controlled or static)
- Implementation: 1.5 hours (replace `v-html` with `{{ }}` interpolation or add DOMPurify sanitization)
- Testing: 1.5 hours (XSS payload test via the affected binding; visual regression test)
- Review: 0.5 hours (Vue.js developer review)

**#IR-eN54XCXep9leeBZWIcY — Observable Timing Discrepancy (6 hours / 0.75 days)**
- Analysis: 1.0 hour (locate all comparison sites on secrets in `auth/storage/storage.go`)
- Implementation: 2.0 hours (replace with `subtle.ConstantTimeCompare` or `subtle.ConstantTimeEqualFold` as appropriate)
- Testing: 2.0 hours (unit tests for comparison function; static analysis confirmation)
- Review: 1.0 hour (security engineer review of Go crypto/subtle usage)

**#iCYSFFa1FLFMWqomuuT8XY — Go HTTP Without TLS (6 hours / 0.75 days)**
- Analysis: 1.0 hour (decide TLS termination architecture: at service vs. reverse proxy)
- Implementation: 2.0 hours (configure `ListenAndServeTLS` or document reverse-proxy TLS termination; update `docker-compose.yaml`)
- Testing: 2.0 hours (TLS connectivity test; certificate validation test)
- Review: 1.0 hour (infrastructure + security review)

**#ehawAIOdk4pTnIgFFdCc1B — Uncontrolled Resource Consumption in Storage (8 hours / 1.0 days)**
- Analysis: 1.5 hours (assess current max blob size; determine appropriate limits for production use)
- Implementation: 3.0 hours (add `spring.servlet.multipart.max-file-size` property; add size check in controller; optionally add streaming S3 upload)
- Testing: 2.5 hours (upload-size limit boundary test; load test confirming memory stays bounded)
- Review: 1.0 hour (Java/Spring + DevOps review)

**#Xi8lXNSjbTo-EugvD8VG6t — CSRF (WebSecurityConfig) (8 hours / 1.0 days)**
- Analysis: 1.0 hour (same root cause as 85T9bOVFVNIWmaRR55dCd6; batching reduces analysis)
- Implementation: 3.0 hours (batch fix with 85T9bOVFVNIWmaRR55dCd6)
- Testing: 3.0 hours (shared test suite with 85T9bOVFVNIWmaRR55dCd6)
- Review: 1.0 hour (consolidated review)

**#Zzkx1P9oERQs9chpLSNe_g — Java Object Deserialization (Semgrep) (6 hours / 0.75 days)**
- Analysis: 1.0 hour (confirm overlap with NkDEv7xSL7lr2js9yFfE0d; batch remediation)
- Implementation: 2.0 hours (incremental cost when batched with Critical fix — primarily closing the Semgrep-specific finding)
- Testing: 2.0 hours (shared test coverage with the Critical fix)
- Review: 1.0 hour (verify Semgrep rule is satisfied by the replacement approach)

**#Q3vLP88zhqmP2oSw5DdqxU — Vue.js v-bind :src in App.vue (4 hours / 0.5 days)**
- Analysis: 1.0 hour (confirm `:src="logo"` uses only build-time static import; no user data flows to binding)
- Implementation: 1.0 hour (add suppression comment with justification, or refactor to `<img src="/logo.png">` static reference)
- Testing: 1.5 hours (visual regression test; scanner re-run to confirm resolution)
- Review: 0.5 hours (Vue.js developer review)

**#eCN0AuPSr96F-Ap84aabOS — Log Forging in store.js (4 hours / 0.5 days)**
- Analysis: 0.5 hours (confirm no other sensitive values are console-logged in the Vuex store)
- Implementation: 1.5 hours (remove `console.log("Authenticated with token", token)`; audit remaining log calls in frontend)
- Testing: 1.5 hours (browser console inspection during authentication flow)
- Review: 0.5 hours (JavaScript developer review)

**#3pxvoZY0UhsiH26msQpAS0 — Flask Debug Mode in app.py (2 hours / 0.25 days)**
- Analysis: 0.5 hours (same as OeE1HmDJmwGWrUPf1ITItS; zero incremental if batched)
- Implementation: 0.5 hours (batch fix with OeE1HmDJmwGWrUPf1ITItS — single env-var gate covers both scanner findings)
- Testing: 0.5 hours (Flask startup test)
- Review: 0.5 hours (code review)

---

## Section 5 — Overall Summary

| Metric | Value |
|---|---|
| **Total vulnerabilities analyzed** | **31** |
| Critical | 1 (3.2%) |
| High | 7 (22.6%) |
| Medium | 20 (64.5%) |
| Low | 3 (9.7%) |
| **Autofix available** | **31 / 31 (100%)** |
| **Complexity: High** | 9 (29.0%) |
| **Complexity: Medium** | 12 (38.7%) |
| **Complexity: Low** | 10 (32.3%) |

---

## Section 6 — Top Complexity Drivers Across Repository

**1. Legacy Java Binary Serialization Architecture**
The most severe complexity driver in this codebase is the use of raw Java `ObjectInputStream` / `ObjectOutputStream` for blob storage (NkDEv7xSL7lr2js9yFfE0d, JEoMA_s9WQ9V1X1WhdcKnt, Zzkx1P9oERQs9chpLSNe_g). Three separate scanner findings converge on the same `BlobController.deserializeBlob` method, indicating a deep architectural decision to use Java binary serialization as the storage format for S3 blobs. Replacing this requires not just a code change but a storage format migration: all existing blobs in S3 are serialized `Blob` objects in Java binary format. Any fix must account for backward compatibility during the migration window and requires coordinating the `GET /blob/{id}` read path with the `POST /blob` write path simultaneously. This is the single highest-complexity remediation in the repository and must be treated as a mini-project rather than a simple patch.

**2. Secrets Sprawl Across the Repository**
Five distinct scanner findings (Nlm-v5cjvhW6sfcskZaOxj, xM9bsr5WUbxhf7hodUQrmm, Lm22V8TUlmitd3aCafEUOw, 4UnUVDd8sDRNTBbBkI1wdj, Y1pWRx06FG6ruIJTEKK5mi) reveal that AWS credentials, private keys, and secret-keyword values are embedded across the codebase in 23 total occurrences. This is not a single-file fix: it requires a coordinated secrets rotation campaign across multiple AWS IAM resources, a git history rewrite to scrub exposed values, and the introduction of a secrets management solution (e.g., AWS Secrets Manager, Vault) as a prerequisite for ensuring the credentials do not re-appear. The high occurrence count and cross-service nature of this problem place it firmly in the High complexity category despite most individual occurrences being technically simple to replace.

**3. Cross-Cutting CSRF Remediation**
Two scanner findings (85T9bOVFVNIWmaRR55dCd6 and Xi8lXNSjbTo-EugvD8VG6t) both flag the same `WebSecurityConfig.java:47` CSRF-disabled configuration. The complexity is not in the line of code itself but in the cross-layer impact: re-enabling CSRF requires the Vue.js frontend to attach a CSRF token header to every mutating Axios request (POST/PUT/DELETE), and the Spring Security backend must be configured with a `CookieCsrfTokenRepository` that is compatible with the stateless JWT authentication model already in place. Testing this change requires a full browser-to-backend integration test covering the entire authentication and mutation flow, and any regression in the CSRF token handshake will break the application for all users.

**4. Container Privilege Escalation Surface**
Six Dockerfile findings (tieHIzpjQZIi47xKdBAn_w affecting four files, and av6OfMW269ug_qeecbzIqS affecting two more) show that all four application containers run as root at startup. While individual Dockerfile changes are low complexity, the organizational complexity is higher: for each service, the non-root user must be granted the correct filesystem permissions, and Go binaries must not attempt to bind privileged ports without the `CAP_NET_BIND_SERVICE` capability. The batch nature of the change — touching all four services simultaneously — means coordinated testing of the full docker-compose stack is required, introducing deployment risk if any one service fails to start as a non-root user.

**5. Python Flask Security Configuration Debt**
Three findings (OSt8S7EML-QBavvC4mnDa8, OeE1HmDJmwGWrUPf1ITItS, 3pxvoZY0UhsiH26msQpAS0) converge on the `auth-ext/app.py` Flask application. The service is deployed with wildcard CORS, `debug=True`, and the `get_access_token` function has a header injection risk. The Flask service is the critical bridge between the OIDC provider and the downstream JWT-consuming services — any change to it must be tested end-to-end through the full authentication flow. The `debug=True` finding is particularly high-risk in production because Flask's Werkzeug interactive debugger, if exposed, allows arbitrary Python code execution in the process context.

**6. Tainted File Path in S3 Key Construction**
Finding qluxSJ1ck4EtM8Bz5KUrJn exposes a path traversal vulnerability where `profile.name` — derived from a JWT claim that was originally set from OIDC userinfo data — is used verbatim in the S3 key. While the JWT is signed, the `name` claim is set by the OIDC `userinfo` endpoint from the in-memory user store (which has hardcoded test users with "safe" names), the long-term risk is that any attacker who can register a user with a crafted name (containing `../` or other path separators) could access or overwrite other users' blobs. This requires both a code fix and a review of the S3 bucket policy.

---

## Section 7 — Effort Estimation Breakdown (Aggregated)

### Methodology

Effort for each vulnerability was estimated across four categories:
1. **Analysis** — Understanding the code path, confirming the finding, researching the safest remediation approach.
2. **Implementation** — Writing the actual code change.
3. **Testing & Validation** — Unit tests, integration tests, security regression tests, and manual verification.
4. **Review & Collaboration** — Code review, security sign-off, and cross-team coordination.

Where applicable, a fifth category **Data Migration** (for storage format changes) or **Documentation & Deployment** (for infrastructure changes) was added. All estimates assume a single developer with moderate familiarity with the service being modified.

### Total Engineering Effort Without Autofix

| Complexity Level | Count | Hours | Days |
|---|---|---|---|
| High | 9 | 92 | 11.5 |
| Medium | 12 | 77 | 9.625 |
| Low | 10 | 31 | 3.875 |
| **Total** | **31** | **200** | **25.0** |

> **Total Engineering Effort Without Autofix: 200 hours (25.0 working days)**

---

## Section 8 — Recommendations

### 8.1 Immediate Actions (Within 1 Sprint)

The following vulnerabilities represent the highest risk and/or the lowest remediation cost and should be addressed in the current sprint:

- **NkDEv7xSL7lr2js9yFfE0d + JEoMA_s9WQ9V1X1WhdcKnt + Zzkx1P9oERQs9chpLSNe_g** (Deserialization cluster) — Combined 34 hours. The Critical finding is an active remote code execution risk; treat as P0.
- **Nlm-v5cjvhW6sfcskZaOxj + xM9bsr5WUbxhf7hodUQrmm + Y1pWRx06FG6ruIJTEKK5mi + 8kLfmTTtjvIz9iq4tutFZT** (AWS credentials + private key) — 34 hours. Exposed credentials must be rotated immediately; each day they remain valid is an active risk window. Initiate AWS CloudTrail audit immediately.
- **OeE1HmDJmwGWrUPf1ITItS + 3pxvoZY0UhsiH26msQpAS0** (Flask debug mode) — 4 hours combined. One-line fix that eliminates the Werkzeug interactive debugger exposure.
- **3mn_RFg2Plmyav4kJzlLTI + eCN0AuPSr96F-Ap84aabOS** (Debug code / log forging) — 6 hours. Trivial removals with no business risk.

**Sprint 1 total: ~78 hours (9.75 days) manual | ~7.8 hours with Harness Autofix**

### 8.2 Short-term Actions (1–2 Sprints)

- **85T9bOVFVNIWmaRR55dCd6 + Xi8lXNSjbTo-EugvD8VG6t** (CSRF re-enablement) — 16 hours. Requires cross-team frontend/backend coordination; plan in advance.
- **tieHIzpjQZIi47xKdBAn_w + av6OfMW269ug_qeecbzIqS** (Dockerfile USER) — 7 hours. Low-risk batch fix; schedule with next deployment window.
- **qluxSJ1ck4EtM8Bz5KUrJn** (Tainted S3 path) — 10 hours. Requires S3 key schema design; plan migration approach.
- **ehawAIOdk4pTnIgFFdCc1B** (Resource consumption) — 8 hours. Add multipart size limits before the service is exposed to untrusted users.
- **KzuwdIdzEQ_DSCMfeeJBRf + 6gQED99i-SK50QVhxvF1P-** (Cookie flags) — 6 hours combined. Batch both cookie attributes in one PR.
- **4UnUVDd8sDRNTBbBkI1wdj** (Secret keyword) — 12 hours. Schedule with the broader secrets hygiene initiative from 8.1.

### 8.3 Long-term Improvements

- **Establish a Secrets Management Policy**: Integrate AWS Secrets Manager or HashiCorp Vault into all services; add a pre-commit hook (e.g., `detect-secrets`, `gitleaks`) to prevent future credential commits.
- **Adopt a Safe Serialization Standard**: Replace all Java binary serialization with JSON (Jackson) or Protobuf. Define a repository-wide policy prohibiting `ObjectInputStream` use outside of explicitly approved, sandboxed contexts.
- **Enforce TLS End-to-End**: Address iCYSFFa1FLFMWqomuuT8XY (Go HTTP without TLS) by provisioning certificates and updating all inter-service communication to HTTPS, or placing all services behind a TLS-terminating reverse proxy.
- **Harness Security Campaign**: Enroll all 31 findings in a Harness Security Campaign to track remediation progress, enforce SLAs, and leverage Harness Autofix for batch remediation with automated PR generation.
- **Secure Coding Training**: Conduct a team workshop on OWASP Top 10 with specific focus on deserialization (A08), injection (A03), and security misconfiguration (A05) — the three dominant weakness families in this repository.

---

## Section 9 — Suggested Fix Sequencing (Phased Plan)

### Phase 1 — Week 1: Critical Risk Neutralization

**Vulnerabilities:** NkDEv7xSL7lr2js9yFfE0d, JEoMA_s9WQ9V1X1WhdcKnt, Nlm-v5cjvhW6sfcskZaOxj, xM9bsr5WUbxhf7hodUQrmm, Y1pWRx06FG6ruIJTEKK5mi, 8kLfmTTtjvIz9iq4tutFZT, OeE1HmDJmwGWrUPf1ITItS, 3pxvoZY0UhsiH26msQpAS0, 3mn_RFg2Plmyav4kJzlLTI, eCN0AuPSr96F-Ap84aabOS

| | Manual | With Harness Autofix (10%) |
|---|---|---|
| Effort | 78.0 hours | 7.8 hours |
| Cost at $125/hr | $9,750 | $975 |

### Phase 2 — Week 2: Architecture & Configuration Hardening

**Vulnerabilities:** qluxSJ1ck4EtM8Bz5KUrJn, ehawAIOdk4pTnIgFFdCc1B, 85T9bOVFVNIWmaRR55dCd6, Xi8lXNSjbTo-EugvD8VG6t, tKLPqAVSgDOxKPTthRqOP4, 4UnUVDd8sDRNTBbBkI1wdj, Zzkx1P9oERQs9chpLSNe_g

| | Manual | With Harness Autofix (10%) |
|---|---|---|
| Effort | 62.0 hours | 6.2 hours |
| Cost at $125/hr | $7,750 | $775 |

### Phase 3 — Week 3: Container & Network Security

**Vulnerabilities:** tieHIzpjQZIi47xKdBAn_w, av6OfMW269ug_qeecbzIqS, iCYSFFa1FLFMWqomuuT8XY, KzuwdIdzEQ_DSCMfeeJBRf, 6gQED99i-SK50QVhxvF1P-, WNLdxVjQ2R8f2yLcleIWy0, IR-eN54XCXep9leeBZWIcY, OSt8S7EML-QBavvC4mnDa8

| | Manual | With Harness Autofix (10%) |
|---|---|---|
| Effort | 36.0 hours | 3.6 hours |
| Cost at $125/hr | $4,500 | $450 |

### Phase 4 — Week 4: Frontend & Remaining Findings

**Vulnerabilities:** tHHdvXJYU3QkS3U9BnQbCk, tWrHBfP-RSRlL5wV7z4oLO, GupiVK999ecLzB0YAOlQ5n, dorypppPld2GH4cWIk3zsU, Lm22V8TUlmitd3aCafEUOw, Q3vLP88zhqmP2oSw5DdqxU, 3pxvoZY0UhsiH26msQpAS0 (already done in Phase 1 — carried in backlog)

**Remaining net-new Phase 4:** tHHdvXJYU3QkS3U9BnQbCk, tWrHBfP-RSRlL5wV7z4oLO, GupiVK999ecLzB0YAOlQ5n, dorypppPld2GH4cWIk3zsU, Lm22V8TUlmitd3aCafEUOw, Q3vLP88zhqmP2oSw5DdqxU

| | Manual | With Harness Autofix (10%) |
|---|---|---|
| Effort | 24.0 hours | 2.4 hours |
| Cost at $125/hr | $3,000 | $300 |

---

## Section 10 — Harness Autofix ROI Analysis

> **Rounding note:** All dollar figures are rounded to the nearest dollar. Hour figures are exact. The 10% residual effort assumption is applied uniformly to all 31 findings.

### Autofix Availability Summary

All 31 vulnerabilities have Harness Autofix available (100%):

✅ NkDEv7xSL7lr2js9yFfE0d ✅ JEoMA_s9WQ9V1X1WhdcKnt ✅ WNLdxVjQ2R8f2yLcleIWy0 ✅ tieHIzpjQZIi47xKdBAn_w ✅ qluxSJ1ck4EtM8Bz5KUrJn ✅ av6OfMW269ug_qeecbzIqS ✅ Nlm-v5cjvhW6sfcskZaOxj ✅ xM9bsr5WUbxhf7hodUQrmm ✅ tKLPqAVSgDOxKPTthRqOP4 ✅ Lm22V8TUlmitd3aCafEUOw ✅ OSt8S7EML-QBavvC4mnDa8 ✅ 4UnUVDd8sDRNTBbBkI1wdj ✅ Y1pWRx06FG6ruIJTEKK5mi ✅ 8kLfmTTtjvIz9iq4tutFZT ✅ 85T9bOVFVNIWmaRR55dCd6 ✅ 3mn_RFg2Plmyav4kJzlLTI ✅ OeE1HmDJmwGWrUPf1ITItS ✅ KzuwdIdzEQ_DSCMfeeJBRf ✅ 6gQED99i-SK50QVhxvF1P- ✅ dorypppPld2GH4cWIk3zsU ✅ tHHdvXJYU3QkS3U9BnQbCk ✅ tWrHBfP-RSRlL5wV7z4oLO ✅ GupiVK999ecLzB0YAOlQ5n ✅ IR-eN54XCXep9leeBZWIcY ✅ iCYSFFa1FLFMWqomuuT8XY ✅ ehawAIOdk4pTnIgFFdCc1B ✅ Xi8lXNSjbTo-EugvD8VG6t ✅ Zzkx1P9oERQs9chpLSNe_g ✅ Q3vLP88zhqmP2oSw5DdqxU ✅ eCN0AuPSr96F-Ap84aabOS ✅ 3pxvoZY0UhsiH26msQpAS0

---

### Engineering Effort Calculation

```
Without Harness Autofix:
- Total effort: 200 hours (25.0 working days)
- Cost at $125/hour: $25,000

With Harness Autofix & Security Campaign (10% residual effort):
- Total effort: 200 × 0.10 = 20 hours (2.5 working days)
- Cost at $125/hour: $2,500
```

---

> ## 🚀 ROI BENEFIT: $22,500 SAVED (90% COST REDUCTION) 🚀

---

### Cost Breakdown Comparison Table

| Category | Without Autofix | With Harness Autofix | Savings |
|---|---|---|---|
| Critical Severity (1 finding, 16 hrs) | $2,000 (16 hrs) | $200 (1.6 hrs) | **$1,800** |
| High Severity (7 findings, 51 hrs) | $6,375 (51 hrs) | $638 (5.1 hrs) | **$5,737** |
| Medium Severity (20 findings, 123 hrs) | $15,375 (123 hrs) | $1,538 (12.3 hrs) | **$13,837** |
| Low Severity (3 findings, 10 hrs) | $1,250 (10 hrs) | $125 (1.0 hrs) | **$1,125** |
| **Total Investment** | **$25,000 (200 hrs)** | **$2,500 (20 hrs)** | **$22,500** |

---

### Time-to-Resolution Impact

| Metric | Value |
|---|---|
| Without Autofix | 25.0 working days |
| With Harness Autofix | 2.5 working days |
| **Speed-up factor** | **10x faster** |

---

## Section 11 — Additional Benefits Beyond Direct Cost Savings

1. **Reduced Time-to-Mitigation:** The 10x speed-up from 25 days to 2.5 days means critical vulnerabilities like the deserialization RCE (NkDEv7xSL7lr2js9yFfE0d) and exposed AWS credentials are neutralized within hours rather than weeks. Every day a Critical or High finding remains open in a production system is an active risk window; compressing this window by 90% materially reduces the probability of a breach.

2. **Improved Developer Experience:** Harness Autofix generates pull requests with pre-written code changes, removing the cognitive burden of researching secure alternatives for patterns like `ObjectInputStream` replacement, CORS configuration, and CSRF re-enablement. Developers spend their time reviewing and approving fixes rather than researching and implementing them from scratch, which reduces context-switching cost and developer frustration with security remediation tasks.

3. **Consistency & Quality:** Autofix-generated remediations follow Harness's curated security patterns, ensuring that fixes like cookie flag additions, CSRF re-enablement, and Dockerfile USER directives are applied consistently across all 31 findings. Manual remediation across 31 findings spread across 5 services in 4 programming languages introduces significant variability risk; a developer working on their fourth Dockerfile fix at 4pm is more likely to make an error than one following an automated pattern.

4. **Knowledge Transfer:** The Autofix pull requests serve as inline security training material: each PR description explains why the original code was vulnerable and how the replacement addresses the root cause. Over time, developers internalize these patterns and write more secure code by default, reducing the future SAST finding rate without additional training investment.

5. **Scalability:** With Harness Security Campaigns, all 31 findings can be batched into a single managed campaign with automated PR generation, SLA tracking, and executive reporting. As the codebase grows and new SAST findings emerge, the same campaign infrastructure scales to handle future findings without proportional increases in security engineering headcount.

---

## Section 12 — Strategic Recommendation

✅ **90% cost reduction** — $22,500 saved on this scan cycle alone; at this ratio, Harness Autofix pays for itself within the first campaign.

✅ **10x faster remediation** — From 25 working days to 2.5 working days for all 31 findings across a 5-service, 4-language application.

✅ **100% autofix coverage** — Every finding in this repository has Harness Autofix available; no manual-only vulnerabilities in this dataset.

✅ **Reduced breach risk** — Critical and High findings (8 total, including active deserialization RCE and exposed AWS credentials) can be resolved within the first sprint rather than the first month.

✅ **Institutional security improvement** — Autofix PRs build developer security intuition across Java, Python, Go, and JavaScript simultaneously.

The Mona Gallery application has a broad and varied vulnerability surface spanning five services in four programming languages. Without an automated remediation strategy, addressing all 31 findings would require sustained engineering focus across multiple teams for an entire month. With Harness Security Campaigns powered by Autofix, the same body of work can be dispatched in a 2.5-day sprint — freeing the engineering team to focus on feature delivery while maintaining a measurable, auditable security posture. We strongly recommend enrolling all 31 findings in a Harness Security Campaign immediately, prioritizing Phase 1 findings (deserialization and credential exposure) for same-day Autofix PR generation.

---

## Section 13 — Conclusion

This analysis identified and assessed 31 security findings across the Mona Gallery application — 1 Critical, 7 High, 20 Medium, and 3 Low — spanning Java deserialization vulnerabilities, exposed AWS credentials, Flask security misconfigurations, CSRF policy gaps, container privilege escalation surfaces, and multiple cross-language injection vectors. Without Harness Autofix, remediation would require an estimated 200 engineering hours (25 working days) at a cost of $25,000, spread across a month-long effort coordinating Java, Python, Go, and JavaScript developers across five microservices.

With Harness Autofix and Security Campaigns, the same 31 findings can be addressed in 20 hours (2.5 working days) at a cost of $2,500 — saving $22,500 (90% cost reduction) and compressing the remediation timeline by a factor of 10. The strategic value extends beyond direct cost savings: automated PR generation ensures consistency across a diverse technology stack, Autofix descriptions accelerate developer security learning, and campaign tracking provides the audit-grade remediation evidence required for SOC2, PCI, and other compliance frameworks.

---

## Section 14 — Footer

*Analysis completed using Harness MCP Server with SAST vulnerability data scoped to `NjU5NDczNGEtMTE1My00Mz` / `default` / `theRoivengers` / `ent-org/mona-gallery` @ `null` (on-demand invocation; no HEAD commit context). Report generated 2026-05-14T00:00:00Z.*
