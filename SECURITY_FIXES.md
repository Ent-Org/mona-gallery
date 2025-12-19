# Security Campaign Fixes - December 2025

## Overview
This document summarizes the security vulnerabilities fixed as part of the mona-campaign security initiative.

## Vulnerabilities Fixed

### 1. SQL Injection (CWE-89) - CRITICAL
**Location**: `gallery/main.go` line 199  
**Severity**: Critical  
**Status**: ✅ Fixed

**Description**: The `Gallery.Update()` method used string concatenation to build SQL queries, allowing potential SQL injection attacks.

**Fix**: Replaced string concatenation with parameterized queries:
```go
// Before (vulnerable):
stmt, err := db.Prepare(fmt.Sprintf("UPDATE gallery SET title = '%s', description = '%s' WHERE id = %d and login = '%s'", 
    g.Title, g.Description, g.ID, profile.Login))

// After (secure):
stmt, err := db.Prepare("UPDATE gallery SET title = ?, description = ? WHERE id = ? and login = ?")
r, err := stmt.Exec(g.Title, g.Description, g.ID, profile.Login)
```

### 2. Hardcoded Credentials (CWE-798) - HIGH
**Locations**: Multiple files  
**Severity**: High  
**Status**: ✅ Fixed

**Affected Files**:
- `storage/src/main/resources/application.properties`
- `storage/src/test/java/com/github/advancedsecurity/test.properties`
- `auth-ext/app.py`
- `auth/resources/service-key1.json`

**Fix**: Replaced hardcoded secrets with environment variables:
- AWS credentials now use `${AWS_ACCESS_KEY_ID}` and `${AWS_SECRET_ACCESS_KEY}`
- JWT secrets now use `${JWT_SECRET}`
- RSA private key moved to example template, actual file added to .gitignore

### 3. Vulnerable JWT Library - HIGH
**Location**: `gallery/go.mod`  
**Severity**: High (CVE-2020-26160, excessive memory allocation)  
**Status**: ✅ Fixed

**Description**: Using archived library `dgrijalva/jwt-go` with known vulnerabilities. Additionally, jwt-go versions < 4.5.2 allow excessive memory allocation during header parsing.

**Fix**: Upgraded to maintained fork with latest security patches:
```
github.com/dgrijalva/jwt-go v3.2.0 → github.com/golang-jwt/jwt/v4 v4.5.2
```

### 4. Outdated Spring Boot - HIGH
**Location**: `storage/pom.xml`  
**Severity**: High (Multiple CVEs)  
**Status**: ✅ Fixed

**Description**: Running Spring Boot 2.3.3.RELEASE (Aug 2020) with multiple known vulnerabilities.

**Fix**: Upgraded to latest 2.x LTS:
```xml
<version>2.3.3.RELEASE</version> → <version>2.7.18</version>
```

### 5. Conflicting JWT Libraries - MEDIUM
**Location**: `storage/pom.xml`  
**Severity**: Medium  
**Status**: ✅ Fixed

**Description**: Project had conflicting jjwt versions (0.7.0 and 0.11.2) which could cause runtime issues.

**Fix**: 
- Removed old jjwt 0.7.0
- Upgraded all jjwt components to 0.12.5
- Updated API calls to match new version

### 6. Outdated Commons-IO - MEDIUM
**Location**: `storage/pom.xml`  
**Severity**: Medium  
**Status**: ✅ Fixed

**Description**: Using commons-io 2.8.0 with known vulnerabilities.

**Fix**: Upgraded to 2.15.1

### 7. Deprecated Spring Cloud AWS - MEDIUM
**Location**: `storage/pom.xml`  
**Severity**: Medium  
**Status**: ✅ Fixed

**Description**: Using deprecated Spring Cloud AWS from spring-cloud-starter-aws.

**Fix**: Migrated to maintained version:
```xml
org.springframework.cloud:spring-cloud-starter-aws 
→ io.awspring.cloud:spring-cloud-starter-aws:2.4.4
```

## Code Quality Improvements

### 1. Incomplete Function
**Location**: `gallery/main.go` line 243  
**Status**: ✅ Fixed

Fixed incomplete `DeleteArtPiece()` function that was missing execution logic and return statement.

### 2. PyJWT Compatibility
**Location**: `auth-ext/app.py` line 83  
**Status**: ✅ Fixed

Removed unnecessary `.decode()` call that would cause errors with modern PyJWT versions.

### 3. Test Constants
**Location**: `storage/src/test/java/com/github/advancedsecurity/storageservice/JwtTest.java`  
**Status**: ✅ Fixed

Clarified test-only JWT secret with constant and comment to avoid confusion with production secrets.

## Known Issues

### Insecure Deserialization (CWE-502) - HIGH
**Location**: `storage/src/main/java/com/github/advancedsecurity/storageservice/controllers/BlobController.java`  
**Severity**: High  
**Status**: ⚠️ Not Fixed

**Description**: The `deserializeBlob()` method uses `ObjectInputStream.readObject()` on user-supplied data, which can lead to remote code execution.

**Recommendation**: Migrate to JSON serialization or implement strict class whitelisting. This requires architectural changes beyond the scope of minimal security fixes.

## Build Verification

All services compile successfully:
- ✅ Gallery service (Go)
- ✅ Auth service (Go)  
- ✅ Storage service (Java)
- ✅ JWT tests pass

## Environment Variables Required

For production deployment, set the following environment variables:

### Storage Service
```bash
JWT_SECRET=<your-jwt-secret>
AWS_ACCESS_KEY_ID=<your-aws-access-key>
AWS_SECRET_ACCESS_KEY=<your-aws-secret-key>
AWS_S3_BUCKET=<your-s3-bucket-name>
```

### Auth-Ext Service
```bash
JWT_SECRET=<your-jwt-secret>
OIDC_CLIENT_ID=<your-oidc-client-id>
OIDC_CLIENT_SECRET=<your-oidc-client-secret>
OIDC_ISSUER=<your-oidc-issuer>
```

### Gallery Service
Configure in `config.json` (not in version control):
```json
{
  "secret": "<your-jwt-secret>",
  "database": "gallery.db",
  "host": "0.0.0.0",
  "port": 8081,
  "allowed-origins": ["http://localhost:5173"]
}
```

## Security Best Practices Implemented

1. ✅ Parameterized queries for SQL operations
2. ✅ No hardcoded secrets in source code
3. ✅ Environment variables for sensitive configuration
4. ✅ Up-to-date dependencies with security patches
5. ✅ Proper .gitignore to prevent committing secrets
6. ✅ Example templates for configuration files

## Impact

This security campaign significantly improves the security posture of the mona-gallery application by:
- Preventing SQL injection attacks
- Eliminating credential exposure in version control
- Addressing known CVEs in third-party dependencies
- Following industry best practices for secrets management

## Next Steps

1. Deploy with proper environment variables configured
2. Monitor for new security advisories
3. Schedule regular dependency updates
4. Consider architectural refactoring to address insecure deserialization
5. Implement automated security scanning in CI/CD pipeline
