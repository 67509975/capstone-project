# SECURE WEB APP DEVELOPMENT & PENETRATION TESTING LIFECYCLE

## Penetration Testing Report

**Project:** Secure Messaging Web Application  
**Application:** Flask-based messaging system  
**Database:** SQLite  
**Testing date:** 6 December 2026  
**Testing type:** Manual application security testing  
**Status:** Security controls tested; evidence collection and final review pending.

---

## 1. Executive Summary

This report documents the security testing performed on the Secure Messaging Web Application developed as part of the Secure Web App Development & Penetration Testing Lifecycle project.

The application was assessed against common web application security risks, including SQL injection, Cross-Site Scripting (XSS), Insecure Direct Object References (IDOR), broken access control, Cross-Site Request Forgery (CSRF), and session-management weaknesses. The tests performed indicated that the implemented security controls were functioning as expected. No successful exploitation was observed in the tests documented in this report.

The application uses password hashing, authenticated sessions, role-based access control, input validation, parameterized database queries, CSRF protection, and security headers. Further testing and supporting evidence are required before making a broader security assurance claim.

## 2. Scope

The assessment covered the following application components:

- User registration and authentication.
- Login and logout functionality.
- Password storage and verification.
- Session management.
- User and administrator access controls.
- Message creation and retrieval.
- Database queries and input handling.
- CSRF protection.
- Security headers and browser-side script handling.
- Audit logging.

Testing was limited to the messaging application and its local test environment. No external systems or third-party infrastructure were included.

## 3. Methodology

Manual security testing was performed using normal and deliberately modified application inputs and requests.

The methodology included:

1. Reviewing application authentication and authorization behaviour.
2. Testing access restrictions between normal users and administrators.
3. Attempting unauthorized access to messages belonging to other users.
4. Testing login fields with SQL injection payloads.
5. Submitting script-based input to test XSS protection.
6. Testing logout and session invalidation.
7. Testing whether requests without valid CSRF tokens were rejected.
8. Inspecting database password storage and audit logs.

The results recorded below are based on the tests performed and the observed application responses.

## 4. Technical Findings

### Finding 1: SQL Injection Protection

**Severity:** Informational – protection verified in the tested scenario.

**Description:**  
A SQL injection payload was submitted through the login form to determine whether authentication could be bypassed through manipulated SQL input.

**Test payload:**
`' OR '1'='1' --`

**Impact:**  
Successful SQL injection could allow unauthorized authentication or manipulation of database queries.

**Reproduction steps:**
1. Open the application login page.
2. Enter the SQL injection payload into the login input.
3. Submit the login form.
4. Observe the authentication response.

**Result:**  
The login attempt failed. Authentication was not bypassed.

**Recommendation:**  
Continue using parameterized SQL queries, validate user input, and avoid dynamically constructing SQL statements using untrusted input.

### Finding 2: Insecure Direct Object Reference (IDOR)

**Severity:** Informational – access control protection verified in the tested scenario.

**Description:**  
Testing was performed to determine whether one authenticated user could access a message belonging to another user by manipulating the message reference.

**Impact:**  
An IDOR vulnerability could expose private messages and allow unauthorized access to user information.

**Reproduction steps:**
1. Log in as one user.
2. Identify a message belonging to another user.
3. Attempt to access that message using its reference.
4. Observe the application response.

**Result:**  
The application returned a 404 response when the user attempted to access a message they did not own.

**Recommendation:**  
Continue enforcing ownership checks on the server side for every message retrieval request. Never rely solely on identifiers supplied by the client.

### Finding 3: Broken Access Control

**Severity:** Informational – role restrictions verified in the tested scenarios.

**Description:**  
A normal user attempted to access administrator-only routes.

**Impact:**  
Broken access control could allow ordinary users to access administrative functions, view sensitive records, or modify user privileges.

**Reproduction steps:**
1. Log in using a normal user account.
2. Navigate to `/admin`.
3. Attempt to access `/admin/users`.
4. Observe the application responses.

**Result:**  
Both unauthorized requests returned HTTP 403 Forbidden.

**Recommendation:**  
Continue enforcing server-side role checks on all administrative routes. Administrative privileges should be verified against trusted database records.

### Finding 4: Cross-Site Scripting (XSS)

**Severity:** Informational – protection verified in the tested scenario.

**Description:**  
A JavaScript payload was submitted through the messaging functionality to determine whether user-controlled content could execute in another user's browser.

**Test payload:**
`<script>alert('XSS')</script>`

**Impact:**  
Successful XSS exploitation could allow malicious scripts to execute in another user's browser, potentially compromising sessions or exposing sensitive information.

**Reproduction steps:**
1. Log in to the application.
2. Open the messaging functionality.
3. Submit the script payload as a message.
4. View the message in the receiving account.

**Result:**  
The script did not execute when the message was displayed.

**Recommendation:**  
Continue escaping untrusted output, validating input, and applying an appropriate Content Security Policy.

### Finding 5: Cross-Site Request Forgery (CSRF)

**Severity:** Informational – CSRF protection verified in the tested scenario.

**Description:**  
A logout POST request was submitted without a valid CSRF token.

**Impact:**  
Without CSRF protection, an attacker could potentially cause an authenticated user's browser to perform unwanted actions.

**Reproduction steps:**
1. Authenticate to the application.
2. Submit a POST request to `/logout` without a CSRF token.
3. Observe the server response.

**Result:**  
The application rejected the request with HTTP 400 Bad Request.

**Recommendation:**  
Continue enforcing CSRF token validation on state-changing requests and avoid using GET requests for sensitive actions.

### Finding 6: Session Management

**Severity:** Informational – session invalidation verified in the tested scenario.

**Description:**  
The logout functionality was tested to determine whether a user's authenticated session remained usable after logout.

**Impact:**  
Failure to invalidate sessions could allow unauthorized users to reuse an existing authenticated session.

**Reproduction steps:**
1. Log in to the application.
2. Navigate to the dashboard.
3. Log out.
4. Attempt to access the dashboard again.

**Result:**  
The application redirected the user to the login page after logout.

**Recommendation:**  
Continue invalidating server-side sessions during logout and enforcing session expiry.

### Finding 7: Password Storage

**Severity:** Informational – password hashing verified.

**Description:**  
The SQLite database was inspected to determine whether passwords were stored as readable plaintext or password hashes.

**Result:**  
The stored passwords were hashed rather than stored in plaintext.

**Recommendation:**  
Continue using a dedicated password-hashing function with appropriate password verification. Never store plaintext passwords.

## 5. Risk Summary

| Security test | Observed result |
|---|---|
| SQL injection | Login bypass unsuccessful |
| IDOR | Unauthorized message access returned 404 |
| Broken access control | Unauthorized admin access returned 403 |
| XSS | Script did not execute |
| CSRF | Request without token returned 400 |
| Session management | Dashboard inaccessible after logout |
| Password storage | Passwords stored as hashes |

The documented tests did not demonstrate successful exploitation. These results apply only to the scenarios tested and do not establish that the application is free from all vulnerabilities.

## 6. Remediation and Security Controls

The application implements the following security measures:

- Password hashing and secure password verification.
- Parameterized database queries.
- Server-side authentication and authorization.
- Role-based access control.
- Message ownership verification.
- CSRF protection.
- Session invalidation and expiry.
- Input validation and output escaping.
- Security response headers and Content Security Policy.
- Audit logging of relevant application events.

These controls should be maintained and reviewed as the application develops.

## 7. Retesting Results

The security controls listed in the technical findings were tested again through the documented application interactions.

The observed responses were consistent with the expected security behaviour. Additional evidence screenshots should be attached to support the results.

## 8. Overall Recommendations

1. Continue reviewing authentication and authorization controls.
2. Maintain parameterized SQL queries throughout the application.
3. Apply server-side ownership checks to all user-specific records.
4. Maintain CSRF protection on state-changing requests.
5. Continue using secure password hashing.
6. Review session expiry and invalidation regularly.
7. Maintain output encoding and Content Security Policy protections.
8. Review audit logs for suspicious or unauthorized activity.
9. Perform additional automated and manual security testing before deployment.
10. Keep application dependencies updated and monitor known vulnerabilities.

## 9. Appendix: Evidence

The following evidence should be attached to the final submission:

- Evidence 1: SQL injection login attempt and failed authentication.
- Evidence 2: IDOR attempt and HTTP 404 response.
- Evidence 3: Normal user attempting to access `/admin` and receiving HTTP 403.
- Evidence 4: Normal user attempting to access `/admin/users` and receiving HTTP 403.
- Evidence 5: XSS payload submitted and displayed without execution.
- Evidence 6: CSRF request without a token and HTTP 400 response.
- Evidence 7: Logout followed by attempted dashboard access.
- Evidence 8: Database inspection showing hashed passwords.
- Evidence 9: Audit log output.

**Conclusion:**  
The Secure Messaging Web Application incorporates multiple security controls designed to protect authentication, user data, messaging functionality, and administrative operations. The manual tests documented in this report showed that the tested controls behaved as expected. Additional evidence collection and broader security testing are recommended before final deployment.
