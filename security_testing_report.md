# Security Testing Report

## Secure Web App Development & Penetration Testing Lifecycle

**Project:** Secure Messaging Web Application  
**Application Framework:** Python Flask  
**Database:** SQLite  
**Testing Type:** Manual Security Testing  
**Testing Date:** 6 December 2026  
**Environment:** Local development environment

---

## 1. Introduction

This document describes the security testing conducted on the Secure Messaging Web Application.

The purpose of the testing was to evaluate whether the application protects user accounts, messages, sessions, database records and administrative functionality against common web application security threats.

The testing focused on authentication, authorization, input validation, session management, password security, Cross-Site Scripting (XSS), SQL injection, Insecure Direct Object References (IDOR) and Cross-Site Request Forgery (CSRF).

## 2. Testing Objectives

The main objectives were to:

- Verify that users must authenticate before accessing protected resources.
- Confirm that normal users cannot access administrator-only functionality.
- Test whether users can access messages belonging to other users.
- Check whether login inputs are protected against SQL injection.
- Verify that malicious scripts cannot execute through message content.
- Confirm that CSRF protection rejects requests without valid tokens.
- Verify that logout invalidates authenticated sessions.
- Confirm that passwords are stored as hashes rather than plaintext.
- Verify that relevant application events are recorded in audit logs.

## 3. Testing Scope

The following components were included in the assessment:

| Component | Testing focus |
|---|---|
| Registration | User account creation and input handling |
| Login | Authentication and SQL injection |
| Messaging | Message ownership and XSS |
| Admin dashboard | Role-based access control |
| Session management | Logout and session invalidation |
| CSRF protection | Request token validation |
| Database | Password storage |
| Audit logging | Recording application events |

Testing was limited to the local application environment.

## 4. Test Environment

The application was developed using:

- Python
- Flask
- SQLite
- Flask-WTF for CSRF protection
- Werkzeug password hashing and verification
- PowerShell and a web browser for local testing

Two user accounts with different roles were used during testing:

| Account | Role |
|---|---|
| tshego123 | Admin |
| tester456 | Normal user |

Passwords are intentionally excluded from this report.

## 5. Security Test Cases

### ST-01: SQL Injection Testing

**Category:** Injection  
**Objective:** Determine whether malicious SQL input can bypass login authentication.

**Test procedure:**
1. Navigate to the login page.
2. Enter the following payload into the login field: `' OR '1'='1' --`
3. Submit the login form.
4. Observe the authentication response.

**Expected result:**  
The application should reject the login attempt and should not authenticate the user.

**Actual result:**  
The login attempt failed. Authentication was not bypassed.

**Status:** PASS

**Security control:** Parameterized SQL queries and authentication validation.

### ST-02: IDOR Testing

**Category:** Broken Access Control  
**Objective:** Determine whether one user can access another user's private messages.

**Test procedure:**
1. Log in using a normal user account.
2. Identify a message belonging to another user.
3. Attempt to access the message using its reference.
4. Observe the server response.

**Expected result:**  
The application should prevent unauthorized access to messages that do not belong to the authenticated user.

**Actual result:**  
The application returned HTTP 404 Not Found when the user attempted to access a message they did not own.

**Status:** PASS

**Security control:** Server-side message ownership verification.

### ST-03: Administrator Access Control Testing

**Category:** Authorization  
**Objective:** Verify that normal users cannot access administrator-only pages.

**Test procedure:**
1. Log in using the normal user account.
2. Attempt to access `/admin`.
3. Attempt to access `/admin/users`.
4. Observe the responses.

**Expected result:**  
The application should reject unauthorized access to administrator-only routes.

**Actual result:**  
Both requests returned HTTP 403 Forbidden.

**Status:** PASS

**Security control:** Role-based access control and server-side authorization checks.

### ST-04: Cross-Site Scripting (XSS) Testing

**Category:** Injection  
**Objective:** Determine whether malicious JavaScript can execute through message content.

**Test procedure:**
1. Log in to the application.
2. Navigate to the messaging functionality.
3. Submit the following message: `<script>alert('XSS')</script>`
4. Open the receiving user's messages.
5. Observe whether the script executes.

**Expected result:**  
The application should display or safely handle the submitted content without executing JavaScript.

**Actual result:**  
The submitted script did not execute when the message was displayed.

**Status:** PASS

**Security control:** Safe output rendering and input handling.

### ST-05: CSRF Protection Testing

**Category:** Request Forgery  
**Objective:** Verify that the application rejects state-changing requests without valid CSRF tokens.

**Test procedure:**
1. Authenticate to the application.
2. Submit a POST request to `/logout` without a valid CSRF token.
3. Observe the response.

**Expected result:**  
The application should reject the request.

**Actual result:**  
The application returned HTTP 400 Bad Request.

**Status:** PASS

**Security control:** Flask-WTF CSRF protection.

### ST-06: Session Invalidation Testing

**Category:** Session Management  
**Objective:** Verify that authenticated sessions are invalidated after logout.

**Test procedure:**
1. Log in to the application.
2. Access the dashboard.
3. Log out.
4. Attempt to access the dashboard again.

**Expected result:**  
The application should prevent access to protected pages after logout and redirect the user to the login page.

**Actual result:**  
The application redirected the user to the login page after the dashboard was accessed again.

**Status:** PASS

**Security control:** Server-side session invalidation and authentication checks.

### ST-07: Password Storage Testing

**Category:** Password Security  
**Objective:** Determine whether passwords are stored securely in the database.

**Test procedure:**
1. Access the SQLite database.
2. Inspect the users table.
3. Review the password-related database values.
4. Determine whether passwords are stored as plaintext or hashes.

**Expected result:**  
Passwords should be stored as secure hashes and should not be readable as plaintext.

**Actual result:**  
The database inspection showed that passwords were stored as hashes.

**Status:** PASS

**Security control:** Werkzeug password hashing and password verification.

### ST-08: Audit Logging Verification

**Category:** Security Monitoring  
**Objective:** Verify that application events are recorded in the audit log.

**Test procedure:**
1. Perform application activities that generate audit events.
2. Access the audit log using the appropriate administrator functionality.
3. Inspect the recorded entries.

**Expected result:**  
Relevant application events should be recorded and accessible to authorized administrators.

**Actual result:**  
The audit log query returned the expected records during testing.

**Status:** PASS

**Security control:** Application audit logging and administrator access restrictions.

---

## 6. Test Results Summary

| Test ID | Security test | Result |
|---|---|---|
| ST-01 | SQL Injection | PASS |
| ST-02 | IDOR | PASS |
| ST-03 | Administrator Access Control | PASS |
| ST-04 | Cross-Site Scripting | PASS |
| ST-05 | CSRF Protection | PASS |
| ST-06 | Session Invalidation | PASS |
| ST-07 | Password Storage | PASS |
| ST-08 | Audit Logging | PASS |

**Total test cases:** 8  
**Passed:** 8  
**Failed:** 0  
**Pass rate:** 100%

*Note: This pass rate applies only to the eight documented test scenarios. It does not mean that every possible vulnerability has been identified or eliminated.*

## 7. Recommendations

The following recommendations are provided to maintain and improve the application's security:

1. Continue using parameterized SQL queries to prevent SQL injection.
2. Maintain server-side authorization checks for administrative functionality.
3. Verify ownership of user-specific resources before returning data.
4. Continue using safe output rendering to prevent XSS.
5. Enforce CSRF protection on state-changing requests.
6. Invalidate server-side sessions during logout.
7. Continue storing passwords using secure password-hashing methods.
8. Monitor audit logs for suspicious application activity.
9. Keep Flask and other dependencies updated.
10. Perform additional automated and manual security testing before deployment.

## 8. Conclusion

The security testing conducted on the Secure Messaging Web Application demonstrated that the tested security controls behaved as expected.

The application successfully rejected the tested SQL injection attempt, prevented unauthorized access to private messages, restricted administrative routes, prevented execution of the tested XSS payload, rejected a request without a valid CSRF token, invalidated sessions after logout and stored passwords as hashes.

The audit logging functionality also recorded the expected events during testing.

These results indicate that the application has implemented important security controls. Further testing is recommended to assess additional attack scenarios and strengthen confidence in the application's overall security.

## 9. Supporting Evidence

Screenshots and other supporting evidence should be stored in the project's `evidence` directory.

Recommended evidence files:

| Evidence ID | Description |
|---|---|
| EV-01 | SQL injection attempt rejected |
| EV-02 | Unauthorized message access returning HTTP 404 |
| EV-03 | Normal user denied access to `/admin` |
| EV-04 | Normal user denied access to `/admin/users` |
| EV-05 | XSS payload displayed without script execution |
| EV-06 | CSRF request rejected with HTTP 400 |
| EV-07 | Dashboard access denied after logout |
| EV-08 | Password hashes visible in SQLite database |
| EV-09 | Audit log records displayed |

**Report status:** Initial security testing report completed. Supporting screenshots should be attached before final submission.