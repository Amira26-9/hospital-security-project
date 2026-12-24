# Security Documentation — City Hospital Appointment Portal

## Project Overview

**Institution:** City Hospital — Hospital Appointment Portal.

The application allows patients to register, log in, search for doctors, view schedules, and book appointments. Doctors can view their assigned patients and write medical notes.

**Technologies:** Python, Flask, SQLite.

The project contains two versions:
- `app_vulnerable.py`: intentionally vulnerable version for educational testing.
- `app_secure.py`: version containing security improvements.

All security testing was performed on the local machine using `127.0.0.1` for educational purposes and with test accounts.

---

## 0. Links

| Item | Link |
|---|---|
| Source Code (GitHub) | Add repository link |
| Practical Recording (Google Drive) | Add recording link |
| ZAP Before Report | `evidence/zap_before_vulnerable.html` |
| ZAP After Report | `evidence/zap_after_secure_5001.html` |

---

## 1. Assets

| # | Asset | Type | Importance |
|---|---|---|---|
| A1 | User login credentials | Confidentiality | Prevent unauthorized account access |
| A2 | Patient and appointment data | Confidentiality and Privacy | Protect patient information |
| A3 | Medical notes | Confidentiality and Integrity | Only authorized doctors should manage notes |
| A4 | User session cookies | Confidentiality and Integrity | Prevent session misuse |
| A5 | Appointment and booking records | Integrity and Availability | Prevent unauthorized modifications |
| A6 | Application database | Confidentiality and Integrity | Protect stored application data |
| A7 | Audit log | Integrity | Track important application activities |

---

## 2. Roles and Permissions

The application supports two main roles: Patient and Doctor. Guests can access public pages.

| Page / Route | Guest | Patient | Doctor |
|---|---|---|---|
| `/`, `/search`, `/doctors/<id>` | Allowed | Allowed | Allowed |
| `/register`, `/login` | Allowed | Not applicable | Not applicable |
| `/dashboard` | Denied | Own appointments | Assigned patients |
| `/book` | Denied | Allowed | According to application rules |
| `/appointment/<id>` | Denied | Own appointments | Assigned patients |
| `/appointment/<id>/cancel` | Denied | Own appointments | Denied |
| `/appointment/<id>/note` | Denied | Denied | Authorized patients only |
| `/doctor` | Denied | Denied | Allowed |
| `/logout` | Not applicable | Allowed | Allowed |

Authorization is implemented through login and role checks, together with appointment ownership checks.

---

## 3. Potential Threats

| # | Threat | Target Asset | Affected Area | Risk |
|---|---|---|---|---|
| T1 | SQL Injection | A1, A6 | Login and Search | High |
| T2 | IDOR | A2, A3 | Appointment pages | High |
| T3 | Broken Access Control | A2 | Doctor pages | High |
| T4 | Stored XSS | A2, A3 | Medical notes | Medium |
| T5 | CSRF | A5 | POST requests | Medium |
| T6 | Brute Force | A1 | Login | Medium |
| T7 | Plaintext Password Storage | A1, A6 | Database | High |
| T8 | Weak Session Secret | A4 | Session management | High |
| T9 | Parameter Tampering | A5 | Booking | Medium |
| T10 | Information Disclosure | A6 | HTTP responses | Low |
| T11 | Sensitive Data Caching | A2 | Patient pages | Low |
| T12 | Clickjacking | A4 | Application pages | Low |

---

## 4. Practical Security Testing

### 4.1 SQL Injection

**Tool:** sqlmap.

The vulnerable application was tested on the local environment.

Evidence files:
- `evidence/01_sqlmap_login_vulnerable.txt`
- `evidence/03_sqlmap_search_vulnerable.txt`

The secure login test is documented in:
- `evidence/04_sqlmap_login_secure.txt`

The secure test reported that the tested parameters did not appear to be injectable.

Sensitive database contents and credentials must not be included in shared evidence or presentations. Any database-testing evidence should use test data and be sanitized before sharing.

### 4.2 Request Modification Using OWASP ZAP

OWASP ZAP Request Editor was used to inspect, modify, and resend search requests.

**Vulnerable application:**
- Original request: `GET /search?q=doctor`
- Modified request: `GET /search?q=nurse`
- Response: `HTTP/1.1 200 OK`

**Secure application:**
- Original request: `GET /search?name=&specialty=Cardiology&location=Cairo`
- Modified request: `GET /search?name=&specialty=Dermatology&location=Cairo`
- Response: `HTTP/1.1 200 OK`

Evidence:
- `evidence/05_intercept_modify.txt`

These tests demonstrate that ZAP Request Editor was used to inspect and modify requests.

**Important:** Both modified search requests were accepted. This test demonstrates request modification, but it does not prove that unauthorized access was blocked.

---
### 4.3 IDOR and Forced Browsing Protection Tests

Two additional access-control tests were performed against the secure application while logged in as the test account `patient1`.

**Test 1: IDOR Protection**

Target:

`http://127.0.0.1:5001/appointment/2`

Result:

The application displayed:

"You are not allowed to view this page."

Conclusion:

The secure application denied access to the requested appointment, demonstrating appointment access-control enforcement.

**Test 2: Forced Browsing Protection**

Target:

`http://127.0.0.1:5001/doctor`

Result:

The application displayed:

"You are not allowed to view this page."

Conclusion:

The secure application prevented a patient account from accessing the doctor-only page.

**Evidence:**

Both test results are documented in:

`evidence/05_intercept_modify.txt`

These tests demonstrate access-control enforcement in the secure application using test accounts.

## 5. OWASP ZAP Security Scan

Two automated scans were performed against the local application.

### 5.1 Before Scan — Vulnerable Application

Target:

`http://127.0.0.1:5000`

Report:

`evidence/zap_before_vulnerable.html`

| Risk Level | Number of Alerts |
|---|---:|
| High | 2 |
| Medium | 3 |
| Low | 4 |
| Informational | 2 |

High-risk alerts:
- Path Traversal
- SQL Injection

These are scanner findings and should be interpreted with their individual evidence. A scanner alert alone does not establish that every reported issue is exploitable.

### 5.2 After Scan — Secure Application

Target:

`http://127.0.0.1:5001`

Report:

`evidence/zap_after_secure_5001.html`

| Risk Level | Number of Alerts |
|---|---:|
| High | 0 |
| Medium | 3 |
| Low | 6 |
| Informational | 6 |

Medium alerts:
1. Absence of Anti-CSRF Tokens
2. Content Security Policy (CSP) Header Not Set
3. Missing Anti-clickjacking Header

Low alerts:
1. Cookie with SameSite Attribute None
2. Cookie without SameSite Attribute
3. Server Leaks Version Information
4. Strict-Transport-Security Header Not Set
5. Timestamp Disclosure - Unix
6. X-Content-Type-Options Header Missing

Informational alerts:
1. Authentication Request Identified
2. Loosely Scoped Cookie
3. Re-examine Cache-control Directives
4. Retrieved from Cache
5. Session Management Response Identified
6. User Controllable HTML Element Attribute (Potential XSS)

### 5.3 Before and After Comparison

| Risk Level | Before | After |
|---|---:|---:|
| High | 2 | 0 |
| Medium | 3 | 3 |
| Low | 4 | 6 |
| Informational | 2 | 6 |

**Conclusion:**

The After scan reported zero High alerts, compared with two High alerts in the Before scan.

However, three Medium alerts and six Low alerts remain. These findings require further investigation and remediation.

The scan results do not prove that the application is completely secure.

---

## 6. Security Improvements and Mitigations

The secure application includes security improvements intended to reduce common web vulnerabilities.

| Threat | Security Improvement | Relevant Code Area |
|---|---|---|
| SQL Injection | Parameterized SQL queries | Login and Search |
| IDOR | Appointment ownership validation | Appointment access |
| Broken Access Control | Authentication and role checks | Protected routes |
| Stored XSS | Jinja automatic output escaping | Templates |
| CSRF | CSRF protection should be verified and tested | Forms and POST routes |
| Brute Force | Login attempt restrictions | Login handling |
| Plaintext Passwords | Password hashing | Authentication |
| Weak Session Secret | Random secret key configuration | Flask configuration |
| Parameter Tampering | Server-side booking validation | Booking logic |
| Information Disclosure | Safer error responses and server configuration | HTTP responses |
| Sensitive Data Caching | No-store cache directives | Response headers |
| Clickjacking | Frame protection headers | Security headers |

**Important ZAP finding:**

The After report still identifies missing CSRF tokens, CSP, and anti-clickjacking headers. Therefore, these protections must be reviewed in the running application and verified through additional tests before claiming that they are fully resolved.

---

## 7. Automated Security Tests

The project includes:

`test_security.py`

The team reported that the test suite passed 32 out of 32 tests.

The tests cover security behavior and application features, including:
- Authentication and authorization.
- SQL injection protection.
- Input validation.
- Security headers.
- Appointment operations.
- Medical note permissions.
- Login restrictions.

The test result should be reproduced and recorded when preparing the final demonstration.

---

## 8. Limitations

- The application uses Flask's development server. Production deployment requires a production-ready server.
- HTTPS deployment requires a trusted certificate.
- Some security headers and cookie settings still require review based on the latest ZAP report.
- Automated scanning cannot identify every possible security issue.
- Further manual testing is required before production deployment.

---

## 9. Team Responsibilities and Final Deliverables

The team should confirm responsibility for:
- SQL injection testing.
- Request inspection and modification.
- ZAP Before and After scans.
- Security documentation.
- Practical recording.
- Final presentation.

### Evidence Directory

The `evidence/` folder contains the testing evidence and ZAP reports.

The practical recording must be completed, uploaded to Google Drive, and its link added to this document.

The GitHub repository link must also be added before final submission.