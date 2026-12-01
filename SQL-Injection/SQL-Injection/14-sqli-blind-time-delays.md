# Blind SQL Injection (Time-Based) in `TrackingId` Cookie via PostgreSQL `pg_sleep()`

## Summary
A time-based blind SQL injection vulnerability exists in the `TrackingId` session cookie on the `/filter` endpoint (`GET /filter?category=Gifts`). Although the application suppresses database error messages and returns identical `HTTP/2 200 OK` responses regardless of query outcome, user-supplied cookie input is concatenated directly into a backend PostgreSQL query. By injecting a string concatenation operator (`||`) followed by a `(SELECT pg_SLEEP(10))` subquery, an unauthenticated attacker can induce deterministic server-side execution delays, confirming arbitrary SQL execution.

* **Vulnerability Class:** SQL Injection (Time-Based Blind)
* **CWE:** CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
* **OWASP Top 10:** A03:2021 – Injection
* **Affected Endpoint:** `GET /filter?category=Gifts`
* **Affected Parameter:** `Cookie: TrackingId`
* **Original Tracking ID:** `eC5HszxNnWwndI2U`
* **Backend Database:** PostgreSQL

---

## Steps to Reproduce

1. **Capture Baseline Request & Measure Response Time:**
   Open the target application in Burp Suite's browser, navigate to a category filter (`GET /filter?category=Gifts`), send the request from **Proxy > HTTP history** to **Repeater**, and execute it unmodified to establish a baseline response time:

   ```http
   GET /filter?category=Gifts HTTP/2
   Host: 0a38001c03849c7a800722a000c700f4.web-security-academy.net
   Cookie: TrackingId=eC5HszxNnWwndI2U; session=jE6JP7EZFbfLRVygnV4TURbDmTceMuQx

The server responds with HTTP/2 200 OK (5,517 bytes) in 182 milliseconds.


1.Fingerprint Backend Database via Time-Delay Probes:
Because verbose errors and query outputs are suppressed, test DBMS-specific sleep functions to identify the backend database engine. Testing MySQL SLEEP(10) syntax produces no delay, confirming the backend is not MySQL.

2.Trigger 10-Second Delay with PostgreSQL pg_SLEEP(10):
Modify the TrackingId cookie to close the string literal ('), concatenate a subquery calling PostgreSQL's pg_SLEEP(10) function (|| (SELECT pg_SLEEP(10))), and comment out the remainder of the query (--):


```
GET /filter?category=Gifts HTTP/2
Host: 0a38001c03849c7a800722a000c700f4.web-security-academy.net
Cookie: TrackingId=eC5HszxNnWwndI2U' || (SELECT pg_SLEEP(10))--; session=jE6JP7EZFbfLRVygnV4TURbDmTceMuQx
```

The server pauses execution for 10 seconds before returning the identical HTTP/2 200 OK (5,517 bytes) response in 10,304 milliseconds, confirming blind SQL injection and PostgreSQL backend execution.

3.Verify Lab Completion:
Refresh the lab page in the browser to confirm the lab is marked solved.


## Expected vs. Actual Behavior
Expected Behavior: The application should bind the TrackingId cookie value as a parameterized string literal so SQL operators (', ||) and functions (pg_SLEEP()) are never parsed or executed by the database.

Actual Behavior: Injected SQL expressions inside TrackingId are executed directly by PostgreSQL, allowing an attacker to control query execution timing (182 ms baseline vs. 10,304 ms delayed response) despite identical HTTP response bodies.


## Proof of Concept (Screenshots)
1. Baseline Request (182 ms Response Time)
   ![Baseline Request Response Time](../screenshots/sqli-14-baseline.png)
3. PostgreSQL pg_SLEEP(10) Payload (10,304 ms Delayed Response)
   ![PostgreSQL 10-Second Time Delay](../screenshots/sqli-14-pg-sleep-delay.png)
4. Lab 14 Solved
   ![Lab 14 Solved](../screenshots/sqli-14-solved.png)

## Impact
An unauthenticated remote attacker can weaponize this time-based blind SQL injection using conditional CASE WHEN ... THEN pg_SLEEP(10) statements to enumerate database schemas, table names, and sensitive records (such as administrative credentials and session tokens) character by character, leading to full administrative compromise.

## Remediation
Use Parameterized Queries (Prepared Statements): Bind the TrackingId cookie value as a query parameter instead of concatenating raw cookie strings into SQL statements.

Apply Least Privilege to Database Accounts: Restrict the web application's database user permissions so unnecessary administrative or system-level functions cannot be abused.
