# CMS-master (code-projects.org) — Reflected XSS in `searchvendorresult.php`

## Summary
When no matching vendor is found, `searchvendorresult.php` in **CMS-master**
reflects the POST parameter `name` directly into the HTML response with no
output encoding, allowing an unauthenticated attacker to execute arbitrary
JavaScript in a victim's browser in the origin of the application.

- **Vulnerability type:** Cross-Site Scripting (CWE-79)
- **Affected endpoint:** `POST /CMS-master/searchvendorresult.php`
  (also `searchvendorresult1.php`)
- **Vulnerable parameter:** `name`
- **Authentication required:** None
- **CVSS 3.1:** 6.1 Medium — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

## Affected Product
- **Project:** CMS in PHP, CSS, JavaScript and MySQL ("Concert Management System", folder `CMS-master`)
- **Vendor / Source:** code-projects.org
- **Version:** 1.0

## Vulnerable Code
```php
$name = $_POST['name'];
$result = mysql_query("select * from vendor where name='$name'");
...
<div><center>No result found for your vendor search
<span style="color:red">"<?php echo $name;?>"</span> </center></div>
```
There is no `htmlspecialchars()` or other context-aware encoding, so an
HTML/JavaScript payload in `name` is interpreted by the victim's browser.
The same parameter is also concatenated into SQL at other lines; the PoC
payload deliberately avoids single-quote characters so the SQL stays
syntactically valid and the response reaches the reflection branch.

## Steps to Reproduce

1. Open `http://<target>/CMS-master/searchvendor.php` in a browser.
2. Enter the following payload in the **Name** field:
   ```html
   <script>document.body.innerHTML="<h1 style=color:red>XSS_EXECUTED</h1>"</script>
   ```
3. Click **Search**. The form posts to `searchvendorresult.php`, which
   reflects the unencoded script; the browser executes it and replaces the
   page body with the red text `XSS_EXECUTED`.
4. HTTP-only verification (no browser needed):
   ```bash
   curl -sS -X POST \
     --data-urlencode 'name=<script>document.body.innerHTML="<h1 style=color:red>XSS_EXECUTED</h1>"</script>' \
     'http://<target>/CMS-master/searchvendorresult.php'
   ```
   Observe the raw, unencoded payload inside the error message in the
   response body.

A ready-to-run version is in [`poc.sh`](./poc.sh).

## Impact
An attacker can execute arbitrary JavaScript in the origin of the affected
application when a victim submits a crafted search form (e.g. via an
attacker-hosted auto-submitting form). This can be used to steal session or
page data, perform actions as the victim, modify the page, or redirect the
victim to a phishing page. Because the attack requires the victim to submit
a crafted POST request, the CVSS impact requires user interaction and is
rated Medium.

## Suggested Fix
Encode all user-controlled output for the correct HTML context:

```php
<span style="color:red">"<?= htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>"</span>
```
Also deploy a restrictive Content-Security-Policy, avoid inline script where
practical, and fix the SQL injection in the same `name` parameter using
prepared statements.

## Disclosure
Identified and validated through an authorized security assessment on a
private test deployment. Reported for CVE assignment; no production systems
were accessed.
