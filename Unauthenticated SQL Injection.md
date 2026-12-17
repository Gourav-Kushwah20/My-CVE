# Unauthenticated SQL Injection in viewvendor.php (CMS-master, code-projects.org)

## Summary
viewvendor.php in CMS in PHP, CSS, JavaScript and MySQL (CMS-master 1.0, code-projects.org) concatenates the GET parameter vendorid directly into two SQL queries without parameterization, escaping, or integer casting. An unauthenticated attacker can use a UNION SELECT payload to read arbitrary data from the application's database, including the users table (credentials and roles).

- Vulnerability type: SQL Injection (CWE-89)
- Affected endpoint: GET /CMS-master/viewvendor.php?vendorid=<input>
- Vulnerable parameter: vendorid
- Authentication required: None
- CVSS 3.1: 7.5 High - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N

## Affected Product
- Project: CMS in PHP, CSS, JavaScript and MySQL (Concert Management System, folder CMS-master)
- Vendor / Source: code-projects.org
- Version: 1.0

## Vulnerable Code
```php
$vid = $_GET["vendorid"];
$result4 = mysql_query("select * from vendor where vendor_id='$vid'");
$row = mysql_fetch_row($result4);
...
$result5 = mysql_query("select categoryid from vendor_category where vendorid='$vid'");
```
The vendor table has five columns, so a five-value UNION SELECT injects an attacker-controlled row that the page renders directly in the Vendor Details table.

Sibling endpoints with the same root cause (also unauthenticated): viewevent.php (eventid), viewassignedevents.php (concert), managerapproval.php (concert), searchvendorresult.php / searchvendorresult1.php (name), artistadded.php (id), imgup2.php (id), plus write handlers eventupdated.php, vendorsuccess.php, updatevendorinfo.php.

## Steps to Reproduce
1. Confirm the endpoint with a normal vendor id:
