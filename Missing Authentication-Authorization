# CMS-master (code-projects.org) — Missing Authentication/Authorization on Staff/Manager Pages

## Summary
Staff and manager pages in **CMS-master** (`managerhome.php`, `staffhome.php`,
`addvendor.php`, and other admin pages/write-handlers) never verify that a
valid authenticated session exists before rendering privileged content or
executing state-changing actions. Any unauthenticated remote user can request
these pages directly and get full access.

- **Vulnerability type:** Missing Authentication for Critical Function (CWE-306),
  secondary Missing Authorization (CWE-862)
- **Affected endpoints:** `managerhome.php`, `staffhome.php`, `addvendor.php`,
  `addartist.php`, `addagent.php`, `addevent.php`, `events_to_approve.php`,
  `managerapproval.php`, `vendorsuccess.php`, `updatevendorinfo.php`,
  `eventupdated.php`, `event_vendor.php`, `d_add_artist.php`, `bandsuccess.php`
  (representative list)
- **Authentication required:** None
- **CVSS 3.1:** 9.1 Critical — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`

## Affected Product
- **Project:** CMS in PHP, CSS, JavaScript and MySQL ("Concert Management System", folder `CMS-master`)
- **Vendor / Source:** code-projects.org
- **Version:** 1.0

## Root Cause
Most staff/manager scripts include `connection.php` (which starts a session)
or call `session_start()`, but never check that `$_SESSION['id']` (or a role)
is actually set before serving the page or performing a write. Only two
endpoints in the whole app (`staffhome1.php`, `report2.php`) have an explicit
`isset($_SESSION['id'])` guard.

```php
// managerhome.php — representative (original source)
<?php
require_once('connection.php');
?>
...
$mid = $_SESSION['mid'];                  // no isset()/auth guard
$result = mysql_query("select * from concert
                       where status='created' and manager_id='$mid'");
```

Write handlers follow the same pattern, e.g. `vendorsuccess.php` runs
`INSERT` statements straight from POST data with no auth check, and
`managerapproval.php` accepts an unauthenticated `concert` GET parameter that
`eventupdated.php` later uses to update records — again with no auth check.

## Steps to Reproduce

1. Clear all cookies and request privileged pages directly:
   ```bash
   curl -sS -o addvendor.html   -w '%{http_code}\n' 'http://<target>/CMS-master/addvendor.php'
   curl -sS -o staffhome.html   -w '%{http_code}\n' 'http://<target>/CMS-master/staffhome.php'
   curl -sS -o managerhome.html -w '%{http_code}\n' 'http://<target>/CMS-master/managerhome.php'
   ```
2. Observe `HTTP 200` for all three, with no login or session cookie,
   containing full admin UI content ("Add Vendor", "Recently added Events",
   "Events to be approved", etc.)
3. (Source review only, no data modified) Confirm the same lack of guard on
   the write handlers: `managerapproval.php?concert=1` without a session sets
   `$_SESSION['concertid']`; POSTing to `eventupdated.php` then runs an
   `UPDATE concert` with no authentication. `vendorsuccess.php`,
   `updatevendorinfo.php`, `event_vendor.php`, and `bandsuccess.php` behave the
   same way for their respective tables.

A ready-to-run version is in [`poc.sh`](./poc.sh).

## Impact
Any remote unauthenticated user can view staff/manager dashboards, discover
internal business data, load administrative forms, and invoke state-changing
handlers to create or modify vendors, artists, bands, events, and event
approvals — a complete bypass of the application's access-control boundary.

## Suggested Fix
Implement a central authentication/authorization guard required at the top
of every protected page and action handler (deny by default):

```php
session_start();
if (empty($_SESSION['id']) || ($_SESSION['role'] ?? '') !== 'manager') {
    http_response_code(403);
    exit('Forbidden');
}
// only authenticated managers reach this point
```

## Disclosure
Identified and validated through an authorized security assessment on a
private test deployment. Reported for CVE assignment; no production systems
were accessed.
