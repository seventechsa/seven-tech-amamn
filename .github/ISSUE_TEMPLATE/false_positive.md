---
name: False Positive Report
about: Report a rule that flagged safe code incorrectly
title: "[FP] <rule-id>: short description"
labels: false-positive
---

### Rule ID
e.g. `sast/php-raw-sql-interpolation`

### Minimal Safe Code Snippet
```php
// Paste the smallest safe code example that triggered the alert
```

### Expected Behavior
Explain why this snippet is safe and should not be flagged.
