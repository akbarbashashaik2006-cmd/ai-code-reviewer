# Code Review Report (Stages 1-3: static analysis only)

- Target: `https://github.com/anxolerd/dvpwa.git`
- Generated: 2026-12-07T18:19:00
- Analyzer: Semgrep 1.188.0 with rules: security-basics.yaml
- Files reviewed: 25 (python: 21, javascript: 4), 10709 lines, 451 functions

## Summary

| Severity | Findings |
| --- | --- |
| High | 1 |
| Medium | 2 |
| Low | 0 |
| **Total** | **3** |

## Findings

### F001 - High - python-sql-injection

- Location: sqli/dao/student.py:45 (in `Student.create`)
- CWE: CWE-89: SQL Injection
- OWASP: A03:2021 - Injection
- Analyzer message: A SQL query is built with string formatting and reaches execute(). Use a parameterised query.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
            await cur.execute(q)
```

### F002 - Medium - python-template-autoescape-disabled

- Location: sqli/app.py:33 (in `init`)
- CWE: CWE-79: Cross-site Scripting
- OWASP: A03:2021 - Injection
- Analyzer message: HTML autoescaping is turned off, so user input rendered in templates can lead to cross-site scripting.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    setup_jinja(app, loader=PackageLoader('sqli', 'templates'),
                context_processors=[csrf_processor, auth_user_processor],
                autoescape=False)
```

### F003 - Medium - python-weak-hash

- Location: sqli/dao/user.py:41 (in `User.check_password`)
- CWE: CWE-327: Use of a Broken or Risky Cryptographic Algorithm
- OWASP: A02:2021 - Cryptographic Failures
- Analyzer message: MD5 and SHA-1 are broken for security use such as password hashing.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        return self.pwd_hash == md5(password.encode('utf-8')).hexdigest()
```
