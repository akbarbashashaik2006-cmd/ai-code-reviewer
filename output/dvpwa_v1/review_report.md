# Code Review Report (Stages 1-3: static analysis only)

- Target: `https://github.com/anxolerd/dvpwa.git`
- Generated: 2026-12-07T18:18:56
- Analyzer: Semgrep 1.188.0 with rules: security-basics-v1.yaml
- Files reviewed: 25 (python: 21, javascript: 4), 10709 lines, 451 functions

## Summary

| Severity | Findings |
| --- | --- |
| High | 0 |
| Medium | 1 |
| Low | 0 |
| **Total** | **1** |

## Findings

### F001 - Medium - python-weak-hash

- Location: sqli/dao/user.py:41 (in `User.check_password`)
- CWE: CWE-327: Use of a Broken or Risky Cryptographic Algorithm
- OWASP: A02:2021 - Cryptographic Failures
- Analyzer message: MD5 and SHA-1 are broken for security use such as password hashing.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        return self.pwd_hash == md5(password.encode('utf-8')).hexdigest()
```
