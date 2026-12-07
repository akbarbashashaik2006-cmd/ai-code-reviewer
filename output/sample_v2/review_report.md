# Code Review Report (Stages 1-3: static analysis only)

- Target: `samples/vulnerable_app`
- Generated: 2026-12-07T18:18:58
- Analyzer: Semgrep 1.188.0 with rules: security-basics.yaml
- Files reviewed: 4 (java: 1, python: 2, javascript: 1), 146 lines, 21 functions

## Summary

| Severity | Findings |
| --- | --- |
| High | 8 |
| Medium | 9 |
| Low | 0 |
| **Total** | **17** |

## Findings

### F001 - High - java-sql-injection-concatenation

- Location: UserDao.java:17 (in `UserDao.findUser`)
- CWE: CWE-89: SQL Injection
- OWASP: A03:2021 - Injection
- Analyzer message: SQL query is built by string concatenation. Use a PreparedStatement with parameters.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        return st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
```

### F002 - High - java-command-injection

- Location: UserDao.java:32 (in `UserDao.backup`)
- CWE: CWE-78: OS Command Injection
- OWASP: A03:2021 - Injection
- Analyzer message: An OS command is built from a variable. Validate input and pass arguments separately.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        return Runtime.getRuntime().exec("tar -czf backup.tgz " + dir);
```

### F003 - High - python-sql-injection

- Location: app.py:26 (in `find_user`)
- CWE: CWE-89: SQL Injection
- OWASP: A03:2021 - Injection
- Analyzer message: A SQL query is built with string formatting and reaches execute(). Use a parameterised query.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")
```

### F004 - High - python-shell-command-injection

- Location: app.py:42 (in `ping_host`)
- CWE: CWE-78: OS Command Injection
- OWASP: A03:2021 - Injection
- Analyzer message: A shell command is built from a variable. Pass arguments as a list and avoid shell=True.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
```

### F005 - High - python-eval-exec

- Location: app.py:46 (in `calculate`)
- CWE: CWE-95: Eval Injection
- OWASP: A03:2021 - Injection
- Analyzer message: eval()/exec() on a non-constant value can run attacker-controlled code.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    return eval(expression)
```

### F006 - High - python-unsafe-deserialisation

- Location: app.py:50 (in `load_session`)
- CWE: CWE-502: Deserialization of Untrusted Data
- OWASP: A08:2021 - Software and Data Integrity Failures
- Analyzer message: Deserialising untrusted data with pickle or yaml.load can execute arbitrary code.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    return pickle.loads(data)
```

### F007 - High - python-unsafe-deserialisation

- Location: app.py:55 (in `load_config`)
- CWE: CWE-502: Deserialization of Untrusted Data
- OWASP: A08:2021 - Software and Data Integrity Failures
- Analyzer message: Deserialising untrusted data with pickle or yaml.load can execute arbitrary code.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        return yaml.load(fh)
```

### F008 - High - python-sql-injection

- Location: services.py:20 (in `add_student`)
- CWE: CWE-89: SQL Injection
- OWASP: A03:2021 - Injection
- Analyzer message: A SQL query is built with string formatting and reaches execute(). Use a parameterised query.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        cur.execute(query)
```

### F009 - Medium - java-hardcoded-secret

- Location: UserDao.java:8
- CWE: CWE-798: Use of Hard-coded Credentials
- OWASP: A07:2021 - Identification and Authentication Failures
- Analyzer message: A credential appears to be hard-coded in source code.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    private static final String DB_PASSWORD = "s3cr3t!";
```

### F010 - Medium - java-weak-hash

- Location: UserDao.java:27 (in `UserDao.hash`)
- CWE: CWE-327: Use of a Broken or Risky Cryptographic Algorithm
- OWASP: A02:2021 - Cryptographic Failures
- Analyzer message: MD5 and SHA-1 are broken for security use.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        MessageDigest md = MessageDigest.getInstance("MD5");
```

### F011 - Medium - python-hardcoded-secret

- Location: app.py:15
- CWE: CWE-798: Use of Hard-coded Credentials
- OWASP: A07:2021 - Identification and Authentication Failures
- Analyzer message: A credential appears to be hard-coded in source code. Load it from configuration or a secret store.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
ADMIN_PASSWORD = "admin123"
```

### F012 - Medium - python-hardcoded-secret

- Location: app.py:16
- CWE: CWE-798: Use of Hard-coded Credentials
- OWASP: A07:2021 - Identification and Authentication Failures
- Analyzer message: A credential appears to be hard-coded in source code. Load it from configuration or a secret store.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
PASSWORD_HINT = "Use at least 8 characters"
```

### F013 - Medium - python-weak-hash

- Location: app.py:38 (in `hash_password`)
- CWE: CWE-327: Use of a Broken or Risky Cryptographic Algorithm
- OWASP: A02:2021 - Cryptographic Failures
- Analyzer message: MD5 and SHA-1 are broken for security use such as password hashing.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    return hashlib.md5(password.encode()).hexdigest()
```

### F014 - Medium - python-hardcoded-secret

- Location: services.py:12
- CWE: CWE-798: Use of Hard-coded Credentials
- OWASP: A07:2021 - Identification and Authentication Failures
- Analyzer message: A credential appears to be hard-coded in source code. Load it from configuration or a secret store.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
TOKEN_HEADER = "X-Auth-Token"
```

### F015 - Medium - python-template-autoescape-disabled

- Location: services.py:32 (in `make_template_env`)
- CWE: CWE-79: Cross-site Scripting
- OWASP: A03:2021 - Injection
- Analyzer message: HTML autoescaping is turned off, so user input rendered in templates can lead to cross-site scripting.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    return Environment(loader=FileSystemLoader("templates"), autoescape=False)
```

### F016 - Medium - python-tls-verification-disabled

- Location: services.py:36 (in `fetch_profile`)
- CWE: CWE-295: Improper Certificate Validation
- OWASP: A02:2021 - Cryptographic Failures
- Analyzer message: TLS certificate verification is disabled.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
    return requests.get(url, verify=False, timeout=5).json()
```

### F017 - Medium - python-weak-hash

- Location: services.py:41 (in `file_checksum`)
- CWE: CWE-327: Use of a Broken or Risky Cryptographic Algorithm
- OWASP: A02:2021 - Cryptographic Failures
- Analyzer message: MD5 and SHA-1 are broken for security use such as password hashing.
- LLM explanation / fix / verification: not implemented yet (Stages 4-7)
- Approval status: pending

```
        return hashlib.md5(fh.read(), usedforsecurity=False).hexdigest()
```
