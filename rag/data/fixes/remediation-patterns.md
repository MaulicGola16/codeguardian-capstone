---
title: Remediation patterns (before and after)
source: CodeGuardian remediation patterns
url: internal://remediation/patterns-v1
doc_type: fix
topic: remediation
language: any
---

# Remediation Patterns

Before-and-after fix examples. Each section is one pair chunk that the scanner can cite
in a finding's suggested fix.

## Fix: SQL query built with an f-string (Python)
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; language=python -->

Before (vulnerable):

    query = f"SELECT id, email FROM users WHERE name = '{name}'"
    cursor.execute(query)

After (parameterised):

    cursor.execute("SELECT id, email FROM users WHERE name = ?", (name,))

Why: the driver sends `name` as data, so quotes in it cannot change the query. Use `%s`
instead of `?` for psycopg and MySQL drivers.

## Fix: shell command built from input (Python)
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021; language=python -->

Before (vulnerable):

    os.system("ping -c 1 " + host)
    subprocess.run(f"tar -czf {name}.tgz {folder}", shell=True)

After:

    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        raise ValueError("invalid host")
    subprocess.run(["ping", "-c", "1", "--", host], check=True, timeout=10)
    shutil.make_archive(name, "gztar", folder)

Why: no shell parses the input, and the host is validated with an allow-list.

## Fix: unpickling untrusted data (Python)
<!-- meta: cwe_id=CWE-502; owasp_id=A08:2021; language=python -->

Before (vulnerable):

    session = pickle.loads(base64.b64decode(cookie))

After:

    serializer = URLSafeSerializer(SECRET_KEY)   # itsdangerous, signs JSON
    session = SessionData.model_validate(serializer.loads(cookie))

Why: JSON cannot execute code, the signature stops tampering and the schema validates the
shape.

## Fix: unsafe YAML loading (Python)
<!-- meta: cwe_id=CWE-502,CWE-1395; owasp_id=A08:2021; language=python -->

Before: `config = yaml.load(text, Loader=yaml.Loader)` with `PyYAML==5.3.1`.
After: `config = yaml.safe_load(text)` and upgrade to `PyYAML>=6.0.1` in
`requirements.txt`.

## Fix: MD5 password hash (Python)
<!-- meta: cwe_id=CWE-328,CWE-916; owasp_id=A02:2021; language=python -->

Before (weak):

    stored = hashlib.md5(password.encode()).hexdigest()

After:

    from argon2 import PasswordHasher
    ph = PasswordHasher()
    stored = ph.hash(password)
    ph.verify(stored, attempt)   # raises on mismatch

Why: Argon2id is slow, salted and memory-hard, so stolen hashes resist cracking.

## Fix: hard-coded credentials (Python)
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021; language=python -->

Before (vulnerable):

    DB_PASSWORD = "Sup3rS3cret!"
    PAYMENT_API_SECRET = "sk_live_51H..."

After:

    DB_PASSWORD = os.environ["DB_PASSWORD"]          # injected from Key Vault
    PAYMENT_API_SECRET = os.environ["PAYMENT_API_SECRET"]

Then rotate both secrets, because they remain in git history.

## Fix: eval on input (Python)
<!-- meta: cwe_id=CWE-95; owasp_id=A03:2021; language=python -->

Before: `value = eval(request.args["qty"])`.
After: `value = int(request.args["qty"])`, or `ast.literal_eval(text)` when a Python
literal must be parsed.

## Fix: file or connection not closed (Python)
<!-- meta: cwe_id=CWE-772; language=python -->

Before (leak on every path, and on errors):

    f = open(path)
    data = f.read()
    conn = sqlite3.connect(DB)
    rows = conn.execute(sql, params).fetchall()

After:

    with open(path, encoding="utf-8") as f:
        data = f.read()
    with closing(sqlite3.connect(DB)) as conn:
        rows = conn.execute(sql, params).fetchall()

## Fix: fetchone result used without a None check (Python)
<!-- meta: cwe_id=CWE-476; language=python -->

Before: `price = cursor.execute(sql, (sku,)).fetchone()[0]` raises `TypeError` when the
SKU does not exist.
After:

    row = cursor.execute(sql, (sku,)).fetchone()
    if row is None:
        raise ProductNotFound(sku)
    price = row[0]

## Fix: off-by-one loop and mutable default (Python)
<!-- meta: cwe_id=CWE-193,CWE-1188; language=python -->

Before:

    def add_item(item, cart=[]):
        cart.append(item)
    for i in range(len(items) + 1):
        total += items[i].price

After:

    def add_item(item, cart=None):
        cart = [] if cart is None else cart
        cart.append(item)
    total = sum(item.price for item in items)

## Fix: innerHTML with user input (JavaScript)
<!-- meta: cwe_id=CWE-79; owasp_id=A03:2021; language=javascript -->

Before: `el.innerHTML = "Hello " + params.get("name")`.
After: `el.textContent = "Hello " + params.get("name")`, or
`el.innerHTML = DOMPurify.sanitize(html)` when markup is required.

## Fix: exec with input (Node.js)
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021; language=javascript -->

Before: `exec("convert " + req.query.file + " out.png")`.
After: `execFile("convert", ["--", safeName, "out.png"])` with `safeName` checked against
an allow-list pattern.

## Fix: SQL template literal (Node.js)
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; language=javascript -->

Before: ``db.query(`SELECT * FROM orders WHERE id = ${req.params.id}`)``.
After: `db.query("SELECT * FROM orders WHERE id = $1", [req.params.id])`.
