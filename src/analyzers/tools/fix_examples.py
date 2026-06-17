from __future__ import annotations

# Built-in fix patterns for top CWEs × common languages.
# Key: (cwe_id_normalized, language_normalized)
# Value: fix code snippet as string

_FIX_DB: dict[tuple[str, str], str] = {
    ("cwe-89", "python"): (
        "# BEFORE (vulnerable):\n"
        "cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")\n\n"
        "# AFTER (parameterized query):\n"
        "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))"
    ),
    ("cwe-89", "java"): (
        "// BEFORE (vulnerable):\n"
        "stmt.execute(\"SELECT * FROM users WHERE id = \" + userId);\n\n"
        "// AFTER (PreparedStatement):\n"
        "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\n"
        "ps.setInt(1, userId);\n"
        "ps.execute();"
    ),
    ("cwe-89", "javascript"): (
        "// BEFORE (vulnerable):\n"
        "db.query(`SELECT * FROM users WHERE id = ${userId}`);\n\n"
        "// AFTER (parameterized):\n"
        "db.query('SELECT * FROM users WHERE id = $1', [userId]);"
    ),
    ("cwe-79", "python"): (
        "# BEFORE (vulnerable):\n"
        "return f\"<div>{user_input}</div>\"\n\n"
        "# AFTER (escaped):\n"
        "from markupsafe import escape\n"
        "return f\"<div>{escape(user_input)}</div>\""
    ),
    ("cwe-79", "javascript"): (
        "// BEFORE (vulnerable):\n"
        "element.innerHTML = userInput;\n\n"
        "// AFTER (safe):\n"
        "element.textContent = userInput;  // or use DOMPurify.sanitize(userInput)"
    ),
    ("cwe-22", "python"): (
        "# BEFORE (vulnerable):\n"
        "path = base_dir + '/' + user_input\n\n"
        "# AFTER (validated):\n"
        "from pathlib import Path\n"
        "safe_path = (Path(base_dir) / user_input).resolve()\n"
        "if not str(safe_path).startswith(str(Path(base_dir).resolve())):\n"
        "    raise ValueError('Path traversal detected')"
    ),
    ("cwe-798", "python"): (
        "# BEFORE (hardcoded):\n"
        "API_KEY = 'sk-abc123xyz'\n\n"
        "# AFTER (environment variable):\n"
        "import os\n"
        "API_KEY = os.environ.get('API_KEY')\n"
        "if not API_KEY:\n"
        "    raise RuntimeError('API_KEY environment variable not set')"
    ),
    ("cwe-798", "java"): (
        "// BEFORE (hardcoded):\n"
        "String apiKey = \"sk-abc123xyz\";\n\n"
        "// AFTER (environment variable):\n"
        "String apiKey = System.getenv(\"API_KEY\");\n"
        "if (apiKey == null) throw new RuntimeException(\"API_KEY not set\");"
    ),
    ("cwe-306", "python"): (
        "# BEFORE (missing auth check):\n"
        "@app.route('/admin/delete')\n"
        "def delete_user(): ...\n\n"
        "# AFTER (with authentication):\n"
        "@app.route('/admin/delete')\n"
        "@login_required\n"
        "@require_role('admin')\n"
        "def delete_user(): ..."
    ),
    ("cwe-502", "python"): (
        "# BEFORE (unsafe deserialization):\n"
        "import pickle\n"
        "obj = pickle.loads(user_data)\n\n"
        "# AFTER (use safe format):\n"
        "import json\n"
        "obj = json.loads(user_data)  # Never unpickle untrusted data"
    ),
    ("cwe-400", "python"): (
        "# BEFORE (unbounded resource):\n"
        "data = request.get_json()\n"
        "items = data['items']  # no limit\n\n"
        "# AFTER (bounded):\n"
        "MAX_ITEMS = 1000\n"
        "items = data['items'][:MAX_ITEMS]"
    ),
    ("cwe-327", "python"): (
        "# BEFORE (weak crypto):\n"
        "import md5\n"
        "hashed = md5.new(password).hexdigest()\n\n"
        "# AFTER (strong hash):\n"
        "import bcrypt\n"
        "hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())"
    ),
}

_GENERIC_TEMPLATE = (
    "Review the vulnerable code and apply the principle of least privilege.\n"
    "Validate all inputs, use parameterized queries for database access,\n"
    "and never trust user-supplied data without sanitization.\n"
    "Consult https://cwe.mitre.org/{cwe_path} for detailed remediation guidance."
)


def get_fix_example(cwe_id: str, language: str) -> dict:
    key = (cwe_id.lower().strip(), language.lower().strip())
    fix = _FIX_DB.get(key)

    if not fix:
        # Try language-agnostic match
        for (cwe, _), code in _FIX_DB.items():
            if cwe == key[0]:
                fix = code
                break

    if not fix:
        cwe_path = cwe_id.replace("CWE-", "definitions/").replace("cwe-", "definitions/")
        fix = _GENERIC_TEMPLATE.format(cwe_path=cwe_path)

    return {
        "cwe_id": cwe_id,
        "language": language,
        "fix_example": fix,
    }
