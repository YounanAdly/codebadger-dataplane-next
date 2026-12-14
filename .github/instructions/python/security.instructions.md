---
description: "Use when a Python change touches security-relevant code: auth, SQL/ORM, subprocess, deserialization, templates, crypto, files, or AI/LLM pipelines."
applyTo: "**/*.py"
---

# Python Security

## Scope
Applies to Python backends, scripts, and AI/ML services (Django, FastAPI, Flask, SQLAlchemy, Celery, LangChain/OpenAI/Anthropic SDKs).

## Hard rules
1. **SQL, Command, Code & Template Injection (CWE-89/78/94/1336)**: never format SQL via f-strings/`.format()`/`%`/`+`; never use `subprocess(..., shell=True)`, `os.system`, `eval`, `exec`, or `render_template_string` / `jinja2.Template` on untrusted input.
2. **Deserialization & XXE (CWE-502/611)**: never call `pickle.loads`/`load`, `marshal.loads`, `shelve`, or `yaml.load` without `SafeLoader` on untrusted data; use `defusedxml` instead of stdlib `xml.etree`/`minidom` or `lxml` with `resolve_entities=True`.
3. **Path Traversal, Zip Slip & SSRF (CWE-22/918)**: validate file paths with `Path.resolve().is_relative_to(base_dir)` before `open`/`send_file`; never call `tarfile.extractall()` without `filter="data"` or per-member path validation; guard `requests`/`httpx`/`urllib` URLs against private/metadata IPs and never pass `verify=False`.
4. **Auth, Object Ownership & Secrets (CWE-639/862/798/338)**: enforce both authentication and object/tenant ownership (`filter(id=item_id, owner=user)`) on every endpoint; use `secrets` (never `random`) for tokens/OTPs; use Argon2/bcrypt for passwords and `hmac.compare_digest` for signatures.

## Review rules
- **Django / FastAPI / Flask specifics**: flag `DEBUG = True` in production settings, `@csrf_exempt` on cookie-auth views, `mark_safe`/`| safe` on user content, `**request.data` mass assignment, wildcard `CORSMiddleware(allow_origins=["*"], allow_credentials=True)`, and unverified JWT decoding (`options={"verify_signature": False}`).
- **Business Logic & Concurrency**: use `select_for_update()` inside `transaction.atomic()` for balance/inventory/coupon mutations; validate numeric ranges (reject negative quantities/prices).
- **AI / LLM & RAG Security (LLM01/LLM05/LLM06/LLM08:2025)**: never concatenate user/document text into system prompts; never execute LLM-generated Python/SQL/shell without sandboxing and allow-lists; filter vector/RAG retrieval strictly by the caller's tenant/ACL metadata before passing chunks to the model.
