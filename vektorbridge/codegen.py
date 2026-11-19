"""Code generation: ApiSpec -> a typed, stdlib-only Python client.

The generated client uses only urllib, so it has no dependencies. Secrets
are read from environment variables at call time — the generator never writes
a captured token, cookie, or key into the output. That is deliberate: the
studied tool hardcodes captured credentials; VektorBridge does not.
"""

from __future__ import annotations

import re
from pathlib import Path

__all__ = ["generate_client_code", "generate_readme", "generate_example",
           "generate_all"]


def _singular(word):
    if len(word) > 1 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def function_name(endpoint):
    """Deterministic function name from method + path template."""
    segments = [s for s in endpoint.path.split("/") if s and s != "{id}"]
    resource = segments[-1] if segments else "root"
    resource = re.sub(r"[^a-zA-Z0-9]+", "_", resource).strip("_").lower()
    has_id = endpoint.path.rstrip("/").endswith("{id}")
    method = endpoint.method.upper()
    if method == "GET":
        if has_id:
            return f"get_{_singular(resource)}_by_id"
        return f"list_{resource}"
    if method == "POST":
        return f"create_{_singular(resource)}"
    if method in ("PUT", "PATCH"):
        if has_id:
            return f"update_{_singular(resource)}_by_id"
        return f"update_{_singular(resource)}"
    if method == "DELETE":
        if has_id:
            return f"delete_{_singular(resource)}_by_id"
        return f"delete_{_singular(resource)}"
    verb = method.lower()
    if has_id:
        return f"{verb}_{_singular(resource)}_by_id"
    return f"{verb}_{resource}"


def _unique_names(endpoints):
    seen = {}
    names = []
    for endpoint in endpoints:
        base = function_name(endpoint)
        count = seen.get(base, 0)
        seen[base] = count + 1
        names.append(base if count == 0 else f"{base}_{count + 1}")
    return names


def _auth_header_lines(endpoint, indent="    "):
    """Lines that add auth headers from environment variables."""
    auth = endpoint.auth
    if auth.kind == "bearer":
        return [f'{indent}token = os.environ.get("{auth.env_var}")',
                f"{indent}if token:",
                f'{indent}    headers["Authorization"] = "Bearer " + token']
    if auth.kind == "api_key":
        return [f'{indent}key = os.environ.get("{auth.env_var}")',
                f"{indent}if key:",
                f'{indent}    headers["{auth.detail}"] = key']
    if auth.kind == "csrf":
        return [f'{indent}token = os.environ.get("{auth.env_var}")',
                f"{indent}if token:",
                f'{indent}    headers["{auth.detail}"] = token']
    if auth.kind == "cookie":
        return [f'{indent}cookie = os.environ.get("{auth.env_var}")',
                f"{indent}if cookie:",
                f'{indent}    headers["Cookie"] = cookie']
    return []


def _function_code(endpoint, name):
    lines = []
    params = []
    path_params = re.findall(r"\{(\w+)\}", endpoint.path)
    for param in path_params:
        params.append(f"{param}: str")
    for query in endpoint.query_params:
        params.append(f"{query}: str | None = None")
    for field in endpoint.body_fields:
        type_name = endpoint.body_types.get(field, "str")
        params.append(f"{field}: {type_name} | None = None")
    signature = ", ".join(params)
    return_type = "dict | list | str"
    lines.append(f"def {name}({signature}) -> {return_type}:")
    lines.append(f'    """{endpoint.method} {endpoint.path}."""')
    path_expr = endpoint.path
    for param in path_params:
        path_expr = path_expr.replace("{" + param + "}",
                                      "{urllib.parse.quote(str(" + param +
                                      "), safe='')}")
    lines.append(f'    path = f"{path_expr}"')
    lines.append('    headers = {"Accept": "application/json"}')
    lines.extend(_auth_header_lines(endpoint))
    if endpoint.query_params:
        lines.append("    query = {")
        for query in endpoint.query_params:
            lines.append(f'        "{query}": {query},')
        lines.append("    }")
        lines.append("    query = {k: v for k, v in query.items() "
                     "if v is not None}")
    else:
        lines.append("    query = None")
    if endpoint.body_fields:
        lines.append("    body = {")
        for field in endpoint.body_fields:
            lines.append(f'        "{field}": {field},')
        lines.append("    }")
        lines.append("    body = {k: v for k, v in body.items() "
                     "if v is not None}")
    else:
        lines.append("    body = None")
    lines.append(f'    return _request("{endpoint.method}", path, '
                 "query=query, json_body=body, headers=headers)")
    lines.append("")
    lines.append("")
    return "\n".join(lines)


def generate_client_code(spec):
    """Generate the full client module source for an ApiSpec."""
    lines = []
    lines.append(f'"""Generated API client for {spec.name}.')
    lines.append("")
    lines.append(f"Base URL: {spec.base_url}")
    lines.append("")
    lines.append("Generated by VektorBridge from captured traffic. Secrets are")
    lines.append("read from environment variables at call time; nothing secret")
    lines.append("is hardcoded in this file.")
    lines.append('"""')
    lines.append("")
    lines.append("from __future__ import annotations")
    lines.append("")
    lines.append("import json")
    lines.append("import os")
    lines.append("import urllib.error")
    lines.append("import urllib.parse")
    lines.append("import urllib.request")
    lines.append("")
    lines.append("")
    lines.append(f'BASE_URL = "{spec.base_url}"')
    lines.append("")
    lines.append("")
    lines.append("def _request(method, path, query=None, json_body=None,")
    lines.append("             headers=None, timeout=30):")
    lines.append('    """Send one request and return parsed JSON or raw text."""')
    lines.append("    url = BASE_URL.rstrip('/') + path")
    lines.append("    if query:")
    lines.append("        url += '?' + urllib.parse.urlencode(query)")
    lines.append("    data = None")
    lines.append("    request_headers = dict(headers or {})")
    lines.append("    if json_body is not None:")
    lines.append("        data = json.dumps(json_body).encode('utf-8')")
    lines.append("        request_headers['Content-Type'] = 'application/json'")
    lines.append("    req = urllib.request.Request(url, data=data,")
    lines.append("                                 headers=request_headers,")
    lines.append("                                 method=method)")
    lines.append("    try:")
    lines.append("        with urllib.request.urlopen(req, timeout=timeout) as resp:")
    lines.append("            raw = resp.read().decode('utf-8', errors='replace')")
    lines.append("            content_type = resp.headers.get_content_type()")
    lines.append("    except urllib.error.HTTPError as exc:")
    lines.append("        raise RuntimeError(")
    lines.append("            f'Request failed: {method} {url} -> '" )
    lines.append("            f'HTTP {exc.code}') from exc")
    lines.append("    if content_type == 'application/json' and raw.strip():")
    lines.append("        return json.loads(raw)")
    lines.append("    return raw")
    lines.append("")
    lines.append("")
    names = _unique_names(spec.endpoints)
    for endpoint, name in zip(spec.endpoints, names):
        lines.append(_function_code(endpoint, name))
    return "\n".join(lines)


def generate_readme(spec):
    """Generate a README for the generated client."""
    lines = []
    lines.append(f"# {spec.name} — API client")
    lines.append("")
    lines.append(f"Base URL: `{spec.base_url}`")
    lines.append("")
    lines.append("Generated by VektorBridge from captured traffic. "
                 "Stdlib only — no dependencies.")
    lines.append("")
    lines.append("## Authentication")
    lines.append("")
    lines.append("Secrets are read from environment variables. "
                 "Set them before calling the client; nothing secret is "
                 "stored in the generated code.")
    lines.append("")
    env_vars = sorted({e.auth.env_var for e in spec.endpoints
                       if e.auth.env_var})
    if env_vars:
        for var in env_vars:
            lines.append(f"- `{var}`")
    else:
        lines.append("No authentication observed — no variables needed.")
    lines.append("")
    lines.append("## Endpoints")
    lines.append("")
    lines.append("| Method | Path | Function |")
    lines.append("| --- | --- | --- |")
    for endpoint, name in zip(spec.endpoints,
                              _unique_names(spec.endpoints)):
        lines.append(f"| {endpoint.method} | `{endpoint.path}` | "
                     f"`{name}` |")
    lines.append("")
    lines.append("## Usage")
    lines.append("")
    lines.append("```python")
    lines.append("import api_client")
    lines.append("")
    if spec.endpoints:
        first = _unique_names(spec.endpoints)[0]
        lines.append(f"result = api_client.{first}()")
        lines.append("print(result)")
    lines.append("```")
    lines.append("")
    lines.append("## Verification")
    lines.append("")
    lines.append("This client is untrusted until it is verified live: run it "
                 "against the real site and confirm it returns real data. "
                 "A 200 status alone proves nothing.")
    lines.append("")
    return "\n".join(lines)


def generate_example(spec):
    """Generate an example_usage.py for the generated client."""
    lines = []
    lines.append('"""Example usage of the generated api_client.')
    lines.append("")
    lines.append("Set the authentication environment variables listed in")
    lines.append("README.md first. Path and query values below are placeholders.")
    lines.append('"""')
    lines.append("")
    lines.append("from __future__ import annotations")
    lines.append("")
    lines.append("import api_client")
    lines.append("")
    lines.append("")
    lines.append("def main():")
    names = _unique_names(spec.endpoints)
    for endpoint, name in zip(spec.endpoints, names):
        args = []
        for param in re.findall(r"\{(\w+)\}", endpoint.path):
            args.append(f'{param}="example-id"')
        for query in endpoint.query_params:
            args.append(f'{query}="example"')
        for field in endpoint.body_fields:
            args.append(f'{field}="example"')
        call = f"api_client.{name}({', '.join(args)})"
        lines.append(f"    print({call})")
    lines.append("")
    lines.append("")
    lines.append('if __name__ == "__main__":')
    lines.append("    main()")
    lines.append("")
    return "\n".join(lines)


def generate_all(spec, out_dir):
    """Write api_client.py, README.md and example_usage.py. Returns paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for filename, content in (
            ("api_client.py", generate_client_code(spec)),
            ("README.md", generate_readme(spec)),
            ("example_usage.py", generate_example(spec))):
        target = out / filename
        target.write_text(content, encoding="utf-8")
        written.append(target)
    return written
