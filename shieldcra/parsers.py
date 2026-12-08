"""Parsers multi-ecosistema de manifiestos y lockfiles para construir SBOMs reales."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from urllib.parse import quote

from shieldcra.models import Component

# Mapa de ecosistema a tipo Package URL (purl) según especificación oficial
ECOSYSTEM_PURL_TYPE = {
    "PyPI": "pypi",
    "npm": "npm",
    "Maven": "maven",
    "Go": "golang",
    "crates.io": "cargo",
    "Pub": "pub",
    "Packagist": "composer",
    "Docker": "docker",
}


def build_purl(ecosystem: str, name: str, version: str) -> str:
    """Construye un Package URL (purl) conforme a la especificación PURL / CycloneDX."""
    purl_type = ECOSYSTEM_PURL_TYPE.get(ecosystem, "generic")
    clean_ver = version.strip().lstrip("v^~>=<") if version else "unknown"

    if ecosystem == "Maven" and ":" in name:
        group_id, artifact_id = name.split(":", 1)
        return f"pkg:maven/{quote(group_id, safe='.-_')}/{quote(artifact_id, safe='.-_')}@{quote(clean_ver, safe='.+_-')}"

    if ecosystem == "npm" and name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        return f"pkg:npm/{quote(scope, safe='')}/{quote(pkg, safe='.-_')}@{quote(clean_ver, safe='.+_-')}"

    safe_name = quote(name.strip(), safe="/.-_")
    return f"pkg:{purl_type}/{safe_name}@{quote(clean_ver, safe='.+_-')}"


def _clean_version(raw: str) -> tuple[str, bool]:
    """Limpia un especificador de versión y determina si está fijado exactamente (pinned)."""
    raw = (raw or "").strip().strip('"').strip("'")
    if not raw or raw in {"*", "latest", "any"}:
        return "0.0.0-unpinned", False
    if raw.startswith("=="):
        return raw[2:].strip(), True
    if raw.startswith(("^", "~", ">=", "<=", ">", "<", "!=")):
        # Extrae la primera versión numérica como referencia pero marca como no fijada
        m = re.search(r"(\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9.]+)?)", raw)
        return (m.group(1) if m else raw), False
    # Versión exacta sin operadores de rango
    if re.match(r"^v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.]+)?$", raw):
        return raw.lstrip("v"), True
    m = re.search(r"(\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9.]+)?)", raw)
    return (m.group(1) if m else raw), False


def parse_requirements_txt(content: str, source_file: str) -> list[Component]:
    """Analiza archivos Python requirements*.txt."""
    items: list[Component] = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--", "git+", "http://", "https://")):
            continue
        # Ignora marcadores de entorno (ej. ; python_version >= "3.10")
        line = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([=<>!~].*)?$", line)
        if not m:
            continue
        name = m.group(1).strip()
        spec = (m.group(2) or "").strip()
        version, pinned = _clean_version(spec)
        items.append(
            Component(
                name=name,
                version=version,
                ecosystem="PyPI",
                purl=build_purl("PyPI", name, version),
                source_file=source_file,
                pinned=pinned,
            )
        )
    return items


def parse_pyproject_toml(content: str, source_file: str) -> list[Component]:
    """Analiza dependencias PEP 621 y Poetry dentro de pyproject.toml."""
    items: list[Component] = []
    try:
        data = tomllib.loads(content)
    except Exception:
        return items

    # Dependencias estándar PEP 621
    project_deps = data.get("project", {}).get("dependencies", []) or []
    opt_deps = data.get("project", {}).get("optional-dependencies", {}) or {}
    all_pep621 = list(project_deps)
    for group_list in opt_deps.values():
        if isinstance(group_list, list):
            all_pep621.extend(group_list)

    for dep in all_pep621:
        if not isinstance(dep, str):
            continue
        dep = dep.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([=<>!~].*)?$", dep)
        if m:
            name = m.group(1)
            version, pinned = _clean_version(m.group(2) or "")
            items.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="PyPI",
                    purl=build_purl("PyPI", name, version),
                    source_file=source_file,
                    pinned=pinned,
                )
            )

    # Dependencias Poetry
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for name, spec in poetry_deps.items():
        if name.lower() == "python":
            continue
        raw_ver = spec.get("version", "") if isinstance(spec, dict) else str(spec)
        version, pinned = _clean_version(raw_ver)
        items.append(
            Component(
                name=name,
                version=version,
                ecosystem="PyPI",
                purl=build_purl("PyPI", name, version),
                source_file=source_file,
                pinned=pinned,
            )
        )
    return items


def parse_poetry_lock(content: str, source_file: str) -> list[Component]:
    """Analiza poetry.lock con versiones fijadas exactas."""
    items: list[Component] = []
    try:
        data = tomllib.loads(content)
    except Exception:
        return items

    for pkg in data.get("package", []) or []:
        name = pkg.get("name")
        version = str(pkg.get("version", ""))
        if not name or not version:
            continue
        items.append(
            Component(
                name=name,
                version=version,
                ecosystem="PyPI",
                purl=build_purl("PyPI", name, version),
                source_file=source_file,
                pinned=True,
            )
        )
    return items


def parse_package_json(content: str, source_file: str) -> list[Component]:
    """Analiza Node.js package.json."""
    items: list[Component] = []
    try:
        data = json.loads(content)
    except Exception:
        return items

    for section in ("dependencies", "devDependencies", "peerDependencies"):
        deps = data.get(section, {}) or {}
        if not isinstance(deps, dict):
            continue
        for name, raw_ver in deps.items():
            version, pinned = _clean_version(str(raw_ver))
            items.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=build_purl("npm", name, version),
                    source_file=source_file,
                    pinned=pinned,
                )
            )
    return items


def parse_package_lock_json(content: str, source_file: str) -> list[Component]:
    """Analiza package-lock.json (v2/v3 packages y v1 dependencies)."""
    items: list[Component] = []
    try:
        data = json.loads(content)
    except Exception:
        return items

    seen: set[tuple[str, str]] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            # Extrae el nombre real del último segmento node_modules/
            if "node_modules/" in pkg_path:
                name = pkg_path.split("node_modules/")[-1]
            else:
                name = info.get("name", "")
            version = str(info.get("version", "")).strip()
            if not name or not version or (name, version) in seen:
                continue
            seen.add((name, version))
            license_id = str(info.get("license") or "UNKNOWN")
            items.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    purl=build_purl("npm", name, version),
                    source_file=source_file,
                    license_id=license_id,
                    pinned=True,
                )
            )
    elif isinstance(data.get("dependencies"), dict):
        for name, info in data["dependencies"].items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version", "")).strip()
            if name and version and (name, version) not in seen:
                seen.add((name, version))
                items.append(
                    Component(
                        name=name,
                        version=version,
                        ecosystem="npm",
                        purl=build_purl("npm", name, version),
                        source_file=source_file,
                        pinned=True,
                    )
                )
    return items


def parse_pom_xml(content: str, source_file: str) -> list[Component]:
    """Analiza dependencias Maven en pom.xml resolviendo propiedades básicas."""
    items: list[Component] = []
    try:
        root = ET.fromstring(content)
    except Exception:
        return items

    # Extrae el namespace XML si existe
    ns_match = re.match(r"\{([^}]+)\}", root.tag)
    ns = {"m": ns_match.group(1)} if ns_match else {}
    prefix = "m:" if ns else ""

    props: dict[str, str] = {}
    props_el = root.find(f"{prefix}properties", ns)
    if props_el is not None:
        for child in props_el:
            tag_name = child.tag.split("}", 1)[-1]
            if child.text:
                props[tag_name] = child.text.strip()

    parent_ver = root.findtext(f"{prefix}parent/{prefix}version", default="", namespaces=ns)
    if parent_ver:
        props["project.parent.version"] = parent_ver.strip()

    for dep in root.findall(f".//{prefix}dependency", ns):
        group_id = (dep.findtext(f"{prefix}groupId", default="", namespaces=ns) or "").strip()
        artifact_id = (dep.findtext(f"{prefix}artifactId", default="", namespaces=ns) or "").strip()
        raw_ver = (dep.findtext(f"{prefix}version", default="", namespaces=ns) or "").strip()

        if not group_id or not artifact_id:
            continue

        # Resuelve referencias ${prop.version}
        if raw_ver.startswith("${") and raw_ver.endswith("}"):
            raw_ver = props.get(raw_ver[2:-1], parent_ver or "managed")
        elif not raw_ver:
            raw_ver = parent_ver or "managed"

        version, pinned = _clean_version(raw_ver)
        if raw_ver == "managed":
            version, pinned = "managed", False
        full_name = f"{group_id}:{artifact_id}"
        items.append(
            Component(
                name=full_name,
                version=version,
                ecosystem="Maven",
                purl=build_purl("Maven", full_name, version),
                source_file=source_file,
                pinned=pinned,
            )
        )
    return items


def parse_go_mod(content: str, source_file: str) -> list[Component]:
    """Analiza módulos Go en go.mod."""
    items: list[Component] = []
    in_require_block = False
    for raw_line in content.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and line == ")":
            in_require_block = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
            parts = line.split()
        elif in_require_block:
            parts = line.split()
        else:
            continue

        if len(parts) >= 2:
            name, raw_ver = parts[0], parts[1]
            version, pinned = _clean_version(raw_ver)
            items.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Go",
                    purl=build_purl("Go", name, version),
                    source_file=source_file,
                    pinned=pinned,
                )
            )
    return items


def parse_cargo_lock(content: str, source_file: str) -> list[Component]:
    """Analiza dependencias Rust en Cargo.lock."""
    items: list[Component] = []
    try:
        data = tomllib.loads(content)
    except Exception:
        return items

    for pkg in data.get("package", []) or []:
        name = pkg.get("name")
        version = str(pkg.get("version", ""))
        if not name or not version:
            continue
        items.append(
            Component(
                name=name,
                version=version,
                ecosystem="crates.io",
                purl=build_purl("crates.io", name, version),
                source_file=source_file,
                pinned=True,
            )
        )
    return items


def parse_pubspec(content: str, source_file: str) -> list[Component]:
    """Analiza dependencias Flutter/Dart en pubspec.yaml y pubspec.lock."""
    items: list[Component] = []
    filename = PurePosixPath(source_file.replace("\\", "/")).name.lower()

    if filename == "pubspec.lock":
        # Parser ligero sin requerir PyYAML para bloques de paquetes en pubspec.lock
        current_pkg: str | None = None
        for line in content.splitlines():
            m_pkg = re.match(r"^\s{2}([a-zA-Z0-9_]+):\s*$", line)
            if m_pkg:
                current_pkg = m_pkg.group(1)
                continue
            m_ver = re.match(r'^\s{4}version:\s*"([^"]+)"', line)
            if current_pkg and m_ver:
                ver = m_ver.group(1).strip()
                items.append(
                    Component(
                        name=current_pkg,
                        version=ver,
                        ecosystem="Pub",
                        purl=build_purl("Pub", current_pkg, ver),
                        source_file=source_file,
                        pinned=True,
                    )
                )
                current_pkg = None
        return items

    # Parser ligero para pubspec.yaml (secciones dependencies y dev_dependencies)
    in_deps = False
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0]
        if re.match(r"^(dependencies|dev_dependencies):\s*$", line):
            in_deps = True
            continue
        if re.match(r"^[a-zA-Z0-9_]+:", line):
            in_deps = False
            continue
        if not in_deps:
            continue
        m = re.match(r"^\s{2}([a-zA-Z0-9_]+):\s*([^\s]+)\s*$", line)
        if m:
            name, raw_ver = m.group(1), m.group(2)
            if name in {"flutter", "sdk"} or raw_ver in {"sdk:", "path:"}:
                continue
            version, pinned = _clean_version(raw_ver)
            items.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Pub",
                    purl=build_purl("Pub", name, version),
                    source_file=source_file,
                    pinned=pinned,
                )
            )
    return items


def parse_dockerfile(content: str, source_file: str) -> list[Component]:
    """Extrae imágenes base de contenedores desde Dockerfile."""
    items: list[Component] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line.upper().startswith("FROM "):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        image_ref = parts[1]
        if image_ref.lower() == "scratch" or image_ref.startswith("$"):
            continue
        if ":" in image_ref:
            name, tag = image_ref.rsplit(":", 1)
        else:
            name, tag = image_ref, "latest"
        pinned = tag != "latest"
        items.append(
            Component(
                name=name,
                version=tag,
                ecosystem="Docker",
                purl=build_purl("Docker", name, tag),
                component_type="container",
                source_file=source_file,
                pinned=pinned,
            )
        )
    return items


def parse_gradle(content: str, source_file: str) -> list[Component]:
    """Analiza dependencias Java/Kotlin en build.gradle y build.gradle.kts."""
    items: list[Component] = []
    # Soporta formato Groovy ('group:artifact:version') y Kotlin DSL ("group:artifact:version")
    pattern = re.compile(
        r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+):([A-Za-z0-9_.+\-]+)['"]\s*\)?"""
    )
    for match in pattern.finditer(content):
        name, raw_ver = match.group(1), match.group(2)
        version, pinned = _clean_version(raw_ver)
        items.append(
            Component(
                name=name,
                version=version,
                ecosystem="Maven",
                purl=build_purl("Maven", name, version),
                source_file=source_file,
                pinned=pinned,
            )
        )
    return items


def parse_composer_json(content: str, source_file: str) -> list[Component]:
    """Analiza dependencias PHP en composer.json."""
    items: list[Component] = []
    try:
        data = json.loads(content)
    except Exception:
        return items

    for section in ("require", "require-dev"):
        deps = data.get(section, {}) or {}
        if not isinstance(deps, dict):
            continue
        for name, raw_ver in deps.items():
            if name.lower() == "php" or name.lower().startswith("ext-"):
                continue
            version, pinned = _clean_version(str(raw_ver))
            items.append(
                Component(
                    name=name,
                    version=version,
                    ecosystem="Packagist",
                    purl=build_purl("Packagist", name, version),
                    source_file=source_file,
                    pinned=pinned,
                )
            )
    return items


def parse_manifest(file_path: str, content: str) -> list[Component]:
    """Despacha el archivo al parser correspondiente según su nombre."""
    norm = file_path.replace("\\", "/")
    name = PurePosixPath(norm).name.lower()

    if name == "package-lock.json":
        return parse_package_lock_json(content, norm)
    if name == "package.json":
        return parse_package_json(content, norm)
    if name == "poetry.lock":
        return parse_poetry_lock(content, norm)
    if name == "pyproject.toml":
        return parse_pyproject_toml(content, norm)
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements_txt(content, norm)
    if name == "pom.xml":
        return parse_pom_xml(content, norm)
    if name in {"build.gradle", "build.gradle.kts"}:
        return parse_gradle(content, norm)
    if name == "composer.json":
        return parse_composer_json(content, norm)
    if name == "go.mod":
        return parse_go_mod(content, norm)
    if name == "cargo.lock":
        return parse_cargo_lock(content, norm)
    if name in {"pubspec.yaml", "pubspec.lock"}:
        return parse_pubspec(content, norm)
    if name == "dockerfile" or name.startswith("dockerfile."):
        return parse_dockerfile(content, norm)
    return []


def deduplicate_components(components: list[Component]) -> list[Component]:
    """Deduplica componentes dando prioridad a entradas con versión fijada (lockfiles)."""
    by_key: dict[tuple[str, str], Component] = {}
    for comp in components:
        key = (comp.ecosystem.lower(), comp.name.lower())
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = comp
        elif comp.pinned and not existing.pinned:
            by_key[key] = comp
        elif existing.license_id == "UNKNOWN" and comp.license_id != "UNKNOWN":
            by_key[key] = comp
    return sorted(by_key.values(), key=lambda c: (c.ecosystem.lower(), c.name.lower()))
