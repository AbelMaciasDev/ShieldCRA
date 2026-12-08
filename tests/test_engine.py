"""Pruebas unitarias del motor ShieldCRA (parsers, CycloneDX 1.6, BSI TR-03183-2, CVEs y AI BOM)."""

from __future__ import annotations

import json
import unittest

from shieldcra.ai_bom import detect_ai_bom
from shieldcra.parsers import parse_manifest
from shieldcra.sbom import generate_cyclonedx_16, validate_bsi_tr_03183_2
from shieldcra.scanner import format_pr_markdown, scan_files


class TestShieldCRAEngine(unittest.TestCase):
    """Verifica el comportamiento del motor de cumplimiento EU CRA y AI Act."""

    def test_multi_ecosystem_parsers(self) -> None:
        py_comps = parse_manifest("requirements.txt", "fastapi==0.115.0\nopenai>=1.50.0\n# comentario\n")
        self.assertEqual(len(py_comps), 2)
        self.assertTrue(py_comps[0].pinned)
        self.assertFalse(py_comps[1].pinned)
        self.assertEqual(py_comps[0].purl, "pkg:pypi/fastapi@0.115.0")

        npm_comps = parse_manifest(
            "package.json",
            json.dumps({"dependencies": {"next": "14.2.20", "@google/generative-ai": "^0.21.0"}}),
        )
        self.assertEqual(len(npm_comps), 2)
        self.assertTrue(any(c.ecosystem == "npm" and c.name == "next" for c in npm_comps))

        maven_comps = parse_manifest(
            "pom.xml",
            """<project xmlns="http://maven.apache.org/POM/4.0.0">
              <dependencies>
                <dependency>
                  <groupId>org.apache.logging.log4j</groupId>
                  <artifactId>log4j-core</artifactId>
                  <version>2.14.1</version>
                </dependency>
              </dependencies>
            </project>""",
        )
        self.assertEqual(len(maven_comps), 1)
        self.assertEqual(maven_comps[0].name, "org.apache.logging.log4j:log4j-core")

        go_comps = parse_manifest("go.mod", "module demo\nrequire (\n  github.com/gin-gonic/gin v1.10.0\n)\n")
        self.assertEqual(len(go_comps), 1)
        self.assertEqual(go_comps[0].ecosystem, "Go")

        rust_comps = parse_manifest(
            "Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.210"\n'
        )
        self.assertEqual(len(rust_comps), 1)
        self.assertEqual(rust_comps[0].ecosystem, "crates.io")

        dart_comps = parse_manifest(
            "pubspec.yaml", "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^1.2.2\n"
        )
        self.assertEqual(len(dart_comps), 1)
        self.assertEqual(dart_comps[0].ecosystem, "Pub")

        docker_comps = parse_manifest("Dockerfile", "FROM python:3.12-slim\nRUN echo ok\n")
        self.assertEqual(len(docker_comps), 1)
        self.assertEqual(docker_comps[0].component_type, "container")

        gradle_comps = parse_manifest(
            "build.gradle.kts",
            'dependencies {\n  implementation("org.springframework.boot:spring-boot-starter-web:3.3.5")\n}\n',
        )
        self.assertEqual(len(gradle_comps), 1)
        self.assertEqual(gradle_comps[0].ecosystem, "Maven")

        php_comps = parse_manifest(
            "composer.json",
            json.dumps({"require": {"php": "^8.3", "symfony/http-foundation": "7.1.5"}}),
        )
        self.assertEqual(len(php_comps), 1)
        self.assertEqual(php_comps[0].ecosystem, "Packagist")

    def test_cyclonedx_and_bsi_validation(self) -> None:
        comps = parse_manifest("requirements.txt", "fastapi==0.115.0\nrequests==2.32.3\n")
        sbom = generate_cyclonedx_16("eu-gateway", "1.2.0", comps)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.6")

        res = validate_bsi_tr_03183_2(sbom)
        self.assertTrue(res.compliant)
        self.assertEqual(res.score, 100)

        # Verifica que un SBOM incompleto falla la validación BSI TR-03183-2
        bad = validate_bsi_tr_03183_2({"bomFormat": "CycloneDX", "specVersion": "1.2"})
        self.assertFalse(bad.compliant)

    def test_scan_detects_kev_and_ai_bom(self) -> None:
        files = {
            "package.json": json.dumps(
                {
                    "dependencies": {
                        "next": "14.2.20",
                        "openai": "^4.67.0",
                        "langchain": "^0.3.0",
                    }
                }
            ),
            "requirements.txt": "pyyaml==5.3.1\n",
        }
        report = scan_files(files, project_name="demo-ai", online_vuln_lookup=False)
        self.assertGreaterEqual(len(report.vulnerabilities), 2)
        self.assertTrue(any(v.cisa_kev for v in report.vulnerabilities))
        self.assertEqual(len(report.ai_bom), 2)
        self.assertTrue(any(g.id == "GAP-ENISA-24H" for g in report.recommendations))
        md = format_pr_markdown(report)
        self.assertIn("ShieldCRA", md)
        self.assertIn("EU CRA & AI Act Readiness Report", md)

    def test_ai_bom_classification(self) -> None:
        comps = parse_manifest("requirements.txt", "google-genai==0.8.0\nonnxruntime==1.19.2\n")
        ai_items = detect_ai_bom(comps)
        self.assertEqual(len(ai_items), 2)
        self.assertTrue(any(a.transparency_art50 for a in ai_items))


if __name__ == "__main__":
    unittest.main()
