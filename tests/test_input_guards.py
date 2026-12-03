"""Request-validation edge cases, requirement evidence (NFR 1.3, NFR 1.4, NFR 3.2) and documentation coverage of Module 1."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from schemas.payload import AnalyzeRequest, DashboardAnalyzeRequest, MuleAccountCreate

ROOT = Path(__file__).resolve().parent.parent


class TestUrlGuards:
    @pytest.mark.parametrize("url", ["https://example.com/\nX-Injected: 1", "http://bank.my/\tlogin", "http://a.my/\x7f"])
    def test_control_characters_rejected(self, url):
        with pytest.raises(ValidationError, match="control characters"):
            AnalyzeRequest(url=url)

    def test_whitespace_only_url_rejected(self):
        with pytest.raises(ValidationError, match="domain name"):
            DashboardAnalyzeRequest(url="      ")

    def test_surrounding_spaces_trimmed_and_scheme_added(self):
        assert AnalyzeRequest(url="  maybank2u.com.my/login  ").url == "http://maybank2u.com.my/login"

    async def test_api_returns_422_for_line_break(self, test_client):
        r = await test_client.post("/api/v1/analyze", json={"url": "https://example.com/\r\nSet-Cookie: x=1"})
        assert r.status_code == 422


class TestRegistryGuards:
    def test_blank_bank_name_rejected(self):
        with pytest.raises(ValidationError, match="at least 2 visible characters"):
            MuleAccountCreate(account_number="5142 7610 3388", bank_name="    ")

    def test_bank_name_trimmed(self):
        assert MuleAccountCreate(account_number="5142 7610 3388", bank_name="  CIMB Bank ").bank_name == "CIMB Bank"

    def test_blank_platform_uses_default(self):
        rec = MuleAccountCreate(account_number="5142 7610 3388", bank_name="RHB Bank", platform_flagged="   ")
        assert rec.platform_flagged == "PDRM Semakmule"

    async def test_dashboard_rejects_blank_bank_name(self, dashboard):
        r = await dashboard.post("/api/v1/dashboard/mules", json={"account_number": "7600-1234-5678", "bank_name": "   "})
        assert r.status_code == 422


MODULE_1_FILES = [
    "main.py", "api/endpoints.py", "api/dashboard_endpoints.py", "schemas/payload.py", "schemas/response.py",
    "services/analysis_pipeline.py", "services/url_canonicalizer.py", "services/page_fetcher.py",
    "services/verdict_engine.py", "services/mule_scanner.py", "services/nlp_engine.py",
]


@pytest.mark.parametrize("rel", MODULE_1_FILES)
def test_public_definitions_are_documented(rel):
    """Every module, public class and public function in the Module 1 backend has a docstring."""
    path = ROOT / rel
    if not path.exists():
        pytest.skip(f"{rel} not present")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    missing = [] if ast.get_docstring(tree) else ["<module>"]
    missing += [f"{node.name} (line {node.lineno})" for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and not node.name.startswith("_") and not ast.get_docstring(node)]
    assert not missing, f"{rel} lacks docstrings: {missing}"


class TestRequirementEvidence:
    """Automated evidence for NFR 1.3 (abuse limiting), NFR 1.4 (privacy) and NFR 3.2 (data integrity)."""

    async def test_login_is_rate_limited(self, anon_client):
        codes = [(await anon_client.post("/api/v1/dashboard/auth/login", json={"api_key": "wrong-key"})).status_code
                 for _ in range(6)]
        assert codes[:5] == [401] * 5 and codes[5] == 429

    async def test_database_uses_wal_and_foreign_keys(self, tmp_path):
        from database.init_db import initialize_database

        db = await initialize_database(str(tmp_path / "scratch.db"))
        try:
            assert (await (await db.execute("PRAGMA journal_mode;")).fetchone())[0].lower() == "wal"
            assert (await (await db.execute("PRAGMA foreign_keys;")).fetchone())[0] == 1
        finally:
            await db.close()

    async def test_scan_log_keeps_no_query_string(self, dashboard):
        """NFR 1.4: tokens or account numbers in the query string are never written to the scan log."""
        await dashboard.post("/api/v1/dashboard/analyze", json={
            "url": "https://example.com/pay?token=secret123&acc=5142761033", "page_text": "Hello", "fetch_page": False})
        recent = (await dashboard.get("/api/v1/dashboard/overview")).json()["recent_scans"]
        assert recent and recent[0]["url"] == "https://example.com/pay"
        assert "secret123" not in str(recent)
