import os
import tempfile
import unittest
from types import SimpleNamespace

from fastapi.testclient import TestClient

from delegate_x.api import (
    _client_key,
    app,
    create_persistent_engine,
    get_engine,
    validate_production_config,
)
from delegate_x.crypto import EncryptedFilePrivateKeyStore


class TestPhase15ProductionAndObservability(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = os.environ.copy()
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.db_path = os.path.join(self.tmp.name, "p15.db").replace("\\", "/")
        self.engine = create_persistent_engine(
            database_url=f"sqlite:///{self.db_path}",
            auto_create_tables=True,
            keystore_dir=os.path.join(self.tmp.name, "keys"),
        )
        app.dependency_overrides[get_engine] = lambda: self.engine
        self.client = TestClient(app)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()
        os.environ.clear()
        os.environ.update(self._saved_env)
        self.tmp.cleanup()

    def _set_valid_prod_env(self) -> None:
        os.environ["DELEGATE_X_MODE"] = "production"
        os.environ["DELEGATE_X_AUTO_CREATE_TABLES"] = "false"
        os.environ["DELEGATE_X_STRICT_AGENT_REGISTRATION"] = "true"
        os.environ["DATABASE_URL"] = "postgresql+psycopg://user:pass@db.internal:5432/delegate_x"
        os.environ["DELEGATE_X_KEYSTORE_MASTER_KEY"] = "a-very-strong-random-master-secret"
        os.environ["DELEGATE_X_CORS_ORIGINS"] = "https://app.delegatex.example"

    def test_01_production_config_validation_fails_closed(self) -> None:
        self._set_valid_prod_env()
        validate_production_config()

        # Auto-DDL enabled in production -> fail closed
        os.environ["DELEGATE_X_AUTO_CREATE_TABLES"] = "true"
        with self.assertRaises(RuntimeError):
            validate_production_config()
        with self.assertRaises(RuntimeError):
            create_persistent_engine(database_url=f"sqlite:///{self.db_path}")
        os.environ["DELEGATE_X_AUTO_CREATE_TABLES"] = "false"

        # Disabling strict agent registration -> fail closed
        os.environ["DELEGATE_X_STRICT_AGENT_REGISTRATION"] = "false"
        with self.assertRaises(RuntimeError):
            validate_production_config()
        os.environ["DELEGATE_X_STRICT_AGENT_REGISTRATION"] = "true"

        # SQLite or missing DATABASE_URL -> fail closed
        os.environ["DATABASE_URL"] = "sqlite:///./prod.db"
        with self.assertRaises(RuntimeError):
            validate_production_config()
        os.environ["DATABASE_URL"] = "postgresql+psycopg://user:pass@db.internal:5432/delegate_x"

        # Missing or short master key -> fail closed (and .dev_master.key disabled)
        os.environ.pop("DELEGATE_X_KEYSTORE_MASTER_KEY", None)
        with self.assertRaises(RuntimeError):
            validate_production_config()
        with self.assertRaises(RuntimeError):
            EncryptedFilePrivateKeyStore(os.path.join(self.tmp.name, "prod_keys"))
        os.environ["DELEGATE_X_KEYSTORE_MASTER_KEY"] = "a-very-strong-random-master-secret"

        # Wildcard or HTTP CORS -> fail closed
        os.environ["DELEGATE_X_CORS_ORIGINS"] = "*"
        with self.assertRaises(RuntimeError):
            validate_production_config()
        os.environ["DELEGATE_X_CORS_ORIGINS"] = "http://app.delegatex.example"
        with self.assertRaises(RuntimeError):
            validate_production_config()

    def test_02_observability_health_ready_metrics_and_request_id(self) -> None:
        os.environ["DELEGATE_X_MODE"] = "staging"
        h = self.client.get("/health", headers={"X-Request-ID": "req-abc-123"})
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["mode"], "staging")
        self.assertEqual(h.headers.get("X-Request-ID"), "req-abc-123")

        r = self.client.get("/ready")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["database"], "ok")

        m = self.client.get("/metrics")
        self.assertEqual(m.status_code, 200)
        self.assertIn("delegate_x_requests_total", m.text)
        self.assertIn("delegate_x_errors_5xx_total", m.text)

    def test_03_trusted_proxy_client_key_resolution(self) -> None:
        os.environ.pop("DELEGATE_X_TRUSTED_PROXIES", None)
        req = SimpleNamespace(
            client=SimpleNamespace(host="198.51.100.20"),
            headers={"x-forwarded-for": "203.0.113.9"},
        )
        # Untrusted peer cannot spoof X-Forwarded-For
        self.assertEqual(_client_key(req), "198.51.100.20")

        # Trusted proxy CIDR resolves leftmost untrusted hop from right
        os.environ["DELEGATE_X_TRUSTED_PROXIES"] = "10.0.0.0/8,127.0.0.1"
        req_proxy = SimpleNamespace(
            client=SimpleNamespace(host="10.0.1.5"),
            headers={"x-forwarded-for": "203.0.113.9, 10.0.0.2"},
        )
        self.assertEqual(_client_key(req_proxy), "203.0.113.9")
