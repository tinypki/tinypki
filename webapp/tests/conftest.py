"""
Tests of what can be checked without Docker, a database or Step CA. How everything works together is tested by tests/e2e/e2e.py.
"""
import os

# read when app.config is imported. These win over webapp/.env; the databases are never connected to
os.environ.update(
    TINYPKI_SECRET="s" * 40,
    PROXY_AUTH_TOKEN="panel-token-for-tests",
    PORTAL_DMZ_AUTH_TOKEN="dmz-token-for-tests",
    TINYPKI_DATABASE_URL="postgresql://nobody@database.invalid/tinypki",
    STEPCA_DATABASE_URL="postgresql://nobody@database.invalid/stepca",
    STEPCA_URL="https://stepca.invalid:9000",
    TINYPKI_PUBLIC_URL="https://pki.example.com",
    TINYPKI_ADMIN_URL="https://panel.example.com",
    UNSAFE_OVERRIDE_CLIENT_CN="",
    WILDCARD_DOMAIN="",
)
