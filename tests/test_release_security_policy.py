from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def test_enterprise_proxy_fail_closed():
    source = (ROOT / 'frontend/src/app/api/enterprise/[operation]/route.ts').read_text()
    assert 'process.env.NODE_ENV === "production" || process.env.REDFORGE_ENV !== "development"' in source
    assert 'REDFORGE_ALLOW_UNAUTHENTICATED_PROXY' not in source

def test_scanner_proxy_development_only():
    source = (ROOT / 'frontend/next.config.ts').read_text()
    assert 'process.env.NODE_ENV !== "development"' in source

def test_postgres_loopback_binding():
    assert '127.0.0.1:5433:5432' in (ROOT / 'compose.yaml').read_text(encoding='utf-8-sig')
