import pytest
from app.osv import query_osv

class Settings:
    osv_api_url = "https://api.osv.dev/v1/query"
    osv_timeout_seconds = 1

def test_requires_full_package_identity():
    with pytest.raises(ValueError):
        query_osv({"name": "requests", "version": "2.0"}, Settings())
