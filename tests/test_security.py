import pytest
from app.security import ScopeError, require_safe_archive_path, validate_target

def test_rejects_path_traversal():
    with pytest.raises(ScopeError):
        require_safe_archive_path("../secret.txt")

def test_rejects_unapproved_host():
    with pytest.raises(ScopeError):
        validate_target("https://example.com", {"localhost"})

def test_rejects_non_http_scheme():
    with pytest.raises(ScopeError):
        validate_target("file:///etc/passwd", {"localhost"})
