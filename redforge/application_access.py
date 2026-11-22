"""Shared API authorization policy for non-development deployments.

This protects HTTP API routes only. It does not implement browser sessions,
identity federation, or authorization on non-HTTP interfaces.
"""
import os
from fastapi import HTTPException

from redforge.enterprise_security import authenticate


def authorize_api_request(request):
    path = request.url.path
    if not (path == '/api' or path.startswith('/api/')):
        return None
    enterprise = path.startswith('/api/enterprise/')
    environment = os.getenv('REDFORGE_ENV', 'development').lower()
    if not enterprise and environment == 'development':
        return None  # Preserve existing local developer workflows.
    if path == '/api/enterprise/security/audit':
        role = 'admin'
    elif request.method.upper() in {'GET', 'HEAD', 'OPTIONS'}:
        role = 'viewer'
    else:
        role = 'analyst'
    return authenticate(request, role)
