"""Local security configuration and bounded, in-memory enterprise audit events."""
import os
from fastapi import APIRouter, Request
from redforge.enterprise_security import authenticate, audit_backend, events

router = APIRouter(prefix='/api/enterprise', tags=['Enterprise access'])

@router.get('/security/status')
def security_status(request: Request):
    principal = authenticate(request, 'viewer')
    backend, _ = audit_backend()
    return {'identity': principal['identity'], 'role': principal['role'],
            'authentication': principal['auth_mode'],
            'audit_storage': backend,
            'scope': 'enterprise endpoints only'}

@router.get('/security/audit')
def security_audit(request: Request):
    authenticate(request, 'admin')
    backend, _ = audit_backend()
    return {'events': events(), 'durable': backend != 'memory'}
