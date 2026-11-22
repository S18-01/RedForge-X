"""Local security configuration and bounded, in-memory enterprise audit events."""
import os
from fastapi import APIRouter, Request
from redforge.enterprise_security import authenticate, events

router = APIRouter(prefix='/api/enterprise', tags=['Enterprise access'])

@router.get('/security/status')
def security_status(request: Request):
    principal = authenticate(request, 'viewer')
    return {'identity': principal['identity'], 'role': principal['role'],
            'authentication': principal['auth_mode'],
            'audit_storage': 'PostgreSQL (opt-in)' if os.getenv('REDFORGE_AUDIT_POSTGRES_URL') else ('SQLite (opt-in)' if os.getenv('REDFORGE_AUDIT_SQLITE') else 'in-memory, max 500 events, reset on process restart'),
            'scope': 'enterprise endpoints only'}

@router.get('/security/audit')
def security_audit(request: Request):
    authenticate(request, 'admin')
    return {'events': events(), 'durable': bool(os.getenv('REDFORGE_AUDIT_SQLITE') or os.getenv('REDFORGE_AUDIT_POSTGRES_URL'))}
