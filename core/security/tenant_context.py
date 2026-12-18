"""
SecPatch Sentinel — Multi-Tenant Request Context & RLS Session Manager
Enforces PostgreSQL Row-Level Security by guaranteeing that every transactional
connection has 'app.current_tenant_id' set before any query can execute.
"""

import contextvars
from typing import Optional, AsyncGenerator
from contextlib import asynccontextmanager

# Thread-safe and asyncio-safe context variable holding the verified Tenant UUID
_tenant_context: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "tenant_id", default=None
)

def set_current_tenant_id(tenant_id: str) -> None:
    """Sets the authenticated tenant ID in the asynchronous execution context."""
    _tenant_context.set(tenant_id)

def get_current_tenant_id() -> Optional[str]:
    """Retrieves the active tenant ID from the current context."""
    return _tenant_context.get()

def clear_current_tenant_id() -> None:
    """Clears tenant context after request cycle completion."""
    _tenant_context.set(None)

@asynccontextmanager
async def tenant_database_scope(session, tenant_id: str) -> AsyncGenerator:
    """
    Async context manager that configures PostgreSQL session variable
    `app.current_tenant_id` inside a transaction.
    PostgreSQL's Row-Level Security (RLS) policies evaluate this variable.
    """
    set_current_tenant_id(tenant_id)
    try:
        # SQL Injection Prevention: Parameterized query binding
        # SET LOCAL scopes the parameter to the current transaction only
        # When connection returns to pool, setting is automatically purged
        await session.execute(
            "SELECT set_config('app.current_tenant_id', :tid, true)",
            {"tid": str(tenant_id)}
        )
        yield session
    finally:
        clear_current_tenant_id()
