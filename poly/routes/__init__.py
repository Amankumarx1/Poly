"""poly/routes — Modular Flask route registration for Poly AI."""

from poly.routes.accounts import register_accounts_routes
from poly.routes.chat import register_chat_routes
from poly.routes.workspace import register_workspace_routes
from poly.routes.admin import register_admin_routes

__all__ = [
    "register_accounts_routes",
    "register_chat_routes",
    "register_workspace_routes",
    "register_admin_routes",
]
