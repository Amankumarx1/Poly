import hashlib
import hmac
import json
import queue
import secrets
import sqlite3
import threading
import unicodedata
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from poly.config import Config
from poly.crypto_utils import (
    decrypt_secret,
    encrypt_backup_bytes,
    encrypt_secret,
    is_encrypted,
    is_v2_encrypted,
    is_v3_encrypted,
    restrict_file_permissions,
)

try:
    import psycopg
    from psycopg.rows import dict_row as _pg_dict_row
    from psycopg import errors as _pg_errors
    HAS_PSYCOPG = True
    PG_INTEGRITY_ERROR = _pg_errors.IntegrityError
except ImportError:
    psycopg = None
    _pg_dict_row = None
    HAS_PSYCOPG = False
    PG_INTEGRITY_ERROR = sqlite3.IntegrityError


def is_postgres() -> bool:
    """Return True when Postgres (DATABASE_URL / POSTGRES_URL) is configured as primary backend."""
    return Config.DB_BACKEND == "postgres"


def _sql_now_month_match(col: str = "created_at") -> str:
    if is_postgres():
        return f"to_char({col} AT TIME ZONE 'UTC', 'YYYY-MM') = to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM')"
    return f"strftime('%Y-%m', {col}) = strftime('%Y-%m', 'now')"


def _sql_ago(expr_sqlite: str, interval_pg: str) -> str:
    return f"(NOW() - INTERVAL '{interval_pg}')" if is_postgres() else f"datetime('now', '{expr_sqlite}')"


def _normalize_pg_val(val: Any) -> Any:
    if isinstance(val, datetime):
        dt = val.astimezone(timezone.utc) if val.tzinfo else val
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    return val


class _PgRow(dict):
    """Dict subclass matching sqlite3.Row indexing by both column name and integer position."""

    def __init__(self, mapping: Dict[str, Any]):
        super().__init__({k: _normalize_pg_val(v) for k, v in mapping.items()})

    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


def _translate_sql_pg(sql: str, has_params: bool) -> str:
    """Translate SQLite '?' placeholders outside quotes to psycopg '%s' placeholders."""
    if has_params and "%" in sql:
        sql = sql.replace("%", "%%")
    if "?" not in sql:
        return sql
    out: List[str] = []
    in_sq = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_sq and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_sq = not in_sq
        elif ch == "?" and not in_sq:
            out.append("%s")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


class _PgCursorWrapper:
    def __init__(self, cur):
        self._cur = cur

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    def execute(self, sql: str, params: Any = None):
        has_params = params is not None and len(params) > 0 if isinstance(params, (tuple, list)) else params is not None
        pg_sql = _translate_sql_pg(sql, bool(has_params))
        self._cur.execute(pg_sql, params if has_params else None)
        return self

    def fetchone(self) -> Optional[_PgRow]:
        row = self._cur.fetchone()
        return _PgRow(row) if isinstance(row, dict) else row

    def fetchall(self) -> List[_PgRow]:
        rows = self._cur.fetchall()
        return [_PgRow(r) if isinstance(r, dict) else r for r in rows]

    def close(self) -> None:
        self._cur.close()


_PG_POOL_LOCK = threading.Lock()
_PG_POOLS: Dict[str, queue.LifoQueue] = {}


def _get_pg_pool(dsn: str) -> queue.LifoQueue:
    with _PG_POOL_LOCK:
        pool = _PG_POOLS.get(dsn)
        if pool is None:
            pool = queue.LifoQueue(maxsize=12)
            _PG_POOLS[dsn] = pool
        return pool


class _PgConnWrapper:
    """psycopg3 wrapper mirroring sqlite3.Connection transaction & close semantics."""

    def __init__(self, raw_conn, dsn: str):
        self._conn = raw_conn
        self._dsn = dsn
        self._returned = False

    def cursor(self) -> _PgCursorWrapper:
        return _PgCursorWrapper(self._conn.cursor())

    def execute(self, sql: str, params: Any = None) -> _PgCursorWrapper:
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def executescript(self, script: str) -> None:
        with self._conn.cursor() as cur:
            cur.execute(script)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        else:
            self._conn.commit()
        return False

    def close(self) -> None:
        if self._returned or self._conn is None:
            return
        self._returned = True
        try:
            if self._conn.closed:
                return
            try:
                self._conn.rollback()
            except Exception:
                pass
            pool = _get_pg_pool(self._dsn)
            try:
                pool.put_nowait(self._conn)
                return
            except queue.Full:
                pass
            self._conn.close()
        except Exception:
            pass


def _get_pg_connection() -> _PgConnWrapper:
    if not HAS_PSYCOPG or psycopg is None:
        raise RuntimeError("Postgres backend selected (DATABASE_URL/POSTGRES_URL) but 'psycopg' is not installed.")
    dsn = Config.DATABASE_URL
    pool = _get_pg_pool(dsn)
    while True:
        try:
            raw = pool.get_nowait()
        except queue.Empty:
            raw = None
            break
        try:
            if not raw.closed:
                raw.execute("SELECT 1")
                raw.rollback()
                return _PgConnWrapper(raw, dsn)
        except Exception:
            try:
                raw.close()
            except Exception:
                pass
    raw = psycopg.connect(dsn, row_factory=_pg_dict_row, connect_timeout=10, autocommit=False)
    return _PgConnWrapper(raw, dsn)


def get_db_connection():
    """Create a thread-safe database connection (managed Postgres when configured, else local SQLite WAL)."""
    if is_postgres():
        return _get_pg_connection()
    from pathlib import Path as _Path
    _Path(Config.DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
    except sqlite3.Error:
        pass
    conn.execute("PRAGMA busy_timeout = 30000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _init_postgres_schema(conn) -> None:
    """Create and idempotently migrate tables & GIN FTS index on managed Postgres."""
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS conversations (
        id TEXT PRIMARY KEY,
        user_email TEXT NOT NULL,
        title TEXT NOT NULL,
        system_prompt TEXT DEFAULT '',
        selected_model TEXT DEFAULT 'claude-3-5-sonnet-20241022',
        effort TEXT DEFAULT 'medium',
        optimize_prompt INTEGER DEFAULT 1,
        project_id TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_conversations_user ON conversations(user_email, updated_at DESC);

    CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
        content TEXT NOT NULL,
        model_used TEXT,
        account_id TEXT DEFAULT '',
        account_name TEXT DEFAULT '',
        fallback_occurred INTEGER DEFAULT 0,
        fallback_details TEXT DEFAULT '',
        attachments TEXT DEFAULT '[]',
        provider_used TEXT DEFAULT 'claude',
        route_reason TEXT DEFAULT '',
        optimized_prompt TEXT DEFAULT '',
        compare_group_id TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, created_at ASC);

    CREATE TABLE IF NOT EXISTS claude_accounts (
        id TEXT PRIMARY KEY,
        owner_email TEXT DEFAULT '',
        name TEXT NOT NULL,
        api_key TEXT NOT NULL,
        monthly_budget DOUBLE PRECISION DEFAULT 5.0,
        is_active INTEGER DEFAULT 1,
        exhausted_until TIMESTAMPTZ DEFAULT NULL,
        provider TEXT DEFAULT 'claude',
        default_model TEXT DEFAULT '',
        base_url TEXT DEFAULT '',
        role_tags TEXT DEFAULT '',
        org_uuid TEXT DEFAULT '',
        cf_cookies TEXT DEFAULT '',
        live_window_json TEXT DEFAULT '',
        live_window_synced_at TIMESTAMPTZ DEFAULT NULL,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_claude_accounts_owner ON claude_accounts(owner_email);

    CREATE TABLE IF NOT EXISTS token_usage (
        id SERIAL PRIMARY KEY,
        conversation_id TEXT,
        message_id TEXT,
        account_id TEXT DEFAULT 'default',
        account_name TEXT DEFAULT 'Primary',
        provider TEXT DEFAULT 'claude',
        source TEXT DEFAULT 'web',
        client_label TEXT DEFAULT '',
        model TEXT NOT NULL,
        input_tokens INTEGER DEFAULT 0,
        output_tokens INTEGER DEFAULT 0,
        cache_creation_input_tokens INTEGER DEFAULT 0,
        cache_read_input_tokens INTEGER DEFAULT 0,
        estimated_cost DOUBLE PRECISION DEFAULT 0.0,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_token_usage_created ON token_usage(created_at);
    CREATE INDEX IF NOT EXISTS idx_token_usage_model ON token_usage(model);
    CREATE INDEX IF NOT EXISTS idx_token_usage_account ON token_usage(account_id);

    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS account_web_conversations (
        id SERIAL PRIMARY KEY,
        conversation_id TEXT NOT NULL,
        account_id TEXT NOT NULL,
        web_conv_uuid TEXT NOT NULL,
        last_synced_msg_id TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(conversation_id, account_id)
    );

    CREATE TABLE IF NOT EXISTS gateway_requests (
        id TEXT PRIMARY KEY,
        endpoint TEXT NOT NULL,
        client_label TEXT DEFAULT 'sdk',
        requested_model TEXT DEFAULT '',
        provider_used TEXT DEFAULT '',
        account_name TEXT DEFAULT '',
        status_code INTEGER DEFAULT 200,
        latency_ms INTEGER DEFAULT 0,
        input_tokens INTEGER DEFAULT 0,
        output_tokens INTEGER DEFAULT 0,
        estimated_cost DOUBLE PRECISION DEFAULT 0.0,
        has_tools INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_gateway_requests_created ON gateway_requests(created_at DESC);

    CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        user_email TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT DEFAULT '',
        system_prompt TEXT DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_projects_user ON projects(user_email, updated_at DESC);

    CREATE TABLE IF NOT EXISTS knowledge_docs (
        id TEXT PRIMARY KEY,
        user_email TEXT NOT NULL,
        project_id TEXT DEFAULT '',
        title TEXT NOT NULL,
        filename TEXT NOT NULL,
        media_type TEXT DEFAULT 'text/plain',
        char_count INTEGER DEFAULT 0,
        chunk_count INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_kdocs_user ON knowledge_docs(user_email, project_id);

    CREATE TABLE IF NOT EXISTS knowledge_chunks (
        id TEXT PRIMARY KEY,
        doc_id TEXT NOT NULL REFERENCES knowledge_docs(id) ON DELETE CASCADE,
        project_id TEXT DEFAULT '',
        chunk_index INTEGER DEFAULT 0,
        content TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_kchunks_doc ON knowledge_chunks(doc_id, chunk_index);
    CREATE INDEX IF NOT EXISTS idx_kchunks_fts ON knowledge_chunks USING GIN (to_tsvector('english', content));

    CREATE TABLE IF NOT EXISTS prompt_templates (
        id TEXT PRIMARY KEY,
        user_email TEXT NOT NULL,
        name TEXT NOT NULL,
        category TEXT DEFAULT 'general',
        description TEXT DEFAULT '',
        content TEXT NOT NULL,
        is_system_preset INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_prompts_user ON prompt_templates(user_email, updated_at DESC);

    CREATE TABLE IF NOT EXISTS gateway_clients (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        key_preview TEXT NOT NULL,
        daily_limit DOUBLE PRECISION DEFAULT 5.0,
        is_active INTEGER DEFAULT 1,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        last_used_at TIMESTAMPTZ DEFAULT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT DEFAULT '',
        role TEXT DEFAULT 'user',
        auth_provider TEXT DEFAULT 'local',
        picture TEXT DEFAULT '',
        email_verified INTEGER DEFAULT 0,
        is_active INTEGER DEFAULT 1,
        created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
        last_login_at TIMESTAMPTZ DEFAULT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

    ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider TEXT DEFAULT 'local';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS picture TEXT DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified INTEGER DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP;
    ALTER TABLE claude_accounts ADD COLUMN IF NOT EXISTS owner_email TEXT DEFAULT '';
    ALTER TABLE claude_accounts ADD COLUMN IF NOT EXISTS live_window_json TEXT DEFAULT '';
    ALTER TABLE claude_accounts ADD COLUMN IF NOT EXISTS live_window_synced_at TIMESTAMPTZ DEFAULT NULL;
    """)


def _init_sqlite_schema(conn) -> None:
    """Create and idempotently migrate tables & FTS5 index on SQLite."""
    with conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS conversations (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
                title TEXT NOT NULL,
                system_prompt TEXT DEFAULT '',
                selected_model TEXT DEFAULT 'claude-3-5-sonnet-20241022',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_conversations_user ON conversations(user_email, updated_at DESC);

        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
            content TEXT NOT NULL,
            model_used TEXT,
            account_id TEXT DEFAULT '',
            account_name TEXT DEFAULT '',
            fallback_occurred INTEGER DEFAULT 0,
            fallback_details TEXT DEFAULT '',
            attachments TEXT DEFAULT '[]',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id, created_at ASC);

        CREATE TABLE IF NOT EXISTS claude_accounts (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            api_key TEXT NOT NULL,
            monthly_budget REAL DEFAULT 5.0,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS token_usage (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id TEXT,
            message_id TEXT,
            account_id TEXT DEFAULT 'default',
            account_name TEXT DEFAULT 'Primary',
            model TEXT NOT NULL,
            input_tokens INTEGER DEFAULT 0,
            output_tokens INTEGER DEFAULT 0,
            cache_creation_input_tokens INTEGER DEFAULT 0,
            cache_read_input_tokens INTEGER DEFAULT 0,
            estimated_cost REAL DEFAULT 0.0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_token_usage_created ON token_usage(created_at);
        CREATE INDEX IF NOT EXISTS idx_token_usage_model ON token_usage(model);
        CREATE INDEX IF NOT EXISTS idx_token_usage_account ON token_usage(account_id);

        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS account_web_conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            web_conv_uuid TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(conversation_id, account_id)
        );

        CREATE TABLE IF NOT EXISTS gateway_requests (
            id TEXT PRIMARY KEY,
            endpoint TEXT NOT NULL,
            client_label TEXT DEFAULT 'sdk',
            requested_model TEXT DEFAULT '',
            provider_used TEXT DEFAULT '',
            account_name TEXT DEFAULT '',
            status_code INTEGER DEFAULT 200,
            latency_ms INTEGER DEFAULT 0,
            input_tokens INTEGER DEFAULT 0,
            output_tokens INTEGER DEFAULT 0,
            estimated_cost REAL DEFAULT 0.0,
            has_tools INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_gateway_requests_created ON gateway_requests(created_at DESC);

        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            system_prompt TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_projects_user ON projects(user_email, updated_at DESC);

        CREATE TABLE IF NOT EXISTS knowledge_docs (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            project_id TEXT DEFAULT '',
            title TEXT NOT NULL,
            filename TEXT NOT NULL,
            media_type TEXT DEFAULT 'text/plain',
            char_count INTEGER DEFAULT 0,
            chunk_count INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_kdocs_user ON knowledge_docs(user_email, project_id);

        CREATE TABLE IF NOT EXISTS knowledge_chunks (
            id TEXT PRIMARY KEY,
            doc_id TEXT NOT NULL,
            project_id TEXT DEFAULT '',
            chunk_index INTEGER DEFAULT 0,
            content TEXT NOT NULL,
            FOREIGN KEY (doc_id) REFERENCES knowledge_docs(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_kchunks_doc ON knowledge_chunks(doc_id, chunk_index);

        CREATE TABLE IF NOT EXISTS prompt_templates (
            id TEXT PRIMARY KEY,
            user_email TEXT NOT NULL,
            name TEXT NOT NULL,
            category TEXT DEFAULT 'general',
            description TEXT DEFAULT '',
            content TEXT NOT NULL,
            is_system_preset INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_prompts_user ON prompt_templates(user_email, updated_at DESC);

        CREATE TABLE IF NOT EXISTS gateway_clients (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            key_preview TEXT NOT NULL,
            daily_limit REAL DEFAULT 5.0,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_used_at TIMESTAMP DEFAULT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            password_hash TEXT DEFAULT '',
            role TEXT DEFAULT 'user',
            auth_provider TEXT DEFAULT 'local',
            picture TEXT DEFAULT '',
            email_verified INTEGER DEFAULT 0,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login_at TIMESTAMP DEFAULT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        """)

        try:
            conn.execute("""
            CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts USING fts5(
                chunk_id UNINDEXED,
                doc_id UNINDEXED,
                user_email UNINDEXED,
                project_id UNINDEXED,
                title,
                content,
                tokenize='porter unicode61'
            );
            """)
        except sqlite3.OperationalError:
            pass

        # Backfill FTS5 index for any pre-existing knowledge chunks
        try:
            fts_cnt = conn.execute("SELECT COUNT(*) FROM knowledge_chunks_fts").fetchone()[0]
            kc_cnt = conn.execute("SELECT COUNT(*) FROM knowledge_chunks").fetchone()[0]
            if kc_cnt > 0 and fts_cnt == 0:
                conn.execute(
                    """INSERT INTO knowledge_chunks_fts (chunk_id, doc_id, user_email, project_id, title, content)
                       SELECT kc.id, kc.doc_id, kd.user_email, COALESCE(kd.project_id, ''), kd.title, kc.content
                       FROM knowledge_chunks kc
                       JOIN knowledge_docs kd ON kc.doc_id = kd.id"""
                )
        except Exception:
            pass

        # Migration helper: ensure account columns exist on messages & token_usage
        try:
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(messages)")
            cols = [c["name"] for c in cursor.fetchall()]
            if "account_id" not in cols:
                conn.execute("ALTER TABLE messages ADD COLUMN account_id TEXT DEFAULT ''")
            if "account_name" not in cols:
                conn.execute("ALTER TABLE messages ADD COLUMN account_name TEXT DEFAULT ''")
            if "provider_used" not in cols:
                conn.execute("ALTER TABLE messages ADD COLUMN provider_used TEXT DEFAULT 'claude'")
            if "route_reason" not in cols:
                conn.execute("ALTER TABLE messages ADD COLUMN route_reason TEXT DEFAULT ''")
            if "optimized_prompt" not in cols:
                conn.execute("ALTER TABLE messages ADD COLUMN optimized_prompt TEXT DEFAULT ''")
            if "compare_group_id" not in cols:
                conn.execute("ALTER TABLE messages ADD COLUMN compare_group_id TEXT DEFAULT ''")

            cursor.execute("PRAGMA table_info(token_usage)")
            t_cols = [c["name"] for c in cursor.fetchall()]
            if "account_id" not in t_cols:
                conn.execute("ALTER TABLE token_usage ADD COLUMN account_id TEXT DEFAULT 'default'")
            if "account_name" not in t_cols:
                conn.execute("ALTER TABLE token_usage ADD COLUMN account_name TEXT DEFAULT 'Primary'")
            if "provider" not in t_cols:
                conn.execute("ALTER TABLE token_usage ADD COLUMN provider TEXT DEFAULT 'claude'")
            if "source" not in t_cols:
                conn.execute("ALTER TABLE token_usage ADD COLUMN source TEXT DEFAULT 'web'")
            if "client_label" not in t_cols:
                conn.execute("ALTER TABLE token_usage ADD COLUMN client_label TEXT DEFAULT ''")

            cursor.execute("PRAGMA table_info(claude_accounts)")
            acc_cols = [c["name"] for c in cursor.fetchall()]
            if "exhausted_until" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN exhausted_until TIMESTAMP DEFAULT NULL")
            if "provider" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN provider TEXT DEFAULT 'claude'")
            if "default_model" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN default_model TEXT DEFAULT ''")
            if "base_url" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN base_url TEXT DEFAULT ''")
            if "role_tags" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN role_tags TEXT DEFAULT ''")
            if "org_uuid" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN org_uuid TEXT DEFAULT ''")
            if "cf_cookies" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN cf_cookies TEXT DEFAULT ''")
            if "live_window_json" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN live_window_json TEXT DEFAULT ''")
            if "live_window_synced_at" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN live_window_synced_at TIMESTAMP DEFAULT NULL")
            if "owner_email" not in acc_cols:
                conn.execute("ALTER TABLE claude_accounts ADD COLUMN owner_email TEXT DEFAULT ''")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_claude_accounts_owner ON claude_accounts(owner_email)")

            cursor.execute("PRAGMA table_info(conversations)")
            conv_cols = [c["name"] for c in cursor.fetchall()]
            if "effort" not in conv_cols:
                conn.execute("ALTER TABLE conversations ADD COLUMN effort TEXT DEFAULT 'medium'")
            if "optimize_prompt" not in conv_cols:
                conn.execute("ALTER TABLE conversations ADD COLUMN optimize_prompt INTEGER DEFAULT 1")
            if "project_id" not in conv_cols:
                conn.execute("ALTER TABLE conversations ADD COLUMN project_id TEXT DEFAULT ''")

            cursor.execute("PRAGMA table_info(account_web_conversations)")
            wc_cols = [c["name"] for c in cursor.fetchall()]
            if "last_synced_msg_id" not in wc_cols:
                conn.execute("ALTER TABLE account_web_conversations ADD COLUMN last_synced_msg_id TEXT DEFAULT ''")

            cursor.execute("PRAGMA table_info(users)")
            u_cols = [c["name"] for c in cursor.fetchall()]
            if "auth_provider" not in u_cols:
                conn.execute("ALTER TABLE users ADD COLUMN auth_provider TEXT DEFAULT 'local'")
            if "picture" not in u_cols:
                conn.execute("ALTER TABLE users ADD COLUMN picture TEXT DEFAULT ''")
            if "email_verified" not in u_cols:
                conn.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0")
            if "updated_at" not in u_cols:
                conn.execute("ALTER TABLE users ADD COLUMN updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP")

            # Auto-encrypt plaintext or upgrade enc::v1::/enc::v2:: rows to enc::v3:: (AES-256-GCM AEAD with bound AAD)
            raw_rows = conn.execute("SELECT id, api_key, cf_cookies FROM claude_accounts").fetchall()
            for rr in raw_rows:
                acc_id = rr["id"]
                raw_k = rr["api_key"] or ""
                raw_cf = rr["cf_cookies"] or ""
                if raw_k and not is_v3_encrypted(raw_k):
                    plain_k = decrypt_secret(raw_k) if is_encrypted(raw_k) else raw_k
                    if plain_k:
                        conn.execute(
                            "UPDATE claude_accounts SET api_key = ? WHERE id = ?",
                            (encrypt_secret(plain_k, aad=f"account:{acc_id}:api_key"), acc_id),
                        )
                if raw_cf and not is_v3_encrypted(raw_cf):
                    plain_cf = decrypt_secret(raw_cf) if is_encrypted(raw_cf) else raw_cf
                    if plain_cf:
                        conn.execute(
                            "UPDATE claude_accounts SET cf_cookies = ? WHERE id = ?",
                            (encrypt_secret(plain_cf, aad=f"account:{acc_id}:cf_cookies"), acc_id),
                        )

            for skey in ("gateway_api_key", "ext_pairing_token"):
                srow = conn.execute("SELECT value FROM app_settings WHERE key = ?", (skey,)).fetchone()
                if srow and srow["value"] and not is_v3_encrypted(srow["value"]):
                    plain_s = decrypt_secret(srow["value"]) if is_encrypted(srow["value"]) else srow["value"]
                    if plain_s:
                        conn.execute(
                            "UPDATE app_settings SET value = ? WHERE key = ?",
                            (encrypt_secret(plain_s, aad=f"setting:{skey}"), skey),
                        )
        except Exception:
            pass
        _seed_initial_data(conn)


def _seed_initial_data(conn) -> None:
    """Seed default accounts and settings on first initialization (dialect-neutral)."""
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as cnt FROM claude_accounts")
    row = cursor.fetchone()
    if row and row["cnt"] == 0 and Config.INITIAL_ACCOUNTS:
        for acc in Config.INITIAL_ACCOUNTS:
            acc_id = str(uuid.uuid4())
            cursor.execute(
                """INSERT INTO claude_accounts (id, owner_email, name, api_key, monthly_budget, is_active, created_at)
                   VALUES (?, '', ?, ?, ?, 1, CURRENT_TIMESTAMP)""",
                (
                    acc_id,
                    acc["name"],
                    encrypt_secret(acc["api_key"], aad=f"account:{acc_id}:api_key"),
                    float(acc.get("monthly_budget", 5.0)),
                ),
            )

    defaults = (
        ("monthly_budget", str(Config.DEFAULT_MONTHLY_BUDGET)),
        ("model_pricing", json.dumps(Config.DEFAULT_MODELS)),
        ("fallback_chain", json.dumps([m["id"] for m in Config.DEFAULT_MODELS])),
        ("prompt_caching_enabled", "true"),
        ("account_rotation_mode", "auto_pool"),
        ("routing_rules", json.dumps(Config.DEFAULT_ROUTING_RULES)),
        ("prompt_optimizer_enabled", "true"),
    )
    for k, v in defaults:
        cursor.execute(
            "INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING",
            (k, v),
        )


def init_db() -> None:
    """Initialize database tables, indexes, and default settings."""
    conn = get_db_connection()
    try:
        if is_postgres():
            with conn:
                _init_postgres_schema(conn)
                _seed_initial_data(conn)
            return

        _init_sqlite_schema(conn)
    finally:
        conn.close()

    if not is_postgres():
        from pathlib import Path
        db_path = Path(Config.DATABASE_PATH)
        for sec_path in (
            db_path,
            Path(str(db_path) + "-wal"),
            Path(str(db_path) + "-shm"),
            Path(Config.LOG_DIR),
            Path(Config.LOG_FILE),
        ):
            try:
                if sec_path.exists():
                    restrict_file_permissions(sec_path)
            except OSError:
                pass


# ==========================================
# Account Management Operations
# ==========================================

def mask_api_key(key: str) -> str:
    """Masks secret key so it can be safely rendered on UI without exposing prefix entropy."""
    if not key or len(key) < 14:
        return "***"
    return f"{key[:6]}...{key[-4:]}"


def _parse_cf_cookies(raw_encrypted: str, account_id: str = "") -> Dict[str, str]:
    """Decrypt and deserialize stored Cloudflare/claude.ai auxiliary cookies."""
    aad = f"account:{account_id}:cf_cookies" if account_id else "global"
    decrypted = decrypt_secret(raw_encrypted or "", aad=aad)
    if not decrypted:
        return {}
    try:
        parsed = json.loads(decrypted)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _format_exhausted_remaining(conn: Any, acc_id: str, exhausted_until: Optional[str]) -> Tuple[bool, str]:
    """Check if account is still exhausted and compute human countdown string."""
    if not exhausted_until:
        return False, ""
    sql = (
        "SELECT CAST(EXTRACT(EPOCH FROM (exhausted_until - NOW())) AS INTEGER) AS secs_left FROM claude_accounts WHERE id = ?"
        if is_postgres()
        else "SELECT CAST((julianday(exhausted_until) - julianday(CURRENT_TIMESTAMP)) * 86400 AS INTEGER) as secs_left FROM claude_accounts WHERE id = ?"
    )
    row = conn.execute(sql, (acc_id,)).fetchone()
    secs = int(row["secs_left"]) if (row and row["secs_left"] is not None) else 0
    if secs <= 0:
        return False, ""
    hrs, rem = divmod(secs, 3600)
    mins = rem // 60
    if hrs > 0:
        return True, f"{hrs}h {mins}m"
    if mins > 0:
        return True, f"{mins}m"
    return True, f"{secs}s"


def save_account_live_window(account_id: str, snapshot: Dict[str, Any]) -> None:
    """Persist live synced 5-hour session window snapshot for an account."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """UPDATE claude_accounts
                   SET live_window_json = ?, live_window_synced_at = CURRENT_TIMESTAMP
                   WHERE id = ?""",
                (json.dumps(snapshot or {}), account_id),
            )
    finally:
        conn.close()


def _format_duration_compact(secs: int) -> str:
    """Format positive seconds as concise 'Xh Ym', 'Xm', or '<1m' string."""
    if secs <= 0:
        return "Ready"
    hrs, rem = divmod(secs, 3600)
    mins = rem // 60
    if hrs > 0:
        return f"{hrs}h {mins}m"
    if mins > 0:
        return f"{mins}m"
    return f"{secs}s"


def list_accounts(owner_email: Optional[str] = None, include_shared: bool = True) -> List[Dict[str, Any]]:
    """List configured AI accounts (optionally scoped to owner_email + shared pool) with 5h rolling stats."""
    conn = get_db_connection()
    try:
        clean_owner = (owner_email or "").strip().lower()
        if owner_email is not None:
            if include_shared:
                accounts = conn.execute(
                    """SELECT * FROM claude_accounts
                       WHERE (LOWER(COALESCE(owner_email, '')) = ? OR COALESCE(owner_email, '') = '')
                       ORDER BY (LOWER(COALESCE(owner_email, '')) = ?) DESC, created_at ASC""",
                    (clean_owner, clean_owner),
                ).fetchall()
            else:
                accounts = conn.execute(
                    """SELECT * FROM claude_accounts
                       WHERE LOWER(COALESCE(owner_email, '')) = ?
                       ORDER BY created_at ASC""",
                    (clean_owner,),
                ).fetchall()
        else:
            accounts = conn.execute("SELECT * FROM claude_accounts ORDER BY created_at ASC").fetchall()

        month_clause = _sql_now_month_match("created_at")
        win_ago_expr = _sql_ago("-5 hours", "5 hours")
        if is_postgres():
            first_row_sql = f"""SELECT
                     MIN(created_at) as first_ts,
                     CAST(EXTRACT(EPOCH FROM MIN(created_at)) AS BIGINT) as start_epoch,
                     CAST(EXTRACT(EPOCH FROM (MIN(created_at) + INTERVAL '5 hours')) AS BIGINT) as reset_epoch
                   FROM token_usage
                   WHERE account_id = ? AND created_at >= {win_ago_expr}"""
            ex_row_sql = """SELECT
                         CAST(EXTRACT(EPOCH FROM (exhausted_until - NOW())) AS INTEGER) as secs_left,
                         CAST(EXTRACT(EPOCH FROM exhausted_until) AS BIGINT) as reset_epoch
                       FROM claude_accounts WHERE id = ?"""
        else:
            first_row_sql = f"""SELECT
                     MIN(created_at) as first_ts,
                     CAST(strftime('%s', MIN(created_at)) AS INTEGER) as start_epoch,
                     CAST(strftime('%s', datetime(MIN(created_at), '+5 hours')) AS INTEGER) as reset_epoch
                   FROM token_usage
                   WHERE account_id = ? AND created_at >= {win_ago_expr}"""
            ex_row_sql = """SELECT
                         CAST((julianday(exhausted_until) - julianday(CURRENT_TIMESTAMP)) * 86400 AS INTEGER) as secs_left,
                         CAST(strftime('%s', exhausted_until) AS INTEGER) as reset_epoch
                       FROM claude_accounts WHERE id = ?"""

        result = []
        for a in accounts:
            acc_id = a["id"]
            # Current month spend for this account
            row = conn.execute(
                f"""SELECT COALESCE(SUM(estimated_cost), 0.0) as spend
                   FROM token_usage
                   WHERE account_id = ? AND {month_clause}""",
                (acc_id,)
            ).fetchone()
            current_spend = float(row["spend"]) if row else 0.0
            budget = float(a["monthly_budget"])
            spend_pct = (current_spend / budget * 100) if budget > 0 else 0.0

            # 5-hour rolling session token stats grouped by model (local DB + synced live claude.ai window)
            now_epoch = int(datetime.now(timezone.utc).timestamp())
            live_snap: Dict[str, Any] = {}
            raw_live = a["live_window_json"] if "live_window_json" in a.keys() else ""
            if raw_live:
                try:
                    parsed_live = json.loads(raw_live)
                    if isinstance(parsed_live, dict) and int(parsed_live.get("reset_epoch") or 0) > now_epoch:
                        live_snap = parsed_live
                except Exception:
                    live_snap = {}

            win_model_rows = conn.execute(
                f"""SELECT
                     model,
                     COUNT(*) as requests,
                     COALESCE(SUM(input_tokens), 0) as input_tokens,
                     COALESCE(SUM(output_tokens), 0) as output_tokens,
                     COALESCE(SUM(cache_creation_input_tokens), 0) as cache_write_tokens,
                     COALESCE(SUM(cache_read_input_tokens), 0) as cache_read_tokens,
                     COALESCE(SUM(input_tokens + output_tokens), 0) as total_tokens
                   FROM token_usage
                   WHERE account_id = ? AND created_at >= {win_ago_expr}
                   GROUP BY model
                   ORDER BY total_tokens DESC, requests DESC""",
                (acc_id,)
            ).fetchall()

            # Merge local Poly token_usage with live claude.ai 5h activity without double counting
            merged_models: Dict[str, Dict[str, Any]] = {}
            for r in win_model_rows:
                d = dict(r)
                merged_models[d["model"]] = d
            for lm in (live_snap.get("models") or []):
                mname = lm.get("model")
                if not mname:
                    continue
                if mname in merged_models:
                    cur = merged_models[mname]
                    cur["requests"] = max(int(cur["requests"] or 0), int(lm.get("requests") or 0))
                    cur["input_tokens"] = max(int(cur["input_tokens"] or 0), int(lm.get("input_tokens") or 0))
                    cur["output_tokens"] = max(int(cur["output_tokens"] or 0), int(lm.get("output_tokens") or 0))
                    cur["total_tokens"] = cur["input_tokens"] + cur["output_tokens"]
                else:
                    in_t = int(lm.get("input_tokens") or 0)
                    out_t = int(lm.get("output_tokens") or 0)
                    merged_models[mname] = {
                        "model": mname,
                        "requests": int(lm.get("requests") or 0),
                        "input_tokens": in_t,
                        "output_tokens": out_t,
                        "cache_write_tokens": 0,
                        "cache_read_tokens": 0,
                        "total_tokens": in_t + out_t,
                    }

            window_models = sorted(
                merged_models.values(),
                key=lambda x: (int(x.get("total_tokens") or 0), int(x.get("requests") or 0)),
                reverse=True,
            )
            win_input = sum(int(m["input_tokens"] or 0) for m in window_models)
            win_output = sum(int(m["output_tokens"] or 0) for m in window_models)
            win_cache_read = sum(int(m.get("cache_read_tokens") or 0) for m in window_models)
            win_requests = sum(int(m["requests"] or 0) for m in window_models)
            win_total_tokens = win_input + win_output

            # 5-hour window timer: prefer upstream exhausted_until -> live claude.ai clock -> local earliest call + 5h
            first_row = conn.execute(first_row_sql, (acc_id,)).fetchone()

            # Check if account is in quota exhaustion period
            exhausted_until = a["exhausted_until"] if "exhausted_until" in a.keys() else None
            is_exhausted, exhausted_remaining = _format_exhausted_remaining(conn, acc_id, exhausted_until)

            window_refresh_secs = 0
            window_reset_epoch = 0
            window_start_epoch = 0
            if is_exhausted and exhausted_until:
                ex_row = conn.execute(ex_row_sql, (acc_id,)).fetchone()
                window_refresh_secs = max(0, int(ex_row["secs_left"] or 0)) if ex_row else 0
                window_reset_epoch = int(ex_row["reset_epoch"] or 0) if ex_row else 0
                window_start_epoch = max(0, window_reset_epoch - 18000) if window_reset_epoch else 0
                window_refresh_text = exhausted_remaining
            else:
                candidates: List[Tuple[int, int]] = []
                if live_snap and int(live_snap.get("reset_epoch") or 0) > now_epoch:
                    l_reset = int(live_snap["reset_epoch"])
                    l_start = int(live_snap.get("start_epoch") or max(0, l_reset - 18000))
                    candidates.append((l_start, l_reset))
                if first_row and first_row["first_ts"] and int(first_row["reset_epoch"] or 0) > now_epoch:
                    candidates.append((int(first_row["start_epoch"] or 0), int(first_row["reset_epoch"])))
                if candidates:
                    # Pick earliest active 5h session start (authoritative window anchor)
                    best_start, best_reset = min(candidates, key=lambda pair: pair[1])
                    window_start_epoch = best_start
                    window_reset_epoch = best_reset
                    window_refresh_secs = min(18000, max(1, best_reset - now_epoch))
                    window_refresh_text = _format_duration_compact(window_refresh_secs)
                else:
                    window_refresh_text = "Ready"

            window_utilization = live_snap.get("utilization") if live_snap else None
            window_elapsed_pct = round(max(0.0, min(100.0, (18000 - window_refresh_secs) / 180.0)), 1) if window_refresh_secs > 0 else 0.0

            status = "normal"
            if is_exhausted:
                status = "exhausted"

            acc_provider = (a["provider"] if "provider" in a.keys() and a["provider"] else "claude").lower()
            acc_default_model = (a["default_model"] if "default_model" in a.keys() else "") or Config.PROVIDER_CATALOG.get(acc_provider, {}).get("default_model", "")
            acc_base_url = (a["base_url"] if "base_url" in a.keys() else "") or Config.PROVIDER_CATALOG.get(acc_provider, {}).get("base_url", "")
            acc_role_tags = a["role_tags"] if "role_tags" in a.keys() else ""
            decrypted_key = decrypt_secret(a["api_key"], aad=f"account:{acc_id}:api_key")
            cf_cookies = _parse_cf_cookies(a["cf_cookies"] if "cf_cookies" in a.keys() else "", account_id=acc_id)
            org_uuid = (a["org_uuid"] if "org_uuid" in a.keys() else "") or ""

            result.append({
                "id": a["id"],
                "owner_email": ((a["owner_email"] if "owner_email" in a.keys() else "") or "").strip().lower(),
                "name": a["name"],
                "provider": acc_provider,
                "default_model": acc_default_model,
                "base_url": acc_base_url,
                "role_tags": acc_role_tags,
                "org_uuid": org_uuid,
                "cf_cookies": cf_cookies,
                "api_key": decrypted_key,
                "masked_key": mask_api_key(decrypted_key),
                "monthly_budget": budget,
                "is_active": bool(a["is_active"]),
                "current_spend": round(current_spend, 4),
                "remaining_budget": round(max(0.0, budget - current_spend), 4),
                "spend_percentage": round(spend_pct, 1),
                "window_models": window_models,
                "window_input_tokens": win_input,
                "window_output_tokens": win_output,
                "window_cache_read_tokens": win_cache_read,
                "window_total_tokens": win_total_tokens,
                "window_requests": win_requests,
                "window_refresh_secs": window_refresh_secs,
                "window_start_epoch": window_start_epoch,
                "window_reset_epoch": window_reset_epoch,
                "window_refresh_text": window_refresh_text,
                "window_elapsed_pct": window_elapsed_pct,
                "window_utilization": window_utilization,
                "live_window_synced_at": a["live_window_synced_at"] if "live_window_synced_at" in a.keys() else None,
                "status": status,
                "is_exhausted": is_exhausted,
                "exhausted_until": exhausted_until,
                "exhausted_remaining": exhausted_remaining,
                "created_at": a["created_at"]
            })
        return result
    finally:
        conn.close()


def get_account(account_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM claude_accounts WHERE id = ?", (account_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["owner_email"] = (d.get("owner_email") or "").strip().lower()
        d["api_key"] = decrypt_secret(d.get("api_key", ""), aad=f"account:{account_id}:api_key")
        d["cf_cookies"] = _parse_cf_cookies(d.get("cf_cookies", ""), account_id=account_id)
        return d
    finally:
        conn.close()


def add_account(
    name: str,
    api_key: str,
    monthly_budget: float = 5.0,
    provider: str = "claude",
    default_model: str = "",
    base_url: str = "",
    role_tags: str = "",
    org_uuid: str = "",
    cf_cookies: Optional[Dict[str, str]] = None,
    owner_email: str = "",
) -> str:
    acc_id = str(uuid.uuid4())
    clean_provider = (provider or "claude").strip().lower()
    clean_owner = (owner_email or "").strip().lower()
    enc_key = encrypt_secret(api_key.strip(), aad=f"account:{acc_id}:api_key")
    enc_cf = encrypt_secret(json.dumps(cf_cookies), aad=f"account:{acc_id}:cf_cookies") if cf_cookies else ""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO claude_accounts (id, owner_email, name, api_key, monthly_budget, is_active, provider, default_model, base_url, role_tags, org_uuid, cf_cookies, created_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (acc_id, clean_owner, name.strip(), enc_key, float(monthly_budget), clean_provider, default_model.strip(), base_url.strip(), role_tags.strip(), org_uuid.strip(), enc_cf)
            )
        return acc_id
    finally:
        conn.close()


def update_account(
    account_id: str,
    name: Optional[str] = None,
    api_key: Optional[str] = None,
    monthly_budget: Optional[float] = None,
    is_active: Optional[bool] = None,
    provider: Optional[str] = None,
    default_model: Optional[str] = None,
    base_url: Optional[str] = None,
    role_tags: Optional[str] = None,
    org_uuid: Optional[str] = None,
    cf_cookies: Optional[Dict[str, str]] = None,
) -> bool:
    conn = get_db_connection()
    try:
        fields = []
        values = []
        if name is not None:
            fields.append("name = ?")
            values.append(name.strip())
        if api_key is not None and api_key.strip():
            fields.append("api_key = ?")
            values.append(encrypt_secret(api_key.strip(), aad=f"account:{account_id}:api_key"))
        if monthly_budget is not None:
            fields.append("monthly_budget = ?")
            values.append(float(monthly_budget))
        if is_active is not None:
            fields.append("is_active = ?")
            values.append(1 if is_active else 0)
        if provider is not None:
            fields.append("provider = ?")
            values.append(provider.strip().lower())
        if default_model is not None:
            fields.append("default_model = ?")
            values.append(default_model.strip())
        if base_url is not None:
            fields.append("base_url = ?")
            values.append(base_url.strip())
        if role_tags is not None:
            fields.append("role_tags = ?")
            values.append(role_tags.strip())
        if org_uuid is not None:
            fields.append("org_uuid = ?")
            values.append(org_uuid.strip())
        if cf_cookies is not None:
            fields.append("cf_cookies = ?")
            values.append(encrypt_secret(json.dumps(cf_cookies), aad=f"account:{account_id}:cf_cookies") if cf_cookies else "")

        if not fields:
            return False

        values.append(account_id)
        sql = f"UPDATE claude_accounts SET {', '.join(fields)} WHERE id = ?"
        with conn:
            cur = conn.execute(sql, tuple(values))
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_account(account_id: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("DELETE FROM claude_accounts WHERE id = ?", (account_id,))
            return cur.rowcount > 0
    finally:
        conn.close()


def mark_account_exhausted(account_id: str, minutes: int = 300, reset_until_utc: Optional[str] = None) -> None:
    """Marks an account as exhausted until an exact UTC timestamp or CURRENT_TIMESTAMP + minutes."""
    conn = get_db_connection()
    try:
        with conn:
            if reset_until_utc:
                sql = (
                    "UPDATE claude_accounts SET exhausted_until = ?::timestamptz WHERE id = ?"
                    if is_postgres()
                    else "UPDATE claude_accounts SET exhausted_until = ? WHERE id = ?"
                )
                conn.execute(sql, (reset_until_utc, account_id))
            else:
                sql = (
                    "UPDATE claude_accounts SET exhausted_until = NOW() + (? * INTERVAL '1 minute') WHERE id = ?"
                    if is_postgres()
                    else """UPDATE claude_accounts 
                       SET exhausted_until = datetime(CURRENT_TIMESTAMP, '+' || ? || ' minutes')
                       WHERE id = ?"""
                )
                conn.execute(sql, (int(minutes), account_id))
    finally:
        conn.close()


def clear_account_exhaustion(account_id: str) -> None:
    """Clears exhaustion status for an account."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute("UPDATE claude_accounts SET exhausted_until = NULL WHERE id = ?", (account_id,))
    finally:
        conn.close()


def reset_all_exhaustion() -> None:
    """Clears exhaustion status across all accounts."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute("UPDATE claude_accounts SET exhausted_until = NULL")
    finally:
        conn.close()


def get_active_accounts_for_pool(
    provider: Optional[str] = "claude",
    user_email: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Returns active accounts for the specified provider (default 'claude') that have NOT exhausted
    their quota, prioritizing the caller's own BYOK keys first and optionally falling back to
    shared workspace pool accounts (owner_email = '').
    """
    conn = get_db_connection()
    try:
        clean_user = (user_email or "").strip().lower()
        allow_shared = (not clean_user) or Config.ALLOW_SHARED_POOL_FOR_USERS or Config.is_admin_email(clean_user)
        if clean_user:
            if allow_shared:
                owner_clause = "(LOWER(COALESCE(owner_email, '')) = ? OR COALESCE(owner_email, '') = '')"
                order_prefix = "(LOWER(COALESCE(owner_email, '')) = ?) DESC, "
                owner_params: Tuple[Any, ...] = (clean_user,)
                order_params: Tuple[Any, ...] = (clean_user,)
            else:
                owner_clause = "LOWER(COALESCE(owner_email, '')) = ?"
                order_prefix = ""
                owner_params = (clean_user,)
                order_params = ()
        else:
            owner_clause = "COALESCE(owner_email, '') = ''"
            order_prefix = ""
            owner_params = ()
            order_params = ()

        # Clear any expired exhaustion timers
        with conn:
            conn.execute(
                "UPDATE claude_accounts SET exhausted_until = NULL WHERE exhausted_until IS NOT NULL AND exhausted_until <= CURRENT_TIMESTAMP"
            )

        if provider:
            accounts = conn.execute(
                f"""SELECT * FROM claude_accounts 
                   WHERE is_active = 1 
                     AND {owner_clause}
                     AND COALESCE(NULLIF(LOWER(provider), ''), 'claude') = ?
                     AND (exhausted_until IS NULL OR exhausted_until <= CURRENT_TIMESTAMP)
                   ORDER BY {order_prefix}created_at ASC""",
                owner_params + (provider.lower(),) + order_params,
            ).fetchall()
        else:
            accounts = conn.execute(
                f"""SELECT * FROM claude_accounts 
                   WHERE is_active = 1 
                     AND {owner_clause}
                     AND (exhausted_until IS NULL OR exhausted_until <= CURRENT_TIMESTAMP)
                   ORDER BY {order_prefix}created_at ASC""",
                owner_params + order_params,
            ).fetchall()

        month_clause = _sql_now_month_match("created_at")

        def _hydrate_pool_row(a) -> Dict[str, Any]:
            acc_id = a["id"]
            row = conn.execute(
                f"""SELECT COALESCE(SUM(estimated_cost), 0.0) as spend
                   FROM token_usage
                   WHERE account_id = ? AND {month_clause}""",
                (acc_id,),
            ).fetchone()
            current_spend = float(row["spend"]) if row else 0.0
            budget = float(a["monthly_budget"])
            acc_provider = (a["provider"] if "provider" in a.keys() and a["provider"] else "claude").lower()
            return {
                "id": a["id"],
                "owner_email": ((a["owner_email"] if "owner_email" in a.keys() else "") or "").strip().lower(),
                "name": a["name"],
                "provider": acc_provider,
                "default_model": (a["default_model"] if "default_model" in a.keys() else "") or "",
                "base_url": (a["base_url"] if "base_url" in a.keys() else "") or "",
                "org_uuid": (a["org_uuid"] if "org_uuid" in a.keys() else "") or "",
                "cf_cookies": _parse_cf_cookies(a["cf_cookies"] if "cf_cookies" in a.keys() else "", account_id=acc_id),
                "api_key": decrypt_secret(a["api_key"], aad=f"account:{acc_id}:api_key"),
                "monthly_budget": budget,
                "current_spend": current_spend,
                "is_active": True,
                "exhausted_until": a["exhausted_until"] if "exhausted_until" in a.keys() else None,
            }

        result = [_hydrate_pool_row(a) for a in accounts]

        # Fallback for Claude: If ALL Claude accounts are temporarily marked exhausted, still return active ones
        if not result and provider == "claude":
            all_active = conn.execute(
                f"""SELECT * FROM claude_accounts 
                   WHERE is_active = 1 
                     AND {owner_clause}
                     AND COALESCE(NULLIF(LOWER(provider), ''), 'claude') = 'claude'
                   ORDER BY {order_prefix}(exhausted_until IS NULL) DESC, exhausted_until ASC, created_at ASC""",
                owner_params + order_params,
            ).fetchall()
            result = [_hydrate_pool_row(a) for a in all_active]

        return result
    finally:
        conn.close()


# ==========================================
# Settings Operations
# ==========================================

def get_setting(key: str, default: Any = None) -> Any:
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default
    finally:
        conn.close()


def set_setting(key: str, value: str) -> None:
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO app_settings (key, value, updated_at) 
                   VALUES (?, ?, CURRENT_TIMESTAMP)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP""",
                (key, value)
            )
    finally:
        conn.close()


def get_all_settings() -> Dict[str, Any]:
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        settings = {}
        for row in rows:
            k, v = row["key"], row["value"]
            if k in ("model_pricing", "fallback_chain", "routing_rules"):
                try:
                    settings[k] = json.loads(v)
                except Exception:
                    settings[k] = v
            elif k == "monthly_budget":
                try:
                    settings[k] = float(v)
                except Exception:
                    settings[k] = 5.00
            elif k in ("prompt_caching_enabled", "prompt_optimizer_enabled"):
                settings[k] = (v.lower() == "true")
            else:
                settings[k] = v
        if "routing_rules" not in settings or not isinstance(settings["routing_rules"], dict):
            settings["routing_rules"] = Config.DEFAULT_ROUTING_RULES
        if "prompt_optimizer_enabled" not in settings:
            settings["prompt_optimizer_enabled"] = True
        return settings
    finally:
        conn.close()


def get_routing_rules() -> Dict[str, List[str]]:
    """Return configured task-to-provider routing chains."""
    raw = get_setting("routing_rules")
    if not raw:
        return dict(Config.DEFAULT_ROUTING_RULES)
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            merged = dict(Config.DEFAULT_ROUTING_RULES)
            merged.update(parsed)
            return merged
    except Exception:
        pass
    return dict(Config.DEFAULT_ROUTING_RULES)


def get_model_pricing_dict() -> Dict[str, Dict[str, float]]:
    raw = get_setting("model_pricing")
    if not raw:
        return {m["id"]: m for m in Config.DEFAULT_MODELS}
    try:
        models = json.loads(raw)
        return {m["id"]: m for m in models}
    except Exception:
        return {m["id"]: m for m in Config.DEFAULT_MODELS}


def get_fallback_chain() -> List[str]:
    raw = get_setting("fallback_chain")
    if not raw:
        return [m["id"] for m in Config.DEFAULT_MODELS]
    try:
        return json.loads(raw)
    except Exception:
        return [m["id"] for m in Config.DEFAULT_MODELS]


def get_active_gateway_key() -> str:
    """Return active encrypted-or-env virtual key shared between Web UI and Custom Gateway."""
    stored = get_setting("gateway_api_key", "")
    if stored:
        dec = decrypt_secret(stored, aad="setting:gateway_api_key")
        if dec:
            return dec
    return Config.GATEWAY_API_KEY


def rotate_gateway_key() -> str:
    """Generate and persist a new sk-gw-... virtual gateway key encrypted at rest."""
    new_key = "sk-gw-" + secrets.token_urlsafe(24)
    set_setting("gateway_api_key", encrypt_secret(new_key, aad="setting:gateway_api_key"))
    return new_key


def get_session_epoch() -> int:
    """Return monotonic server-side session epoch for active-session revocation."""
    try:
        return int(get_setting("session_epoch", "1") or "1")
    except Exception:
        return 1


def bump_session_epoch() -> int:
    """Increment session epoch to immediately invalidate all prior signed cookies."""
    new_ep = get_session_epoch() + 1
    set_setting("session_epoch", str(new_ep))
    return new_ep


def _user_epoch_key(user_email: str) -> str:
    clean = (user_email or "").strip().lower()
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:24]
    return f"user_epoch:{digest}"


def get_user_session_epoch(user_email: str) -> int:
    """Return per-user monotonic session epoch for single-user multi-device revocation."""
    if not user_email:
        return 1
    try:
        return int(get_setting(_user_epoch_key(user_email), "1") or "1")
    except Exception:
        return 1


def bump_user_session_epoch(user_email: str) -> int:
    """Increment per-user session epoch without revoking other tenants' cookies."""
    new_ep = get_user_session_epoch(user_email) + 1
    set_setting(_user_epoch_key(user_email), str(new_ep))
    return new_ep


_scrypt_sem = threading.Semaphore(2)


def _derive_scrypt(raw: bytes, salt: bytes, n: int) -> bytes:
    if not _scrypt_sem.acquire(timeout=2.0):
        raise TimeoutError("Key derivation queue busy; retry shortly.")
    try:
        return hashlib.scrypt(raw, salt=salt, n=n, r=8, p=1, maxmem=256 * 1024 * 1024, dklen=32)
    finally:
        _scrypt_sem.release()


def set_app_pin(pin: str) -> None:
    """Store concurrency-bounded OWASP scrypt (n=131072) digest of LAN access passphrase and rotate session epoch."""
    clean = (pin or "").strip()
    if not clean:
        set_setting("app_access_pin_hash", "")
        bump_session_epoch()
        return
    salt = secrets.token_bytes(16)
    dk = _derive_scrypt(clean.encode("utf-8"), salt, n=131072)
    set_setting("app_access_pin_hash", f"scrypt2${salt.hex()}${dk.hex()}")
    bump_session_epoch()


def has_app_pin() -> bool:
    """Return True when LAN access PIN protection is enabled."""
    return bool((get_setting("app_access_pin_hash", "") or "").strip())


def verify_app_pin(pin: str) -> bool:
    """Verify passphrase against scrypt2 (n=131072), auto-upgrading legacy hashes on match."""
    stored = (get_setting("app_access_pin_hash", "") or "").strip()
    if not stored:
        return True
    raw = (pin or "").strip().encode("utf-8")
    if stored.startswith("scrypt2$") or stored.startswith("scrypt$"):
        parts = stored.split("$")
        if len(parts) != 3:
            return False
        try:
            salt = bytes.fromhex(parts[1])
            expected = bytes.fromhex(parts[2])
        except ValueError:
            return False
        n_cost = 131072 if parts[0] == "scrypt2" else 16384
        try:
            cand = _derive_scrypt(raw, salt, n=n_cost)
        except TimeoutError:
            return False
        ok = hmac.compare_digest(cand, expected)
        if ok and parts[0] == "scrypt":
            set_app_pin((pin or "").strip())
        return ok
    if ":" not in stored:
        return False
    salt_str, expected_hex = stored.split(":", 1)
    candidate = hashlib.pbkdf2_hmac("sha256", raw, salt_str.encode("utf-8"), 120_000).hex()
    ok = hmac.compare_digest(candidate, expected_hex)
    if ok:
        set_app_pin((pin or "").strip())
    return ok


# ==========================================
# Local Email & Password User Accounts
# ==========================================

_DUMMY_SCRYPT_SALT = b"poly-dummy-salt!"
_COMMON_PASSWORDS = {
    "password123", "qwertyuiop", "admin12345", "polyworkspace",
    "1234567890", "0987654321", "letmein1234", "welcome123",
}


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Enforce strong password rules (10-256 chars, 4+ distinct, non-sequential/common)."""
    raw = str(password or "")
    if len(raw) > 256:
        return False, "Password must not exceed 256 characters."
    lower = raw.strip().lower()
    weak_seq = (
        "01234567890123456789" in lower
        or (len(lower) >= 6 and lower in "98765432109876543210")
        or (len(lower) >= 6 and lower in "abcdefghijklmnopqrstuvwxyz")
    )
    if len(raw) < 10 or len(set(raw)) < 4 or weak_seq or lower in _COMMON_PASSWORDS:
        return False, "Password must be at least 10 characters with 4+ distinct characters and not sequential/common."
    return True, ""


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _derive_scrypt(password.encode("utf-8"), salt, n=16384)
    return f"scrypt${salt.hex()}${digest.hex()}"


def _verify_password_hash(password: str, stored_hash: str) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
        cand = _derive_scrypt(password.encode("utf-8"), salt, n=16384)
        return hmac.compare_digest(cand, expected)
    except Exception:
        return False


def get_local_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, email, name, role, is_active, created_at, last_login_at FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_local_user(email: str, password: str, name: str = "", role: str = "user") -> Dict[str, Any]:
    """Create a salted scrypt local account; raises ValueError on invalid input or conflict."""
    clean_email = (email or "").strip().lower()
    if not clean_email or "@" not in clean_email or len(clean_email) > 254:
        raise ValueError("Please enter a valid email address.")
    ok_pw, pw_err = validate_password_strength(password)
    if not ok_pw:
        raise ValueError(pw_err)
    clean_name = (name or "").strip()[:80] or clean_email.split("@", 1)[0]
    pw_hash = _hash_password(password)
    uid = str(uuid.uuid4())
    final_role = "admin" if Config.is_admin_email(clean_email) else (role if role in ("user", "admin") else "user")
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO users (id, email, name, password_hash, role, auth_provider, email_verified, is_active, created_at, updated_at, last_login_at)
                   VALUES (?, ?, ?, ?, ?, 'local', 0, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (uid, clean_email, clean_name, pw_hash, final_role),
            )
    except (sqlite3.IntegrityError, PG_INTEGRITY_ERROR) as exc:
        raise ValueError("Unable to create account with that email address.") from exc
    finally:
        conn.close()
    return {"id": uid, "email": clean_email, "name": clean_name, "role": final_role}


def verify_local_user(email: str, password: str) -> Optional[Dict[str, Any]]:
    """Verify email + password with bounded scrypt work on missing/OAuth-only accounts."""
    clean_email = (email or "").strip().lower()
    raw_pw = str(password or "")
    if len(raw_pw) > 256:
        return None
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, email, name, password_hash, role, auth_provider, is_active FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if not row or not row["password_hash"]:
            try:
                _derive_scrypt(raw_pw.encode("utf-8"), _DUMMY_SCRYPT_SALT, n=16384)
            except Exception:
                pass
            return None
        if not row["is_active"] or not _verify_password_hash(raw_pw, row["password_hash"]):
            return None
        with conn:
            conn.execute("UPDATE users SET last_login_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (row["id"],))
        return {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"]}
    finally:
        conn.close()


def upsert_user_account(
    email: str,
    name: str = "",
    picture: str = "",
    auth_provider: str = "google",
    email_verified: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Create or update a user record on OAuth / workspace login.
    Returns None if the existing user account has been deactivated by an admin.
    """
    clean_email = (email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        return None
    clean_name = (name or "").strip()[:80] or clean_email.split("@", 1)[0]
    clean_pic = (picture or "").strip()[:512]
    clean_prov = (auth_provider or "google").strip().lower()[:32]
    is_admin = Config.is_admin_email(clean_email)

    conn = get_db_connection()
    try:
        existing = conn.execute(
            "SELECT id, email, name, role, auth_provider, is_active FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if existing:
            if not existing["is_active"]:
                return None
            next_role = "admin" if is_admin else (existing["role"] or "user")
            with conn:
                conn.execute(
                    """UPDATE users
                       SET name = ?, picture = COALESCE(NULLIF(?, ''), picture),
                           email_verified = CASE WHEN ? = 1 THEN 1 ELSE email_verified END,
                           role = ?, auth_provider = CASE WHEN COALESCE(auth_provider, '') IN ('', 'dev') THEN ? ELSE auth_provider END,
                           last_login_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                       WHERE id = ?""",
                    (clean_name, clean_pic, 1 if email_verified else 0, next_role, clean_prov, existing["id"]),
                )
            return {"id": existing["id"], "email": clean_email, "name": clean_name, "role": next_role, "auth_provider": existing["auth_provider"] or clean_prov}

        uid = str(uuid.uuid4())
        role = "admin" if is_admin else "user"
        with conn:
            conn.execute(
                """INSERT INTO users (id, email, name, password_hash, role, auth_provider, picture, email_verified, is_active, created_at, updated_at, last_login_at)
                   VALUES (?, ?, ?, '', ?, ?, ?, ?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (uid, clean_email, clean_name, role, clean_prov, clean_pic, 1 if email_verified else 0),
            )
        return {"id": uid, "email": clean_email, "name": clean_name, "role": role, "auth_provider": clean_prov}
    finally:
        conn.close()


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Fetch public user profile/status from users table (never returns password_hash)."""
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None
    conn = get_db_connection()
    try:
        row = conn.execute(
            """SELECT id, email, name, role, auth_provider, picture, email_verified, is_active,
                      (CASE WHEN COALESCE(password_hash, '') <> '' THEN 1 ELSE 0 END) AS has_password,
                      created_at, updated_at, last_login_at
               FROM users WHERE email = ?""",
            (clean_email,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_users(limit: int = 200) -> List[Dict[str, Any]]:
    """Return registered users and per-user resource counts for Admin User Directory."""
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """SELECT u.id, u.email, u.name, u.role, u.auth_provider, u.email_verified, u.is_active,
                      u.created_at, u.last_login_at,
                      (SELECT COUNT(*) FROM conversations c WHERE LOWER(c.user_email) = LOWER(u.email)) AS conversation_count,
                      (SELECT COUNT(*) FROM claude_accounts a WHERE LOWER(a.owner_email) = LOWER(u.email)) AS account_count
               FROM users u
               ORDER BY COALESCE(u.last_login_at, u.created_at) DESC
               LIMIT ?""",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def count_users() -> int:
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
        return int(row["c"]) if row else 0
    finally:
        conn.close()


def set_user_active(user_id: str, is_active: bool, acting_email: str = "") -> Tuple[bool, Optional[str]]:
    """Enable or suspend a user in the database and immediately revoke active cookies if suspended."""
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT id, email, role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."
        target_email = (row["email"] or "").strip().lower()
        if not is_active and acting_email and target_email == acting_email.strip().lower():
            return False, "Cannot deactivate your own signed-in administrator account."
        with conn:
            conn.execute(
                "UPDATE users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (1 if is_active else 0, user_id),
            )
    finally:
        conn.close()
    if not is_active:
        bump_user_session_epoch(target_email)
    return True, None


def change_user_password(email: str, current_password: str, new_password: str) -> Tuple[bool, str]:
    """Update or set a local password for a signed-in user and revoke older sessions."""
    clean_email = (email or "").strip().lower()
    ok_pw, pw_err = validate_password_strength(new_password)
    if not ok_pw:
        return False, pw_err
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT id, email, password_hash FROM users WHERE email = ?", (clean_email,)).fetchone()
        if not row:
            return False, "User record not found in database."
        if row["password_hash"] and not _verify_password_hash(str(current_password or ""), row["password_hash"]):
            return False, "Current password is incorrect."
        new_hash = _hash_password(new_password)
        with conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (new_hash, row["id"]),
            )
    finally:
        conn.close()
    bump_user_session_epoch(clean_email)
    return True, "Password updated. Other sessions have been signed out."


def admin_reset_user_password(user_id: str, new_password: str) -> Tuple[bool, str]:
    """Admin-initiated password reset with session epoch invalidation."""
    ok_pw, pw_err = validate_password_strength(new_password)
    if not ok_pw:
        return False, pw_err
    new_hash = _hash_password(new_password)
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, "User not found."
        target_email = (row["email"] or "").strip().lower()
        with conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (new_hash, user_id),
            )
    finally:
        conn.close()
    bump_user_session_epoch(target_email)
    return True, f"Password updated for {target_email}."


# ==========================================
# Conversation Operations
# ==========================================

def get_web_conv_uuid(conversation_id: str, account_id: str) -> Optional[str]:
    """Retrieve mapped claude.ai conversation UUID for an account if one exists."""
    uuid_val, _ = get_web_conv_state(conversation_id, account_id)
    return uuid_val


def get_web_conv_state(conversation_id: str, account_id: str) -> Tuple[Optional[str], str]:
    """Retrieve (web_conv_uuid, last_synced_msg_id) for cross-agent memory continuity."""
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT web_conv_uuid, last_synced_msg_id FROM account_web_conversations WHERE conversation_id = ? AND account_id = ?",
            (conversation_id, account_id)
        ).fetchone()
        if not row:
            return None, ""
        return str(row["web_conv_uuid"]), str(row["last_synced_msg_id"] or "")
    finally:
        conn.close()


def save_web_conv_uuid(conversation_id: str, account_id: str, web_conv_uuid: str, last_synced_msg_id: str = "") -> None:
    """Store mapped claude.ai conversation UUID and sync cursor for an account."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO account_web_conversations (conversation_id, account_id, web_conv_uuid, last_synced_msg_id, created_at)
                   VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                   ON CONFLICT(conversation_id, account_id) DO UPDATE SET
                     web_conv_uuid = excluded.web_conv_uuid,
                     last_synced_msg_id = excluded.last_synced_msg_id,
                     created_at = CURRENT_TIMESTAMP""",
                (conversation_id, account_id, web_conv_uuid, last_synced_msg_id)
            )
    finally:
        conn.close()


def update_web_conv_sync(conversation_id: str, account_id: str, last_synced_msg_id: str) -> None:
    """Update the last message ID already known to this claude.ai web conversation."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                "UPDATE account_web_conversations SET last_synced_msg_id = ? WHERE conversation_id = ? AND account_id = ?",
                (last_synced_msg_id, conversation_id, account_id)
            )
    finally:
        conn.close()


def clear_web_conv_state(conversation_id: str, account_id: Optional[str] = None) -> None:
    """
    Reset cached claude.ai thread mappings.
    - When account_id is None: clears all mappings for conversation_id (Edit/Regenerate rewind).
    - When account_id is given: clears only that account's stale/404 thread mapping.
    """
    if not conversation_id:
        return
    conn = get_db_connection()
    try:
        with conn:
            if account_id:
                conn.execute(
                    "DELETE FROM account_web_conversations WHERE conversation_id = ? AND account_id = ?",
                    (conversation_id, account_id),
                )
            else:
                conn.execute("DELETE FROM account_web_conversations WHERE conversation_id = ?", (conversation_id,))
    finally:
        conn.close()


def create_conversation(
    user_email: str,
    title: str = "New Chat",
    system_prompt: str = "",
    model: str = "auto",
    effort: str = "medium",
    optimize_prompt: bool = True,
    project_id: str = "",
) -> str:
    conv_id = str(uuid.uuid4())
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO conversations (id, user_email, title, system_prompt, selected_model, effort, optimize_prompt, project_id, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (conv_id, user_email, title, system_prompt, model, effort, 1 if optimize_prompt else 0, project_id or "")
            )
        return conv_id
    finally:
        conn.close()


def get_conversation(conv_id: str, user_email: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        if user_email:
            row = conn.execute("SELECT * FROM conversations WHERE id = ? AND user_email = ?", (conv_id, user_email)).fetchone()
        else:
            row = conn.execute("SELECT * FROM conversations WHERE id = ?", (conv_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_conversations(user_email: str, query: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        if query and query.strip():
            search_param = f"%{query.strip()}%"
            rows = conn.execute(
                """SELECT DISTINCT c.* FROM conversations c
                   LEFT JOIN messages m ON c.id = m.conversation_id
                   WHERE c.user_email = ? AND (c.title LIKE ? OR m.content LIKE ?)
                   ORDER BY c.updated_at DESC""",
                (user_email, search_param, search_param)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM conversations WHERE user_email = ? ORDER BY updated_at DESC", (user_email,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def update_conversation(
    conv_id: str,
    title: Optional[str] = None,
    system_prompt: Optional[str] = None,
    selected_model: Optional[str] = None,
    effort: Optional[str] = None,
    optimize_prompt: Optional[bool] = None,
    project_id: Optional[str] = None,
) -> bool:
    conn = get_db_connection()
    try:
        fields, values = [], []
        if title is not None:
            fields.append("title = ?"); values.append(title)
        if system_prompt is not None:
            fields.append("system_prompt = ?"); values.append(system_prompt)
        if selected_model is not None:
            fields.append("selected_model = ?"); values.append(selected_model)
        if effort is not None:
            fields.append("effort = ?"); values.append(effort)
        if optimize_prompt is not None:
            fields.append("optimize_prompt = ?"); values.append(1 if optimize_prompt else 0)
        if project_id is not None:
            fields.append("project_id = ?"); values.append(project_id)
        
        if not fields:
            return False

        fields.append("updated_at = CURRENT_TIMESTAMP")
        values.append(conv_id)

        sql = f"UPDATE conversations SET {', '.join(fields)} WHERE id = ?"
        with conn:
            cur = conn.execute(sql, tuple(values))
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_conversation(conv_id: str, user_email: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("DELETE FROM conversations WHERE id = ? AND user_email = ?", (conv_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


# ==========================================
# Message Operations
# ==========================================

def add_message(
    conversation_id: str,
    role: str,
    content: str,
    model_used: Optional[str] = None,
    account_id: str = "",
    account_name: str = "",
    fallback_occurred: bool = False,
    fallback_details: str = "",
    attachments: Optional[List[Dict[str, Any]]] = None,
    custom_id: Optional[str] = None,
    provider_used: str = "claude",
    route_reason: str = "",
    optimized_prompt: str = "",
    compare_group_id: str = ""
) -> str:
    msg_id = custom_id or str(uuid.uuid4())
    att_json = json.dumps(attachments or [])
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO messages (id, conversation_id, role, content, model_used, account_id, account_name, fallback_occurred, fallback_details, attachments, provider_used, route_reason, optimized_prompt, compare_group_id, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (msg_id, conversation_id, role, content, model_used, account_id, account_name, 1 if fallback_occurred else 0, fallback_details, att_json, provider_used, route_reason, optimized_prompt, compare_group_id)
            )
            conn.execute("UPDATE conversations SET updated_at = CURRENT_TIMESTAMP WHERE id = ?", (conversation_id,))
        return msg_id
    finally:
        conn.close()


def delete_message_by_id(conversation_id: str, message_id: str) -> bool:
    """Delete a single message (used when discarding the unchosen side of Compare Mode)."""
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("DELETE FROM messages WHERE id = ? AND conversation_id = ?", (message_id, conversation_id))
            return cur.rowcount > 0
    finally:
        conn.close()


def clear_compare_group(conversation_id: str, message_id: str) -> bool:
    """Clear compare_group_id on the chosen winning response."""
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute(
                "UPDATE messages SET compare_group_id = '' WHERE id = ? AND conversation_id = ?",
                (message_id, conversation_id),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def get_messages(conversation_id: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        order_clause = "ORDER BY created_at ASC, id ASC" if is_postgres() else "ORDER BY created_at ASC, rowid ASC"
        rows = conn.execute(
            f"SELECT * FROM messages WHERE conversation_id = ? {order_clause}",
            (conversation_id,),
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            try:
                d["attachments"] = json.loads(d.get("attachments") or "[]")
            except Exception:
                d["attachments"] = []
            result.append(d)
        return result
    finally:
        conn.close()


def delete_message_and_following(conversation_id: str, message_id: str) -> bool:
    ordered_msgs = get_messages(conversation_id)
    target_idx = next((i for i, m in enumerate(ordered_msgs) if m.get("id") == message_id), None)
    if target_idx is None:
        return False
    ids_to_delete = [m["id"] for m in ordered_msgs[target_idx:] if m.get("id")]
    if not ids_to_delete:
        return False
    conn = get_db_connection()
    try:
        placeholders = ", ".join(["?"] * len(ids_to_delete))
        with conn:
            conn.execute(
                f"DELETE FROM messages WHERE conversation_id = ? AND id IN ({placeholders})",
                tuple([conversation_id] + ids_to_delete),
            )
        return True
    finally:
        conn.close()


# ==========================================
# Token Usage & Budget Control
# ==========================================

def calculate_token_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0
) -> float:
    pricing_map = get_model_pricing_dict()
    model_pricing = pricing_map.get(model) or Config.DEFAULT_MODELS[0]

    c_in = (input_tokens / 1_000_000.0) * float(model_pricing.get("cost_per_m_input", 0.80))
    c_out = (output_tokens / 1_000_000.0) * float(model_pricing.get("cost_per_m_output", 4.00))
    c_cache_write = (cache_creation_tokens / 1_000_000.0) * float(model_pricing.get("cost_per_m_cache_write", 1.00))
    c_cache_read = (cache_read_tokens / 1_000_000.0) * float(model_pricing.get("cost_per_m_cache_read", 0.08))

    return round(c_in + c_out + c_cache_write + c_cache_read, 6)


def log_token_usage(
    conversation_id: Optional[str],
    message_id: Optional[str],
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0,
    account_id: str = "default",
    account_name: str = "Primary",
    provider: str = "claude",
    source: str = "web",
    client_label: str = ""
) -> float:
    cost = calculate_token_cost(model, input_tokens, output_tokens, cache_creation_tokens, cache_read_tokens)
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO token_usage 
                   (conversation_id, message_id, account_id, account_name, provider, source, client_label, model, input_tokens, output_tokens, cache_creation_input_tokens, cache_read_input_tokens, estimated_cost, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (conversation_id, message_id, account_id, account_name, provider, source, client_label, model, input_tokens, output_tokens, cache_creation_tokens, cache_read_tokens, cost)
            )
        return cost
    finally:
        conn.close()


def log_gateway_request(
    endpoint: str,
    client_label: str,
    requested_model: str,
    provider_used: str,
    account_name: str,
    status_code: int,
    latency_ms: int,
    input_tokens: int = 0,
    output_tokens: int = 0,
    estimated_cost: float = 0.0,
    has_tools: bool = False,
) -> str:
    """Record a Custom Gateway API request for Settings/Dashboard observability."""
    req_id = str(uuid.uuid4())
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO gateway_requests
                   (id, endpoint, client_label, requested_model, provider_used, account_name, status_code, latency_ms, input_tokens, output_tokens, estimated_cost, has_tools, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (
                    req_id,
                    endpoint,
                    client_label or "sdk",
                    requested_model or "",
                    provider_used or "",
                    account_name or "",
                    int(status_code),
                    int(latency_ms),
                    int(input_tokens),
                    int(output_tokens),
                    float(estimated_cost),
                    1 if has_tools else 0,
                ),
            )
        return req_id
    finally:
        conn.close()


def get_recent_gateway_requests(limit: int = 25) -> List[Dict[str, Any]]:
    """Return latest Custom Gateway telemetry entries sorted newest first."""
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM gateway_requests ORDER BY created_at DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_current_month_spend(account_id: Optional[str] = None) -> float:
    conn = get_db_connection()
    try:
        month_clause = _sql_now_month_match("created_at")
        if account_id:
            row = conn.execute(
                f"""SELECT COALESCE(SUM(estimated_cost), 0.0) as total_spend
                   FROM token_usage
                   WHERE account_id = ? AND {month_clause}""",
                (account_id,)
            ).fetchone()
        else:
            row = conn.execute(
                f"""SELECT COALESCE(SUM(estimated_cost), 0.0) as total_spend
                   FROM token_usage
                   WHERE {month_clause}"""
            ).fetchone()
        return float(row["total_spend"]) if row else 0.0
    finally:
        conn.close()


def check_budget_status(account_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Evaluates current month spend against budget.
    If account_id is None, checks pooled status across all active accounts.
    """
    accounts = list_accounts()

    if account_id:
        # Check specific account
        target_acc = next((a for a in accounts if a["id"] == account_id), None)
        if target_acc:
            current_spend = target_acc["current_spend"]
            monthly_budget = target_acc["monthly_budget"]
            account_name = target_acc["name"]
        else:
            current_spend = get_current_month_spend()
            monthly_budget = float(get_setting("monthly_budget", Config.DEFAULT_MONTHLY_BUDGET))
            account_name = "Default"
    else:
        # Pooled accounts total
        if accounts:
            current_spend = sum(a["current_spend"] for a in accounts if a["is_active"])
            monthly_budget = sum(a["monthly_budget"] for a in accounts if a["is_active"])
            account_name = f"Pool ({len([a for a in accounts if a['is_active']])} Accounts)"
        else:
            current_spend = get_current_month_spend()
            monthly_budget = float(get_setting("monthly_budget", Config.DEFAULT_MONTHLY_BUDGET))
            account_name = "Default"

    if monthly_budget <= 0:
        monthly_budget = 5.00

    spend_pct = (current_spend / monthly_budget) if monthly_budget > 0 else 0.0

    pricing_map = get_model_pricing_dict()
    cheapest_model = "claude-3-haiku-20240307"
    lowest_cost = float("inf")
    for mid, info in pricing_map.items():
        avg_cost = (float(info.get("cost_per_m_input", 1.0)) + float(info.get("cost_per_m_output", 5.0))) / 2.0
        if avg_cost < lowest_cost:
            lowest_cost = avg_cost
            cheapest_model = mid

    status = "normal"
    msg = ""

    return {
        "current_spend": round(current_spend, 4),
        "monthly_budget": round(monthly_budget, 2),
        "spend_percentage": round(spend_pct * 100, 1),
        "status": status,
        "message": msg,
        "account_name": account_name,
        "cheapest_model": cheapest_model
    }


def summarize_window_5h(accounts: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Aggregate 5-hour rolling token usage and next refresh timer across accounts."""
    accs = accounts if accounts is not None else list_accounts()
    win_5h_tokens = sum(int(a.get("window_total_tokens") or 0) for a in accs)
    win_5h_input = sum(int(a.get("window_input_tokens") or 0) for a in accs)
    win_5h_output = sum(int(a.get("window_output_tokens") or 0) for a in accs)
    win_5h_requests = sum(int(a.get("window_requests") or 0) for a in accs)
    active_timers = [a for a in accs if (a.get("window_refresh_secs") or 0) > 0]
    next_refresh_acc = min(active_timers, key=lambda x: x["window_refresh_secs"], default=None)
    return {
        "total_tokens": win_5h_tokens,
        "input_tokens": win_5h_input,
        "output_tokens": win_5h_output,
        "requests": win_5h_requests,
        "refresh_text": next_refresh_acc["window_refresh_text"] if next_refresh_acc else "Ready",
        "refresh_secs": next_refresh_acc["window_refresh_secs"] if next_refresh_acc else 0,
        "reset_epoch": next_refresh_acc["window_reset_epoch"] if next_refresh_acc else 0,
        "elapsed_pct": next_refresh_acc["window_elapsed_pct"] if next_refresh_acc else 0.0,
    }


def get_dashboard_stats(user_email: Optional[str] = None) -> Dict[str, Any]:
    conn = get_db_connection()
    try:
        user_filter_clause = (
            "conversation_id IN (SELECT id FROM conversations WHERE user_email = ?)"
            if user_email
            else "1=1"
        )
        u_params: Tuple[Any, ...] = (user_email,) if user_email else ()

        totals = conn.execute(
            f"""SELECT 
                 COALESCE(SUM(input_tokens), 0) as total_input,
                 COALESCE(SUM(output_tokens), 0) as total_output,
                 COALESCE(SUM(cache_creation_input_tokens), 0) as total_cache_write,
                 COALESCE(SUM(cache_read_input_tokens), 0) as total_cache_read,
                 COALESCE(SUM(estimated_cost), 0.0) as total_cost,
                 COUNT(*) as total_requests
               FROM token_usage
               WHERE {user_filter_clause}""",
            u_params,
        ).fetchone()

        day_expr = "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')" if is_postgres() else "strftime('%Y-%m-%d', created_at)"
        days_cutoff = "(NOW() - INTERVAL '30 days')" if is_postgres() else "date('now', '-30 days')"
        daily_rows = conn.execute(
            f"""SELECT 
                 {day_expr} as day,
                 SUM(input_tokens) as input_tokens,
                 SUM(output_tokens) as output_tokens,
                 SUM(cache_creation_input_tokens) as cache_creation_tokens,
                 SUM(cache_read_input_tokens) as cache_read_tokens,
                 SUM(estimated_cost) as cost
               FROM token_usage
               WHERE created_at >= {days_cutoff} AND {user_filter_clause}
               GROUP BY {day_expr}
               ORDER BY day ASC""",
            u_params,
        ).fetchall()

        model_rows = conn.execute(
            f"""SELECT 
                 model,
                 COUNT(*) as requests,
                 SUM(input_tokens) as input_tokens,
                 SUM(output_tokens) as output_tokens,
                 SUM(cache_read_input_tokens) as cache_read_tokens,
                 SUM(estimated_cost) as cost
               FROM token_usage
               WHERE {user_filter_clause}
               GROUP BY model
               ORDER BY cost DESC""",
            u_params,
        ).fetchall()

        # Account breakdown (suppressed for non-admin public users)
        account_rows = (
            []
            if user_email
            else conn.execute(
                """SELECT 
                     account_id,
                     MAX(account_name) as account_name,
                     COUNT(*) as requests,
                     SUM(input_tokens) as input_tokens,
                     SUM(output_tokens) as output_tokens,
                     SUM(cache_read_input_tokens) as cache_read_tokens,
                     SUM(estimated_cost) as cost
                   FROM token_usage
                   GROUP BY account_id
                   ORDER BY cost DESC"""
            ).fetchall()
        )

        # Provider breakdown
        provider_rows = conn.execute(
            f"""SELECT 
                 COALESCE(NULLIF(provider, ''), 'claude') as provider,
                 COUNT(*) as requests,
                 SUM(input_tokens) as input_tokens,
                 SUM(output_tokens) as output_tokens,
                 SUM(estimated_cost) as cost
               FROM token_usage
               WHERE {user_filter_clause}
               GROUP BY COALESCE(NULLIF(provider, ''), 'claude')
               ORDER BY requests DESC""",
            u_params,
        ).fetchall()

        # Source breakdown (Web UI vs Custom Gateway)
        source_rows = conn.execute(
            f"""SELECT 
                 COALESCE(NULLIF(source, ''), 'web') as source,
                 COUNT(*) as requests,
                 SUM(input_tokens) as input_tokens,
                 SUM(output_tokens) as output_tokens,
                 SUM(estimated_cost) as cost
               FROM token_usage
               WHERE {user_filter_clause}
               GROUP BY COALESCE(NULLIF(source, ''), 'web')
               ORDER BY requests DESC""",
            u_params,
        ).fetchall()

        claude_calls_saved = sum(
            int(r["requests"] or 0) for r in provider_rows if (r["provider"] or "claude") != "claude"
        )

        budget_info = check_budget_status()
        account_list = (
            list_accounts(owner_email=user_email, include_shared=False)
            if user_email
            else list_accounts()
        )
        safe_accounts = [
            {k: v for k, v in a.items() if k not in ("api_key", "cf_cookies")}
            for a in account_list
        ]
        window_5h = summarize_window_5h(safe_accounts)
        recent_gateway = [] if user_email else get_recent_gateway_requests(limit=25)

        return {
            "totals": dict(totals) if totals else {},
            "daily": [dict(r) for r in daily_rows],
            "by_model": [dict(r) for r in model_rows],
            "by_account": [dict(r) for r in account_rows],
            "by_provider": [dict(r) for r in provider_rows],
            "by_source": [dict(r) for r in source_rows],
            "recent_gateway_requests": recent_gateway,
            "claude_calls_saved": claude_calls_saved,
            "accounts": safe_accounts,
            "window_5h": window_5h,
            "budget": budget_info
        }
    finally:
        conn.close()


def backup_database(backup_dir: Optional[str] = None) -> str:
    """
    Performs an online, consistent live SQLite backup without locking queries.
    Returns the absolute path to the generated backup file.
    """
    if is_postgres():
        raise RuntimeError("Live file snapshots apply to local SQLite only; managed Postgres handles point-in-time backups automatically (use Export Workspace for JSON bundles).")
    import os
    from datetime import datetime, timezone
    from pathlib import Path

    if not backup_dir:
        backup_dir = str(Path(Config.DATABASE_PATH).parent / "backups")
    os.makedirs(backup_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    raw_path = Path(backup_dir) / f"claude_chat_backup_{timestamp}.db"
    enc_path = Path(backup_dir) / f"poly_backup_{timestamp}.db.enc"

    src = get_db_connection()
    dst = sqlite3.connect(str(raw_path))
    try:
        with dst:
            src.backup(dst, pages=100)
        dst.close()
        dst = None
        blob = encrypt_backup_bytes(raw_path.read_bytes(), aad=enc_path.name)
        enc_path.write_bytes(blob)
        restrict_file_permissions(enc_path)
        return str(enc_path)
    finally:
        if dst is not None:
            dst.close()
        src.close()
        if raw_path.exists():
            try:
                raw_path.unlink()
            except Exception:
                pass


def optimize_database() -> Dict[str, Any]:
    """
    Runs database maintenance: SQLite WAL checkpoint/optimize or Postgres ANALYZE.
    """
    conn = get_db_connection()
    try:
        if is_postgres():
            with conn:
                conn.execute("ANALYZE;")
            return {"status": "optimized", "backend": "postgres"}
        with conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            conn.execute("PRAGMA optimize;")
        return {"status": "optimized", "wal": "truncated"}
    finally:
        conn.close()



# ==========================================
# Projects Operations
# ==========================================

def list_projects(user_email: str) -> List[Dict[str, Any]]:
    """Return user's projects along with conversation & knowledge document counts."""
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """SELECT p.*,
                 (SELECT COUNT(*) FROM conversations c WHERE c.project_id = p.id AND c.user_email = p.user_email) AS chat_count,
                 (SELECT COUNT(*) FROM knowledge_docs k WHERE k.project_id = p.id AND k.user_email = p.user_email) AS doc_count
               FROM projects p
               WHERE p.user_email = ?
               ORDER BY p.updated_at DESC""",
            (user_email,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_project(project_id: str, user_email: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if not project_id:
        return None
    conn = get_db_connection()
    try:
        if user_email:
            row = conn.execute("SELECT * FROM projects WHERE id = ? AND user_email = ?", (project_id, user_email)).fetchone()
        else:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_project(user_email: str, name: str, description: str = "", system_prompt: str = "") -> str:
    pid = str(uuid.uuid4())
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO projects (id, user_email, name, description, system_prompt, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (pid, user_email, name.strip(), description.strip(), system_prompt.strip()),
            )
        return pid
    finally:
        conn.close()


def update_project(project_id: str, user_email: str, name: Optional[str] = None, description: Optional[str] = None, system_prompt: Optional[str] = None) -> bool:
    conn = get_db_connection()
    try:
        fields, vals = [], []
        if name is not None:
            fields.append("name = ?"); vals.append(name.strip())
        if description is not None:
            fields.append("description = ?"); vals.append(description.strip())
        if system_prompt is not None:
            fields.append("system_prompt = ?"); vals.append(system_prompt.strip())
        if not fields:
            return False
        fields.append("updated_at = CURRENT_TIMESTAMP")
        vals.extend([project_id, user_email])
        with conn:
            cur = conn.execute(f"UPDATE projects SET {', '.join(fields)} WHERE id = ? AND user_email = ?", tuple(vals))
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_project(project_id: str, user_email: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            conn.execute("UPDATE conversations SET project_id = '' WHERE project_id = ? AND user_email = ?", (project_id, user_email))
            conn.execute("UPDATE knowledge_docs SET project_id = '' WHERE project_id = ? AND user_email = ?", (project_id, user_email))
            cur = conn.execute("DELETE FROM projects WHERE id = ? AND user_email = ?", (project_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


# ==========================================
# Knowledge & Files Indexing Operations
# ==========================================

def _chunk_text(text: str, chunk_size: int = 1200, overlap: int = 150) -> List[str]:
    clean = (text or "").strip()
    if not clean:
        return []
    chunks = []
    pos = 0
    step = max(200, chunk_size - overlap)
    while pos < len(clean) and len(chunks) < 250:
        piece = clean[pos : pos + chunk_size].strip()
        if piece:
            chunks.append(piece)
        pos += step
    return chunks


def add_knowledge_doc(
    user_email: str,
    title: str,
    filename: str,
    content_text: str,
    media_type: str = "text/plain",
    project_id: str = "",
) -> str:
    doc_id = str(uuid.uuid4())
    chunks = _chunk_text(content_text)
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO knowledge_docs (id, user_email, project_id, title, filename, media_type, char_count, chunk_count, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)""",
                (doc_id, user_email, project_id or "", title.strip(), filename.strip(), media_type, len(content_text), len(chunks)),
            )
            pg_mode = is_postgres()
            for idx, piece in enumerate(chunks):
                chunk_id = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO knowledge_chunks (id, doc_id, project_id, chunk_index, content)
                       VALUES (?, ?, ?, ?, ?)""",
                    (chunk_id, doc_id, project_id or "", idx, piece),
                )
                if not pg_mode:
                    conn.execute(
                        """INSERT INTO knowledge_chunks_fts (chunk_id, doc_id, user_email, project_id, title, content)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (chunk_id, doc_id, user_email, project_id or "", title.strip(), piece),
                    )
        return doc_id
    finally:
        conn.close()


def list_knowledge_docs(user_email: str, project_id: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        if project_id:
            rows = conn.execute(
                """SELECT k.*, COALESCE(p.name, '') AS project_name
                   FROM knowledge_docs k
                   LEFT JOIN projects p ON k.project_id = p.id
                   WHERE k.user_email = ? AND k.project_id = ?
                   ORDER BY k.created_at DESC""",
                (user_email, project_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT k.*, COALESCE(p.name, '') AS project_name
                   FROM knowledge_docs k
                   LEFT JOIN projects p ON k.project_id = p.id
                   WHERE k.user_email = ?
                   ORDER BY k.created_at DESC""",
                (user_email,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def delete_knowledge_doc(doc_id: str, user_email: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            if not is_postgres():
                conn.execute("DELETE FROM knowledge_chunks_fts WHERE doc_id = ? AND user_email = ?", (doc_id, user_email))
            cur = conn.execute("DELETE FROM knowledge_docs WHERE id = ? AND user_email = ?", (doc_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


def search_knowledge(
    user_email: str,
    query: str,
    project_id: str = "",
    limit: int = 4,
) -> List[Dict[str, Any]]:
    """Retrieve the highest-scoring indexed knowledge chunks via Postgres GIN / SQLite FTS5 BM25 (with token fallback)."""
    import re as _re
    words = [w.lower() for w in _re.findall(r"[A-Za-z0-9_]{2,}", query or "")]
    conn = get_db_connection()
    try:
        # 1. Primary path: Postgres tsvector GIN ranking or SQLite FTS5 BM25 ranking
        if words:
            if is_postgres():
                pg_q = " ".join(words[:12])
                try:
                    if project_id:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      ts_rank(to_tsvector('english', kc.content), plainto_tsquery('english', ?)) AS rank_score
                               FROM knowledge_chunks kc
                               JOIN knowledge_docs kd ON kc.doc_id = kd.id
                               WHERE to_tsvector('english', kc.content) @@ plainto_tsquery('english', ?)
                                 AND kd.user_email = ?
                                 AND (kd.project_id = ? OR kd.project_id = '')
                               ORDER BY (kd.project_id = ?) DESC, rank_score DESC
                               LIMIT ?""",
                            (pg_q, pg_q, user_email, project_id, project_id, limit),
                        ).fetchall()
                    else:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      ts_rank(to_tsvector('english', kc.content), plainto_tsquery('english', ?)) AS rank_score
                               FROM knowledge_chunks kc
                               JOIN knowledge_docs kd ON kc.doc_id = kd.id
                               WHERE to_tsvector('english', kc.content) @@ plainto_tsquery('english', ?)
                                 AND kd.user_email = ?
                               ORDER BY rank_score DESC
                               LIMIT ?""",
                            (pg_q, pg_q, user_email, limit),
                        ).fetchall()
                    if fts_rows:
                        return [{k: r[k] for k in ("content", "chunk_index", "title", "filename", "project_id")} for r in fts_rows]
                except Exception:
                    pass
            else:
                fts_expr = " OR ".join(f'"{w}"*' for w in words[:12])
                try:
                    if project_id:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      bm25(knowledge_chunks_fts) AS rank_score
                               FROM knowledge_chunks_fts
                               JOIN knowledge_chunks kc ON kc.id = knowledge_chunks_fts.chunk_id
                               JOIN knowledge_docs kd ON kd.id = knowledge_chunks_fts.doc_id
                               WHERE knowledge_chunks_fts MATCH ?
                                 AND knowledge_chunks_fts.user_email = ?
                                 AND (knowledge_chunks_fts.project_id = ? OR knowledge_chunks_fts.project_id = '')
                               ORDER BY (knowledge_chunks_fts.project_id = ?) DESC, rank_score ASC
                               LIMIT ?""",
                            (fts_expr, user_email, project_id, project_id, limit),
                        ).fetchall()
                    else:
                        fts_rows = conn.execute(
                            """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id,
                                      bm25(knowledge_chunks_fts) AS rank_score
                               FROM knowledge_chunks_fts
                               JOIN knowledge_chunks kc ON kc.id = knowledge_chunks_fts.chunk_id
                               JOIN knowledge_docs kd ON kd.id = knowledge_chunks_fts.doc_id
                               WHERE knowledge_chunks_fts MATCH ?
                                 AND knowledge_chunks_fts.user_email = ?
                               ORDER BY rank_score ASC
                               LIMIT ?""",
                            (fts_expr, user_email, limit),
                        ).fetchall()
                    if fts_rows:
                        return [{k: r[k] for k in ("content", "chunk_index", "title", "filename", "project_id")} for r in fts_rows]
                except Exception:
                    pass

        # 2. Fallback path: substring/project-priority scan
        if project_id:
            rows = conn.execute(
                """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id
                   FROM knowledge_chunks kc
                   JOIN knowledge_docs kd ON kc.doc_id = kd.id
                   WHERE kd.user_email = ? AND (kd.project_id = ? OR kd.project_id = '')
                   ORDER BY (kd.project_id = ?) DESC, kc.chunk_index ASC
                   LIMIT 200""",
                (user_email, project_id, project_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT kc.content, kc.chunk_index, kd.title, kd.filename, kd.project_id
                   FROM knowledge_chunks kc
                   JOIN knowledge_docs kd ON kc.doc_id = kd.id
                   WHERE kd.user_email = ?
                   ORDER BY kd.created_at DESC, kc.chunk_index ASC
                   LIMIT 160""",
                (user_email,),
            ).fetchall()

        if not rows:
            return []

        scored = []
        for r in rows:
            txt_low = r["content"].lower()
            title_low = r["title"].lower()
            score = sum(2 if w in title_low else 0 for w in words) + sum(txt_low.count(w) for w in words)
            if project_id and r["project_id"] == project_id:
                score += 1
            if score > 0 or (project_id and r["project_id"] == project_id and not words):
                scored.append((score, dict(r)))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in scored[:limit]]
    finally:
        conn.close()


# ==========================================
# Prompt Library
# ==========================================


def list_prompt_templates(user_email: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM prompt_templates WHERE user_email = ? ORDER BY is_system_preset DESC, updated_at DESC",
            (user_email,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def create_prompt_template(user_email: str, name: str, content: str, category: str = "general", description: str = "", is_system_preset: bool = False) -> str:
    tid = str(uuid.uuid4())
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO prompt_templates (id, user_email, name, category, description, content, is_system_preset, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
                (tid, user_email, name.strip(), category.strip().lower() or "general", description.strip(), content.strip(), 1 if is_system_preset else 0),
            )
        return tid
    finally:
        conn.close()


def update_prompt_template(tpl_id: str, user_email: str, name: str, content: str, category: str = "general", description: str = "") -> bool:
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute(
                """UPDATE prompt_templates
                   SET name = ?, content = ?, category = ?, description = ?, updated_at = CURRENT_TIMESTAMP
                   WHERE id = ? AND user_email = ?""",
                (name.strip(), content.strip(), category.strip().lower() or "general", description.strip(), tpl_id, user_email),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_prompt_template(tpl_id: str, user_email: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("DELETE FROM prompt_templates WHERE id = ? AND user_email = ?", (tpl_id, user_email))
            return cur.rowcount > 0
    finally:
        conn.close()


# ==========================================
# Scoped Gateway Client Keys
# ==========================================

def _hash_gateway_key(raw_key: str) -> str:
    """Derive domain-separated HKDF peppered HMAC-SHA256 digest of a scoped gateway client key."""
    from poly.crypto_utils import derive_hkdf_subkey
    pepper = derive_hkdf_subkey("poly-gateway-pepper-v1", 32)
    return hmac.new(pepper, (raw_key or "").encode("utf-8"), hashlib.sha256).hexdigest()


def _legacy_sha256_gateway_key(raw_key: str) -> str:
    return hashlib.sha256((raw_key or "").encode("utf-8")).hexdigest()


def get_or_create_extension_token() -> str:
    """Return persistent high-entropy Chrome extension pairing secret (encrypted in settings)."""
    stored = get_setting("ext_pairing_token", "")
    if stored:
        dec = decrypt_secret(stored, aad="setting:ext_pairing_token")
        if dec and len(dec) >= 24:
            return dec
    new_tok = f"poly-ext-{secrets.token_urlsafe(24)}"
    set_setting("ext_pairing_token", encrypt_secret(new_tok, aad="setting:ext_pairing_token"))
    return new_tok


def rotate_extension_token() -> str:
    """Rotate Chrome extension pairing secret immediately."""
    new_tok = f"poly-ext-{secrets.token_urlsafe(24)}"
    set_setting("ext_pairing_token", encrypt_secret(new_tok, aad="setting:ext_pairing_token"))
    return new_tok


def verify_extension_token(provided: str) -> bool:
    """Verify extension pairing secret (admin or personal user token) using constant-time digest comparison."""
    ok, _ = resolve_extension_token(provided)
    return ok


def get_or_create_user_extension_token(user_email: str) -> str:
    """Return persistent encrypted personal Chrome extension pairing token for a signed-in user."""
    clean_email = (user_email or "").strip().lower()
    if not clean_email:
        raise ValueError("User email is required.")
    skey = f"user_ext_token:{clean_email}"
    aad = f"user_ext:{clean_email}"
    stored = get_setting(skey, "")
    if stored:
        dec = decrypt_secret(stored, aad=aad)
        if dec and len(dec) >= 24:
            return dec
    new_tok = f"poly-usr-{secrets.token_urlsafe(24)}"
    set_setting(skey, encrypt_secret(new_tok, aad=aad))
    return new_tok


def rotate_user_extension_token(user_email: str) -> str:
    """Rotate a user's personal Chrome extension pairing token immediately."""
    clean_email = (user_email or "").strip().lower()
    if not clean_email:
        raise ValueError("User email is required.")
    skey = f"user_ext_token:{clean_email}"
    aad = f"user_ext:{clean_email}"
    new_tok = f"poly-usr-{secrets.token_urlsafe(24)}"
    set_setting(skey, encrypt_secret(new_tok, aad=aad))
    return new_tok


def resolve_extension_token(provided: str) -> Tuple[bool, str]:
    """
    Validate an X-Poly-Ext-Token header against admin or per-user pairing tokens.
    Returns (is_valid, owner_email) where owner_email is '' for the global admin token.
    """
    cand = str(provided or "").strip()
    if len(cand) < 16:
        return False, ""
    admin_tok = get_or_create_extension_token()
    if admin_tok and hmac.compare_digest(cand, str(admin_tok)):
        return True, ""

    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT key, value FROM app_settings WHERE key LIKE 'user_ext_token:%'"
        ).fetchall()
    finally:
        conn.close()

    for r in rows:
        k = str(r["key"] or "")
        email = k[len("user_ext_token:"):].strip().lower()
        if not email:
            continue
        dec = decrypt_secret(str(r["value"] or ""), aad=f"user_ext:{email}")
        if dec and hmac.compare_digest(cand, dec):
            return True, email
    return False, ""


def get_user_preferences(user_email: str) -> Dict[str, Any]:
    """Return user's personal routing/caching/optimizer preferences overlaid on workspace defaults."""
    clean_email = (user_email or "").strip().lower()
    global_settings = get_all_settings()
    base = {
        "routing_rules": global_settings.get("routing_rules", Config.DEFAULT_ROUTING_RULES),
        "prompt_caching_enabled": bool(global_settings.get("prompt_caching_enabled", True)),
        "prompt_optimizer_enabled": bool(global_settings.get("prompt_optimizer_enabled", True)),
    }
    if not clean_email:
        return base
    raw = get_setting(f"user_prefs:{clean_email}", "")
    if not raw:
        return base
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        if isinstance(parsed, dict):
            if isinstance(parsed.get("routing_rules"), dict):
                base["routing_rules"] = parsed["routing_rules"]
            if "prompt_caching_enabled" in parsed:
                base["prompt_caching_enabled"] = bool(parsed["prompt_caching_enabled"])
            if "prompt_optimizer_enabled" in parsed:
                base["prompt_optimizer_enabled"] = bool(parsed["prompt_optimizer_enabled"])
    except Exception:
        pass
    return base


def save_user_preferences(
    user_email: str,
    routing_rules: Optional[Dict[str, Any]] = None,
    prompt_caching_enabled: Optional[bool] = None,
    prompt_optimizer_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    """Persist personal routing/caching/optimizer preferences for a single user."""
    clean_email = (user_email or "").strip().lower()
    if not clean_email:
        raise ValueError("User email is required.")
    current = get_user_preferences(clean_email)
    if isinstance(routing_rules, dict):
        valid_provs = set(Config.PROVIDER_CATALOG.keys())
        sanitized_rules: Dict[str, list] = {}
        for cat, chain in routing_rules.items():
            if cat in Config.DEFAULT_ROUTING_RULES and isinstance(chain, list):
                filtered = [p for p in chain if p in valid_provs]
                for p in Config.DEFAULT_ROUTING_RULES[cat]:
                    if p not in filtered:
                        filtered.append(p)
                sanitized_rules[cat] = filtered
        if sanitized_rules:
            merged = dict(current["routing_rules"])
            merged.update(sanitized_rules)
            current["routing_rules"] = merged
    if prompt_caching_enabled is not None:
        current["prompt_caching_enabled"] = bool(prompt_caching_enabled)
    if prompt_optimizer_enabled is not None:
        current["prompt_optimizer_enabled"] = bool(prompt_optimizer_enabled)
    set_setting(f"user_prefs:{clean_email}", json.dumps(current))
    return current


def run_startup_self_check() -> Dict[str, Any]:
    """Verify SQLite integrity, AEAD vault + AAD tamper rejection, vendored SRI, and audit hash chain."""
    from poly import security as _sec
    from pathlib import Path as _Path

    db_ok = False
    try:
        conn = get_db_connection()
        try:
            if is_postgres():
                res = conn.execute("SELECT 1 AS ok").fetchone()
                db_ok = bool(res and int(res["ok"]) == 1)
            else:
                res = conn.execute("PRAGMA quick_check;").fetchone()
                db_ok = bool(res and str(res[0]).lower() == "ok")
        finally:
            conn.close()
    except Exception:
        db_ok = False

    vault_ok = False
    try:
        probe = f"probe-{secrets.token_hex(8)}"
        enc = encrypt_secret(probe, aad="selfcheck:probe")
        vault_ok = bool(
            enc.startswith("enc::v3::")
            and decrypt_secret(enc, aad="selfcheck:probe") == probe
            and decrypt_secret(enc, aad="selfcheck:tampered") == ""
        )
    except Exception:
        vault_ok = False

    sri_ok, sri_errs = _sec.verify_vendor_integrity(Config.BASE_DIR / "static")
    audit_ok, audit_count = _sec.verify_audit_log_chain()
    return {
        "ok": bool(db_ok and vault_ok and sri_ok and audit_ok),
        "db_integrity": db_ok,
        "vault_crypto": vault_ok,
        "vendor_sri": sri_ok,
        "audit_chain": audit_ok,
        "audit_entries": audit_count,
        "vendor_sri_errors": sri_errs,
    }


def create_gateway_client(label: str, daily_limit: float = 0.0) -> Dict[str, Any]:
    """Issue a scoped virtual gateway key (hashed at rest; raw key returned once)."""
    cid = str(uuid.uuid4())
    raw_key = f"sk-gw-c-{secrets.token_urlsafe(24)}"
    key_hash = _hash_gateway_key(raw_key)
    preview = f"{raw_key[:10]}...{raw_key[-4:]}"
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO gateway_clients (id, label, key_hash, key_preview, daily_limit, is_active, created_at)
                   VALUES (?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)""",
                (cid, label.strip()[:40] or "client", key_hash, preview, max(0.0, float(daily_limit or 0.0))),
            )
        return {"id": cid, "label": label.strip()[:40] or "client", "key_preview": preview, "daily_limit": daily_limit, "one_time_key": raw_key}
    finally:
        conn.close()


def list_gateway_clients() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT id, label, key_preview, daily_limit, is_active, created_at, last_used_at FROM gateway_clients ORDER BY created_at DESC").fetchall()
        today_clause = "(created_at AT TIME ZONE 'UTC')::date = (NOW() AT TIME ZONE 'UTC')::date" if is_postgres() else "date(created_at) = date('now')"
        results = []
        for r in rows:
            d = dict(r)
            spend_row = conn.execute(
                f"""SELECT COALESCE(SUM(estimated_cost), 0.0) AS spend
                   FROM token_usage
                   WHERE source = 'gateway' AND client_label = ? AND {today_clause}""",
                (d["label"],),
            ).fetchone()
            d["today_spend"] = round(float(spend_row["spend"]) if spend_row else 0.0, 4)
            results.append(d)
        return results
    finally:
        conn.close()


def toggle_gateway_client(client_id: str, is_active: bool) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("UPDATE gateway_clients SET is_active = ? WHERE id = ?", (1 if is_active else 0, client_id))
            return cur.rowcount > 0
    finally:
        conn.close()


def delete_gateway_client(client_id: str) -> bool:
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute("DELETE FROM gateway_clients WHERE id = ?", (client_id,))
            return cur.rowcount > 0
    finally:
        conn.close()


def verify_gateway_key(provided: str) -> Tuple[bool, str, float]:
    """
    Validate a Gateway API key against either the primary Gateway key or any active scoped client key.
    Returns (is_valid, forced_client_label_or_empty, remaining_daily_budget_or_inf).
    """
    if not provided:
        return False, "", 0.0
    expected_primary = get_active_gateway_key()
    if expected_primary and hmac.compare_digest(provided, expected_primary):
        return True, "", float("inf")

    candidate_hash = _hash_gateway_key(provided)
    legacy_hash = _legacy_sha256_gateway_key(provided)
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT id, label, daily_limit, is_active, key_hash FROM gateway_clients WHERE key_hash = ?",
            (candidate_hash,),
        ).fetchone()
        if not row:
            row = conn.execute(
                "SELECT id, label, daily_limit, is_active, key_hash FROM gateway_clients WHERE key_hash = ?",
                (legacy_hash,),
            ).fetchone()
            if row and row["key_hash"] == legacy_hash:
                with conn:
                    conn.execute("UPDATE gateway_clients SET key_hash = ? WHERE id = ?", (candidate_hash, row["id"]))
        if not row or not row["is_active"]:
            return False, "", 0.0
        with conn:
            conn.execute("UPDATE gateway_clients SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?", (row["id"],))
        return True, str(row["label"]), float("inf")
    finally:
        conn.close()


# ==========================================
# Workspace Export Bundle (Zero Secrets)
# ==========================================

def export_workspace_bundle(user_email: str) -> Dict[str, Any]:
    """Export all user conversations, messages, projects, prompts, and non-secret settings cleanly."""
    convs = list_conversations(user_email)
    conv_ids = [c["id"] for c in convs]
    messages_by_conv: Dict[str, List[Dict[str, Any]]] = {}
    for cid in conv_ids:
        messages_by_conv[cid] = get_messages(cid)

    safe_settings = get_all_settings()
    for secret_k in list(safe_settings.keys()):
        if (
            secret_k in ("gateway_api_key", "app_access_pin_hash", "ext_pairing_token", "session_epoch")
            or secret_k.startswith("user_epoch:")
        ):
            safe_settings.pop(secret_k, None)

    return {
        "schema": "poly-workspace-export-v1",
        "exported_at": datetime.utcnow().isoformat() + "Z",
        "user_email": user_email,
        "projects": list_projects(user_email),
        "prompt_templates": list_prompt_templates(user_email),
        "knowledge_docs": list_knowledge_docs(user_email),
        "conversations": convs,
        "messages": messages_by_conv,
        "settings": safe_settings,
    }


def _norm_import_text(val: Any, max_len: int) -> str:
    txt = unicodedata.normalize("NFC", str(val or "")).replace("\x00", "")
    return txt[:max_len]


def _sanitize_import_timestamp(val: Any) -> Optional[str]:
    import re as _re
    if not isinstance(val, str):
        return None
    s = val.strip()
    if _re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?", s):
        return s[:40]
    return None


def _nfc_normalize_bundle(obj: Any) -> Any:
    """Normalize dict keys & string values to Unicode NFC before schema allowlist & ID checks."""
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj).replace("\x00", "")
    if isinstance(obj, list):
        return [_nfc_normalize_bundle(x) for x in obj]
    if isinstance(obj, dict):
        return {unicodedata.normalize("NFC", str(k)): _nfc_normalize_bundle(v) for k, v in obj.items()}
    return obj


def import_workspace_bundle(
    user_email: str,
    bundle: Dict[str, Any],
    apply: bool = False,
) -> Dict[str, Any]:
    """
    Validate and idempotently merge a `poly-workspace-export-v1` bundle into the signed-in user's workspace.
    Enforces depth/pollution checks, pre-allowlist Unicode NFC canonicalization, and strict field allowlists.
    When `apply=False`, performs a non-mutating dry-run and returns counts of new items.
    """
    from poly import security as _sec

    if not isinstance(bundle, dict):
        raise ValueError("Unsupported bundle format (expected schema 'poly-workspace-export-v1').")

    ok_depth, depth_msg = _sec.check_json_depth(bundle, max_depth=12)
    if not ok_depth:
        raise ValueError(depth_msg)

    bundle = _nfc_normalize_bundle(bundle)
    ok_depth_norm, depth_msg_norm = _sec.check_json_depth(bundle, max_depth=12)
    if not ok_depth_norm:
        raise ValueError(depth_msg_norm)

    if bundle.get("schema") != "poly-workspace-export-v1":
        raise ValueError("Unsupported bundle format (expected schema 'poly-workspace-export-v1').")

    allowed_top = {"schema", "exported_at", "user_email", "projects", "prompt_templates", "knowledge_docs", "conversations", "messages", "settings"}
    extra_top = set(bundle.keys()) - allowed_top
    if extra_top:
        raise ValueError(f"Unexpected bundle keys rejected: {', '.join(sorted(extra_top)[:5])}")

    projects = bundle.get("projects") if isinstance(bundle.get("projects"), list) else []
    prompts = bundle.get("prompt_templates") if isinstance(bundle.get("prompt_templates"), list) else []
    convs = bundle.get("conversations") if isinstance(bundle.get("conversations"), list) else []
    msgs_map = bundle.get("messages") if isinstance(bundle.get("messages"), dict) else {}

    if len(projects) > 100 or len(prompts) > 200 or len(convs) > 500:
        raise ValueError("Workspace bundle exceeds item safety limits (max 100 projects, 200 prompts, 500 chats).")

    allowed_proj = {"id", "name", "description", "system_prompt", "created_at", "updated_at"}
    allowed_prompt = {"id", "name", "category", "description", "content", "is_system_preset", "created_at", "updated_at"}
    allowed_conv = {"id", "title", "system_prompt", "selected_model", "effort", "optimize_prompt", "project_id", "created_at", "updated_at"}
    allowed_msg = {"id", "role", "content", "model_used", "account_id", "account_name", "fallback_occurred", "fallback_details", "attachments", "provider_used", "route_reason", "optimized_prompt", "compare_group_id", "created_at"}

    for item in projects:
        if not isinstance(item, dict) or (set(item.keys()) - allowed_proj):
            raise ValueError("Invalid or unpermitted fields in imported project record.")
    for item in prompts:
        if not isinstance(item, dict) or (set(item.keys()) - allowed_prompt):
            raise ValueError("Invalid or unpermitted fields in imported prompt record.")
    for item in convs:
        if not isinstance(item, dict) or (set(item.keys()) - allowed_conv):
            raise ValueError("Invalid or unpermitted fields in imported conversation record.")

    conn = get_db_connection()
    try:
        existing_pids = {
            r[0]
            for r in conn.execute("SELECT id FROM projects WHERE user_email = ?", (user_email,)).fetchall()
        }
        existing_tids = {
            r[0]
            for r in conn.execute("SELECT id FROM prompt_templates WHERE user_email = ?", (user_email,)).fetchall()
        }
        existing_cids = {
            r[0]
            for r in conn.execute("SELECT id FROM conversations WHERE user_email = ?", (user_email,)).fetchall()
        }
        existing_mids = {
            r[0]
            for r in conn.execute(
                """SELECT m.id FROM messages m
                   JOIN conversations c ON m.conversation_id = c.id
                   WHERE c.user_email = ?""",
                (user_email,),
            ).fetchall()
        }
        global_cids = {r[0] for r in conn.execute("SELECT id FROM conversations").fetchall()}

        new_projects = [p for p in projects if isinstance(p, dict) and p.get("id") and str(p["id"]) not in existing_pids]
        new_prompts = [t for t in prompts if isinstance(t, dict) and t.get("id") and str(t["id"]) not in existing_tids]
        new_convs = [c for c in convs if isinstance(c, dict) and c.get("id") and str(c["id"]) not in global_cids]

        valid_conv_ids = existing_cids | {str(c["id"]) for c in new_convs}
        new_msgs = []
        for cid, msg_list in msgs_map.items():
            if cid not in valid_conv_ids or not isinstance(msg_list, list):
                continue
            for m in msg_list:
                if not isinstance(m, dict) or (set(m.keys()) - allowed_msg):
                    raise ValueError("Invalid or unpermitted fields in imported message record.")
                atts = m.get("attachments")
                if isinstance(atts, list) and len(atts) > 10:
                    raise ValueError("Imported message exceeds maximum 10 attachments limit.")
                if m.get("id") and str(m["id"]) not in existing_mids:
                    new_msgs.append((cid, m))
                    if len(new_msgs) > 5000:
                        raise ValueError("Workspace bundle exceeds 5000 message import safety cap.")

        summary = {
            "dry_run": not apply,
            "added_projects": len(new_projects),
            "added_prompts": len(new_prompts),
            "added_conversations": len(new_convs),
            "added_messages": len(new_msgs),
        }
        if not apply:
            return summary

        with conn:
            for p in new_projects:
                conn.execute(
                    """INSERT INTO projects (id, user_email, name, description, system_prompt, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                       ON CONFLICT DO NOTHING""",
                    (
                        _norm_import_text(p["id"], 64),
                        user_email,
                        _norm_import_text(p.get("name") or "Imported Project", 120),
                        _norm_import_text(p.get("description") or "", 500),
                        _norm_import_text(p.get("system_prompt") or "", 8000),
                    ),
                )
            for t in new_prompts:
                conn.execute(
                    """INSERT INTO prompt_templates (id, user_email, name, category, description, content, is_system_preset, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                       ON CONFLICT DO NOTHING""",
                    (
                        _norm_import_text(t["id"], 64),
                        user_email,
                        _norm_import_text(t.get("name") or "Imported Prompt", 120),
                        _norm_import_text(t.get("category") or "general", 32),
                        _norm_import_text(t.get("description") or "", 240),
                        _norm_import_text(t.get("content") or "", 24000),
                        1 if t.get("is_system_preset") else 0,
                    ),
                )
            for c in new_convs:
                conn.execute(
                    """INSERT INTO conversations (id, user_email, title, system_prompt, selected_model, effort, optimize_prompt, project_id, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP), COALESCE(?, CURRENT_TIMESTAMP))
                       ON CONFLICT DO NOTHING""",
                    (
                        _norm_import_text(c["id"], 64),
                        user_email,
                        _norm_import_text(c.get("title") or "Imported Chat", 200),
                        _norm_import_text(c.get("system_prompt") or "", 8000),
                        _norm_import_text(c.get("selected_model") or "auto", 120),
                        _norm_import_text(c.get("effort") or "medium", 16),
                        1 if c.get("optimize_prompt", 1) else 0,
                        _norm_import_text(c.get("project_id") or "", 64),
                        _sanitize_import_timestamp(c.get("created_at")),
                        _sanitize_import_timestamp(c.get("updated_at")),
                    ),
                )
            for cid, m in new_msgs:
                role = "assistant" if m.get("role") == "assistant" else "user"
                atts = m.get("attachments")
                atts_json = json.dumps(atts) if isinstance(atts, list) else (str(atts) if atts else "[]")
                conn.execute(
                    """INSERT INTO messages
                       (id, conversation_id, role, content, model_used, account_id, account_name, fallback_occurred, fallback_details, attachments, provider_used, route_reason, optimized_prompt, compare_group_id, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP))
                       ON CONFLICT DO NOTHING""",
                    (
                        str(m["id"]),
                        str(cid),
                        role,
                        str(m.get("content") or ""),
                        m.get("model_used"),
                        str(m.get("account_id") or ""),
                        str(m.get("account_name") or ""),
                        1 if m.get("fallback_occurred") else 0,
                        str(m.get("fallback_details") or ""),
                        atts_json,
                        str(m.get("provider_used") or "claude"),
                        str(m.get("route_reason") or ""),
                        str(m.get("optimized_prompt") or ""),
                        str(m.get("compare_group_id") or ""),
                        _sanitize_import_timestamp(m.get("created_at")),
                    ),
                )
        return summary
    finally:
        conn.close()
