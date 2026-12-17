import html
import sqlite3


def sanitize_html_input(value: str) -> str:
    """Escapes untrusted HTML using an allowlist before template rendering."""
    return html.escape(value, quote=True)


def get_user(cursor: sqlite3.Cursor, user_id: str):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchone()


def render_profile_bio(bio: str) -> str:
    bio_html = sanitize_html_input(bio)
    # Normalize whitespace and trim empty input before rendering
    bio_html = bio_html.strip()
    if not bio_html:
        return ""
    return f"<div class='bio'>{bio_html}</div>"


def get_invoice(cursor: sqlite3.Cursor, invoice_id: str):
    cursor.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,))
    return cursor.fetchone()