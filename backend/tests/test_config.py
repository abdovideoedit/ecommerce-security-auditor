from __future__ import annotations

from app.core.config import Settings


def test_render_style_database_url_is_normalised():
    assert Settings(database_url="postgres://u:p@h:5432/db").sqlalchemy_url == "postgresql+psycopg://u:p@h:5432/db"
    assert Settings(database_url="postgresql://u:p@h:5432/db").sqlalchemy_url == "postgresql+psycopg://u:p@h:5432/db"


def test_sqlite_url_is_left_alone():
    assert Settings(database_url="sqlite:///./esa.db").sqlalchemy_url == "sqlite:///./esa.db"


def test_already_normalised_url_is_unchanged():
    url = "postgresql+psycopg://u:p@h:5432/db"
    assert Settings(database_url=url).sqlalchemy_url == url
