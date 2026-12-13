
from sqlalchemy import ForeignKeyConstraint
from zwaxo.database.models import Base


def test_all_identity_and_user_tables_are_registered() -> None:
    expected_tables = {
        "users",
        "user_credentials",
        "user_sessions",
        "user_profiles",
        "user_privacy",
    }

    assert expected_tables.issubset(Base.metadata.tables.keys())


def test_users_table_has_required_columns() -> None:
    columns = Base.metadata.tables["users"].columns

    assert {
        "id",
        "username",
        "email",
        "is_active",
        "created_at",
        "updated_at",
    }.issubset(columns.keys())


def test_user_credentials_has_password_hash_column() -> None:
    columns = Base.metadata.tables["user_credentials"].columns

    assert "password_hash" in columns
    assert columns["password_hash"].nullable is False


def test_user_sessions_has_token_hash_and_expiration() -> None:
    columns = Base.metadata.tables["user_sessions"].columns

    assert "token_hash" in columns
    assert "expires_at" in columns
    assert columns["token_hash"].unique is True


def test_profiles_and_privacy_reference_users() -> None:
    for table_name in ("user_profiles", "user_privacy"):
        table = Base.metadata.tables[table_name]

        foreign_keys = [
            constraint
            for constraint in table.constraints
            if isinstance(constraint, ForeignKeyConstraint)
        ]

        assert any(
            foreign_key.target_fullname == "users.id"
            for constraint in foreign_keys
            for foreign_key in constraint.elements
        )


def test_identity_foreign_keys_cascade_on_user_deletion() -> None:
    for table_name in (
        "user_credentials",
        "user_sessions",
        "user_profiles",
        "user_privacy",
    ):
        table = Base.metadata.tables[table_name]

        foreign_keys = [
            constraint
            for constraint in table.constraints
            if isinstance(constraint, ForeignKeyConstraint)
        ]

        assert any(
            foreign_key.ondelete == "CASCADE"
            for constraint in foreign_keys
            for foreign_key in constraint.elements
        )


def test_server_side_defaults_exist() -> None:
    users = Base.metadata.tables["users"]
    privacy = Base.metadata.tables["user_privacy"]

    assert users.c.is_active.server_default is not None
    assert privacy.c.profile_visibility.server_default is not None
    assert privacy.c.show_activity_status.server_default is not None
