
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import (
    Base,
    User,
    UserCredential,
    UserExternalIdentity,
    UserPrivacy,
    UserProfile,
)
from zwaxo.identity.account_provisioning import (
    AccountProvisioningConflictError,
    ExternalIdentityData,
    provision_account,
)


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(
        dbapi_connection,
        connection_record,
    ):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)

    test_session_factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    with test_session_factory() as session:
        yield session

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def google_identity(
    subject: str = "google-subject-001",
) -> ExternalIdentityData:
    return ExternalIdentityData(
        provider="google",
        issuer="https://accounts.google.com",
        subject=subject,
        email="google@example.com",
        email_verified=True,
    )


def test_passwordless_account_is_created_with_external_identity(
    db_session: Session,
) -> None:
    user = provision_account(
        db_session,
        username="google_user",
        email="google@example.com",
        display_name="Google User",
        external_identity=google_identity(),
    )

    assert user.id is not None
    assert user.username == "google_user"
    assert user.email == "google@example.com"
    assert user.credential is None
    assert user.profile.display_name == "Google User"
    assert user.privacy is not None
    assert user.privacy.profile_visibility == "public"

    assert len(user.external_identities) == 1
    assert user.external_identities[0].provider == "google"
    assert user.external_identities[0].subject == "google-subject-001"
    assert user.external_identities[0].email_verified is True


def test_password_account_is_created_without_external_identity(
    db_session: Session,
) -> None:
    user = provision_account(
        db_session,
        username="password_user",
        email="password@example.com",
        display_name="Password User",
        password="Strong-Password-123!",
    )

    assert user.credential is not None
    assert user.profile is not None
    assert user.privacy is not None
    assert user.external_identities == []


def test_account_requires_password_or_external_identity(
    db_session: Session,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username="invalid_user",
            email="invalid@example.com",
            display_name="Invalid User",
        )

    assert db_session.scalars(select(User)).all() == []


def test_account_fields_are_normalized(
    db_session: Session,
) -> None:
    user = provision_account(
        db_session,
        username="  Mixed_User  ",
        email="  Mixed@Example.com  ",
        display_name="  Mixed User  ",
        password="Strong-Password-123!",
    )

    assert user.username == "mixed_user"
    assert user.email == "mixed@example.com"
    assert user.profile.display_name == "Mixed User"


@pytest.mark.parametrize(
    "username",
    [
        "",
        "ab",
        "invalid-name",
        "invalid name",
        "a" * 31,
    ],
)
def test_invalid_username_is_rejected(
    db_session: Session,
    username: str,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username=username,
            email="valid@example.com",
            display_name="Valid User",
            password="Strong-Password-123!",
        )

    assert db_session.scalars(select(User)).all() == []


@pytest.mark.parametrize(
    "email",
    [
        "",
        "not-an-email",
        "missing-domain@",
        "a" * 250 + "@example.com",
    ],
)
def test_invalid_email_is_rejected(
    db_session: Session,
    email: str,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username="valid_user",
            email=email,
            display_name="Valid User",
            password="Strong-Password-123!",
        )

    assert db_session.scalars(select(User)).all() == []


@pytest.mark.parametrize(
    "display_name",
    [
        "",
        "   ",
        "a" * 81,
    ],
)
def test_invalid_display_name_is_rejected(
    db_session: Session,
    display_name: str,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username="valid_user",
            email="valid@example.com",
            display_name=display_name,
            password="Strong-Password-123!",
        )

    assert db_session.scalars(select(User)).all() == []


@pytest.mark.parametrize(
    "password",
    [
        "Short-1!",
        "A" * 24,
        "lowercase-123!",
        "UPPERCASE-123!",
        "NoNumbers-Strong!",
        "NoSpecialCharacter123",
    ],
)
def test_invalid_password_is_rejected(
    db_session: Session,
    password: str,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username="valid_user",
            email="valid@example.com",
            display_name="Valid User",
            password=password,
        )

    assert db_session.scalars(select(User)).all() == []


def test_passwordless_account_without_identity_is_rejected(
    db_session: Session,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username="invalid_user",
            email="invalid@example.com",
            display_name="Invalid User",
            password=None,
            external_identity=None,
        )

    assert db_session.scalars(select(User)).all() == []


def test_duplicate_username_is_rejected_without_creating_account(
    db_session: Session,
) -> None:
    provision_account(
        db_session,
        username="duplicate_user",
        email="first@example.com",
        display_name="First User",
        password="Strong-Password-123!",
    )

    with pytest.raises(AccountProvisioningConflictError):
        provision_account(
            db_session,
            username="duplicate_user",
            email="second@example.com",
            display_name="Second User",
            external_identity=google_identity(),
        )

    assert len(db_session.scalars(select(User)).all()) == 1
    assert db_session.scalars(
        select(UserExternalIdentity)
    ).all() == []


def test_duplicate_email_is_rejected_without_linking_identity(
    db_session: Session,
) -> None:
    provision_account(
        db_session,
        username="existing_user",
        email="same@example.com",
        display_name="Existing User",
        password="Strong-Password-123!",
    )

    with pytest.raises(AccountProvisioningConflictError):
        provision_account(
            db_session,
            username="new_user",
            email="same@example.com",
            display_name="New User",
            external_identity=google_identity(),
        )

    assert len(db_session.scalars(select(User)).all()) == 1
    assert db_session.scalars(
        select(UserExternalIdentity)
    ).all() == []


def test_duplicate_external_identity_is_rejected(
    db_session: Session,
) -> None:
    provision_account(
        db_session,
        username="first_google_user",
        email="first@example.com",
        display_name="First Google User",
        external_identity=google_identity(),
    )

    with pytest.raises(AccountProvisioningConflictError):
        provision_account(
            db_session,
            username="second_google_user",
            email="second@example.com",
            display_name="Second Google User",
            external_identity=google_identity(),
        )

    assert len(db_session.scalars(select(User)).all()) == 1
    assert len(
        db_session.scalars(select(UserExternalIdentity)).all()
    ) == 1


@pytest.mark.parametrize(
    "identity",
    [
        ExternalIdentityData(
            provider="",
            issuer="https://accounts.google.com",
            subject="subject",
        ),
        ExternalIdentityData(
            provider="google",
            issuer="",
            subject="subject",
        ),
        ExternalIdentityData(
            provider="google",
            issuer="https://accounts.google.com",
            subject="",
        ),
        ExternalIdentityData(
            provider="google",
            issuer="https://accounts.google.com",
            subject="subject",
            email="not-an-email",
        ),
        ExternalIdentityData(
            provider="google",
            issuer="https://accounts.google.com",
            subject="subject",
            email=None,
            email_verified=True,
        ),
    ],
)
def test_invalid_external_identity_is_rejected(
    db_session: Session,
    identity: ExternalIdentityData,
) -> None:
    with pytest.raises(ValueError):
        provision_account(
            db_session,
            username="google_user",
            email="google@example.com",
            display_name="Google User",
            external_identity=identity,
        )

    assert db_session.scalars(select(User)).all() == []


def test_external_identity_fields_are_normalized(
    db_session: Session,
) -> None:
    identity = ExternalIdentityData(
        provider=" GOOGLE ",
        issuer=" https://accounts.google.com ",
        subject=" google-subject-002 ",
        email=" GOOGLE@EXAMPLE.COM ",
        email_verified=True,
    )

    user = provision_account(
        db_session,
        username="google_user",
        email="google@example.com",
        display_name="Google User",
        external_identity=identity,
    )

    saved_identity = user.external_identities[0]

    assert saved_identity.provider == "google"
    assert saved_identity.issuer == "https://accounts.google.com"
    assert saved_identity.subject == "google-subject-002"
    assert saved_identity.email == "google@example.com"


def test_external_identity_conflict_rolls_back_account_records(
    db_session: Session,
) -> None:
    first_identity = google_identity()

    provision_account(
        db_session,
        username="first_identity_user",
        email="first@example.com",
        display_name="First User",
        external_identity=first_identity,
    )

    with pytest.raises(AccountProvisioningConflictError):
        provision_account(
            db_session,
            username="second_identity_user",
            email="second@example.com",
            display_name="Second User",
            external_identity=first_identity,
        )

    assert len(db_session.scalars(select(User)).all()) == 1
    assert len(db_session.scalars(select(UserProfile)).all()) == 1
    assert len(db_session.scalars(select(UserPrivacy)).all()) == 1
    assert len(
        db_session.scalars(select(UserExternalIdentity)).all()
    ) == 1
    assert db_session.scalars(select(UserCredential)).all() == []


def test_external_identity_database_constraint_prevents_duplicates(
    db_session: Session,
) -> None:
    first_user = User(
        username="first_user",
        email="first@example.com",
    )
    second_user = User(
        username="second_user",
        email="second@example.com",
    )

    db_session.add_all([first_user, second_user])
    db_session.flush()

    db_session.add(
        UserExternalIdentity(
            user_id=first_user.id,
            provider="google",
            issuer="https://accounts.google.com",
            subject="duplicate-subject",
        )
    )
    db_session.commit()

    db_session.add(
        UserExternalIdentity(
            user_id=second_user.id,
            provider="google",
            issuer="https://accounts.google.com",
            subject="duplicate-subject",
        )
    )

    with pytest.raises(IntegrityError):
        db_session.commit()

    db_session.rollback()

    assert len(
        db_session.scalars(select(UserExternalIdentity)).all()
    ) == 1
