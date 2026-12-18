from sqlalchemy import select

from sbominator.cli import main
from sbominator.models import ApiKey, KeyScope, Role, User


def test_create_user_and_key(session, capsys):
    assert main(["create-user", "anna", "--role", "owner", "--password", "long-enough-pw"]) == 0
    assert main(["create-user", "anna", "--password", "long-enough-pw"]) == 1
    assert main(["create-user", "bo", "--password", "short"]) == 1
    user = session.scalars(select(User).where(User.username == "anna")).one()
    assert user.role == Role.owner

    assert main(["create-api-key", "ci", "--scope", "admin"]) == 0
    key = capsys.readouterr().out.strip().splitlines()[-1]
    assert key.startswith("sbom_")
    assert session.scalars(select(ApiKey).where(ApiKey.name == "ci")).one().scope == KeyScope.admin
