"""Login policy with a fixed set of accounts, one password each.

A server accepts the passwords its accounts have, whoever asks and however
often, so the answer depends only on the account and the password.

The accounts live in `accounts.txt` in cowrie's state directory, one
`user:password` per line. The file is private to the installation. If it is
missing it is generated once at random from the well-known weak passwords
below; after that it only changes when somebody edits it. It is read on every
login, so an edit needs no restart.

An installation can add accounts by rules of its own: `login_policy.py` in the
same directory with a function `admit(user, password, src_ip, accounts)`. It is
called for every login; when it returns true for a name that has no account
yet, the account is added to the file with that password and stays. It cannot
change or remove an account.

Or the file has a function `decide(user, password, src_ip, accounts)` that
answers every login the file of accounts does not already allow. It returns a
dict: `accept` (true or false), `names` (pairs of account name and shadow hash
that exist in this session, see account_files.join) and `record` (fields for
the login event, their names begin with `signin_`). Nothing is added to the
file of accounts then.

Cowrie itself can write to the directory, so the file only counts when it
belongs to root and nobody else may write it. Without it nothing is ever added.

account_files.py makes every account exist in the decoy's own /etc and /home.

Installed next to cowrie's own auth module by account_auth_patch.py and
selected with `auth_class = AccountList`.
"""

from __future__ import annotations

import os
import secrets
import stat
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

from cowrie.core import account_files
from cowrie.core.config import CowrieConfig
from twisted.logger import Logger

# Account name -> (chance in percent that it exists, weak passwords seen in
# every public word list). One password is picked per installation.
CANDIDATES: dict[str, tuple[int, tuple[str, ...]]] = {
    "root": (
        100,
        (
            "root",
            "admin",
            "123456",
            "password",
            "12345",
            "1234",
            "toor",
            "default",
            "root123",
            "admin123",
            "12345678",
            "qwerty",
            "P@ssw0rd",
        ),
    ),
    "admin": (
        100,
        ("admin", "admin123", "1234", "12345", "123456", "password", "admin1234", "P@ssw0rd"),
    ),
    "support": (70, ("support", "123456", "support123")),
    "user": (70, ("user", "123456", "user123", "1234")),
    "guest": (50, ("guest", "12345", "123456", "guest123")),
    "test": (60, ("test", "123456", "test123", "1234")),
    "ubuntu": (60, ("ubuntu", "123456", "ubuntu123")),
    "deploy": (60, ("deploy", "123456", "deploy123")),
    "oracle": (40, ("oracle", "oracle123", "123456")),
    "postgres": (40, ("postgres", "postgres123", "123456")),
    "ftpuser": (40, ("ftpuser", "123456", "ftpuser123")),
    "git": (30, ("git", "git123", "123456")),
}

# An added account needs a password that fits on a line of the file.
MAX_LENGTH = 64
MAX_ACCOUNTS = 100
RECORD = "signin_"


def generate() -> dict[str, str]:
    """Draw the accounts of one installation."""
    return {
        user: secrets.choice(passwords)
        for user, (chance, passwords) in CANDIDATES.items()
        if secrets.randbelow(100) < chance
    }


def parse(text: str) -> dict[str, str]:
    """Read `user:password` lines; `#` starts a comment line."""
    accounts = {}
    for line in text.splitlines():
        user, separator, password = line.partition(":")
        if separator and user and not line.startswith("#"):
            accounts[user] = password
    return accounts


def storable(user: str, password: str) -> bool:
    """Whether parse() reads this pair back exactly as it was."""
    return (
        account_files.NAME.fullmatch(user) is not None
        and 0 < len(password) <= MAX_LENGTH
        and password.isprintable()
    )


class AccountList:
    """Accept a login only with the password of an existing account."""

    _log = Logger()
    # Used when the state directory cannot be written: stable until a restart.
    _fallback: dict[str, str] | None = None
    # The installation's login_policy.py and which version of the file it is.
    _policy: tuple[tuple[int, ...], ModuleType] | None = None

    def __init__(self) -> None:
        self.state_path = Path(CowrieConfig.get("honeypot", "state_path"))
        self.accounts = self.load(self.state_path / "accounts.txt")
        # What decide() said about this login: fields for its event, and the
        # accounts that exist in the session.
        self.record: dict[str, str | int] = {}
        self.names: list[tuple[str, str]] = []

    @classmethod
    def load(cls, path: Path) -> dict[str, str]:
        try:
            return parse(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            pass
        except (OSError, UnicodeDecodeError) as error:
            cls._log.error("cannot read {path}: {error}", path=str(path), error=str(error))
            return cls.fallback()
        accounts = cls.fallback()
        temporary = path.with_name(path.name + ".new")
        try:
            temporary.unlink(missing_ok=True)
            with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
                out.writelines(f"{user}:{password}\n" for user, password in accounts.items())
            temporary.replace(path)
        except OSError as error:
            cls._log.error("cannot write {path}: {error}", path=str(path), error=str(error))
        return accounts

    @classmethod
    def fallback(cls) -> dict[str, str]:
        if cls._fallback is None:
            cls._fallback = generate()
        return cls._fallback

    @classmethod
    def policy(cls, path: Path) -> ModuleType | None:
        """The installation's own rules, read again when the file changes."""
        try:
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
                info = os.fstat(file.fileno())
                version = (info.st_ino, info.st_mtime_ns, info.st_size)
                if cls._policy is not None and cls._policy[0] == version:
                    return cls._policy[1]
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    cls._log.error("{path} is not a file only root can write", path=str(path))
                    return None
                module = ModuleType("login_policy")
                exec(compile(file.read(), str(path), "exec"), module.__dict__)  # noqa: S102
        except FileNotFoundError:
            return None
        cls._policy = (version, module)
        return module

    def decides(self, user: str, password: str, src_ip: str) -> bool | None:
        """The answer of the rules' decide(), with its fields for the event.
        None without such rules. A fault in them never stops a login."""
        try:
            policy = self.policy(self.state_path / "login_policy.py")
            if not hasattr(policy, "decide"):
                return None
            return self.read(policy.decide(user, password, src_ip, dict(self.accounts)), user)
        except Exception as error:
            self._log.error("login_policy.py failed: {error}", error=repr(error))
            return False

    def read(self, answer: dict, user: str) -> bool:
        self.record = {
            key: value
            for key, value in answer.get("record", {}).items()
            if key.startswith(RECORD) and isinstance(value, str | int)
        }
        if not answer["accept"] or not account_files.NAME.fullmatch(user):
            return False
        self.names = [(str(name), str(shadow)) for name, shadow in answer.get("names", [])]
        return True

    def admits(self, user: str, password: str, src_ip: str) -> bool:
        """Ask the installation's rules. A fault in them never stops a login."""
        try:
            policy = self.policy(self.state_path / "login_policy.py")
            return hasattr(policy, "admit") and bool(
                policy.admit(user, password, src_ip, dict(self.accounts))
            )
        except Exception as error:
            self._log.error("login_policy.py failed: {error}", error=repr(error))
            return False

    def add(self, user: str, password: str) -> bool:
        """Append one account to the file. Existing accounts stay as they are."""
        if user in self.accounts or len(self.accounts) >= MAX_ACCOUNTS:
            return False
        if not storable(user, password):
            return False
        honeyfs = Path(CowrieConfig.get("honeypot", "contents_path"))
        added = datetime.now(UTC).isoformat(timespec="seconds")
        try:
            if not account_files.may_sign_in(user, honeyfs):
                return False
            flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
            with open(
                os.open(self.state_path / "accounts.txt", flags), "a", encoding="utf-8"
            ) as out:
                out.write(f"# added {added}\n{user}:{password}\n")
        except OSError as error:
            self._log.error("cannot add an account: {error}", error=str(error))
            return False
        self.accounts[user] = password
        self._log.info("account added by login_policy.py: {user}", user=user)
        try:
            account_files.appear(user, password, honeyfs)
        except Exception as error:  # e.g. a damaged passwd line: the login goes on
            self._log.error(
                "{user} is not in the decoy's passwd: {error}", user=user, error=str(error)
            )
        return True

    def checklogin(self, thelogin: bytes, thepasswd: bytes, src_ip: str = "") -> bool:
        user = thelogin.decode("utf-8", errors="replace")
        password = thepasswd.decode("utf-8", errors="replace")
        if self.accounts.get(user) != password:
            decided = self.decides(user, password, src_ip)
            if decided is not None:
                return decided
        admitted = self.admits(user, password, src_ip)
        return self.accounts.get(user) == password or (admitted and self.add(user, password))
