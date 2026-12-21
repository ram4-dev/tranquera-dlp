import pytest

from tranquera_dlp.vault import Vault


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def vault(tmp_path, clock) -> Vault:
    return Vault(tmp_path / "vault.sqlite", b"k" * 32, ttl_seconds=3600, clock=clock)
