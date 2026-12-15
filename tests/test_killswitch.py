import pytest

from preflight.safety.killswitch import KillSwitch, KillSwitchEngaged, main


def test_memory_flag_and_file(tmp_path):
    ks = KillSwitch(tmp_path / "KILL")
    assert not ks.is_engaged()
    ks.engage("test")
    assert ks.is_engaged() and (tmp_path / "KILL").exists()
    with pytest.raises(KillSwitchEngaged):
        ks.check()


def test_file_alone_engages_from_another_process(tmp_path):
    (tmp_path / "KILL").write_text("{}")
    assert KillSwitch(tmp_path / "KILL").is_engaged()


def test_release_needs_named_human(tmp_path):
    ks = KillSwitch(tmp_path / "KILL")
    ks.engage("x")
    with pytest.raises(ValueError):
        ks.human_release("  ")
    ks.human_release("alice")
    assert not ks.is_engaged()


@pytest.mark.parametrize("who", ["agent", "preflight", "claude", "operator"])
def test_agents_and_bare_roles_cannot_release(tmp_path, who):
    ks = KillSwitch(tmp_path / "KILL")
    ks.engage("x")
    with pytest.raises(PermissionError):
        ks.human_release(who)
    assert ks.is_engaged()


def test_cli_release_needs_a_name_but_engage_does_not(tmp_path):
    out = ["--out", str(tmp_path)]
    assert main(["engage", *out]) == 0 and KillSwitch(tmp_path / "KILL").is_engaged()
    assert main(["release", *out]) == 2 and KillSwitch(tmp_path / "KILL").is_engaged()
    assert main(["release", "--by", "alice", *out]) == 0 and not KillSwitch(tmp_path / "KILL").is_engaged()


def test_unreadable_flag_counts_as_engaged(tmp_path, monkeypatch):
    ks = KillSwitch(tmp_path / "KILL")

    def denied(self, **kw):
        raise PermissionError("no access")

    monkeypatch.setattr(type(ks.path), "stat", denied)
    assert ks.is_engaged()
