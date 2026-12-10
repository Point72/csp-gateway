"""Principals, hashed API keys, and the store that holds them."""

import hashlib
import json
import logging
import os
import stat
from datetime import UTC, datetime, timedelta

import pytest

from csp_gateway.server.middleware.principals import ApiKey, OidcSubject, Principal, PrincipalStore


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _store(**kwargs) -> PrincipalStore:
    return PrincipalStore(
        principals=[Principal(id="alice"), Principal(id="svc", kind="service")],
        api_keys=[ApiKey(principal_id="alice", token="alice-token")],
        **kwargs,
    )


def test_identity_dict():
    principal = Principal(id="svc", kind="service", name="Svc", groups=["ops"], attributes={"user": "svc", "id": "x"})
    assert principal.identity() == {"user": "svc", "id": "svc", "kind": "service", "name": "Svc", "groups": ["ops"]}


def test_config_token_is_hashed():
    key = ApiKey(principal_id="p", token="plain-secret")
    assert key.hash == _sha256("plain-secret")
    assert key.token is None
    store = PrincipalStore(principals=[Principal(id="p")], api_keys=[key])
    for text in (key.model_dump_json(), repr(key), store.model_dump_json(), repr(store)):
        assert "plain-secret" not in text
    assert key.hash not in repr(key)
    assert key.hash not in repr(store)


def test_dump_round_trip():
    store = _store()
    assert PrincipalStore.model_validate(store.model_dump()).authenticate("alice-token")[0].id == "alice"


def test_key_needs_token_or_hash():
    with pytest.raises(ValueError):
        ApiKey(principal_id="p")


def test_authenticate():
    store = _store()
    principal, key = store.authenticate("alice-token")
    assert principal.id == "alice"
    assert key.last_used is not None
    assert store.authenticate("wrong") is None
    assert store.authenticate("") is None


def test_revoked_and_expired_keys_fail():
    store = _store()
    key, token = store.create_key("svc")
    store.revoke_key(key.key_id)
    assert store.authenticate(token) is None

    expired = PrincipalStore(
        principals=[Principal(id="p")],
        api_keys=[ApiKey(principal_id="p", token="old", expires=datetime.now(UTC) - timedelta(seconds=1))],
    )
    assert expired.authenticate("old") is None


def test_create_and_rotate():
    store = _store()
    key, token = store.create_key("svc", name="deploy")
    assert token.startswith("cgw_")
    assert store.authenticate(token)[0].id == "svc"
    assert [k.key_id for k in store.keys_for("svc")] == [key.key_id]

    new_key, new_token = store.rotate_key(key.key_id)
    assert store.authenticate(token) is None
    assert store.authenticate(new_token)[0].id == "svc"
    assert (new_key.principal_id, new_key.name) == ("svc", "deploy")
    assert new_key.key_id != key.key_id


def test_rotate_unusable_key():
    store = _store()
    key, _ = store.create_key("svc")
    store.revoke_key(key.key_id)
    with pytest.raises(ValueError):
        store.rotate_key(key.key_id)


def test_reads_return_copies():
    store = _store()
    store.get("alice").groups.append("admin")
    store.keys_for("alice")[0].revoked = True
    assert store.get("alice").groups == []
    assert store.authenticate("alice-token") is not None


def test_failed_save_rolls_back(tmp_path, monkeypatch):
    store = _store(path=str(tmp_path / "principals.json"))
    key, token = store.create_key("svc")

    def fail(self):
        raise OSError("disk full")

    monkeypatch.setattr(PrincipalStore, "_save", fail)
    with pytest.raises(OSError):
        store.add_principal(Principal(id="bob"))
    with pytest.raises(OSError):
        store.create_key("svc")
    assert store.get("bob") is None
    assert len(store.keys_for("svc")) == 1
    # A revocation or removal stays in effect even when it cannot be written
    with pytest.raises(OSError):
        store.revoke_key(key.key_id)
    assert store.authenticate(token) is None
    monkeypatch.undo()
    store.add_principal(Principal(id="tmp"))
    _, tmp_token = store.create_key("tmp")
    monkeypatch.setattr(PrincipalStore, "_save", fail)
    with pytest.raises(OSError):
        store.remove_principal("tmp")
    assert store.get("tmp") is None
    assert store.authenticate(tmp_token) is None


def test_attributes_must_be_json():
    with pytest.raises(ValueError):
        Principal(id="p", attributes={"o": object()})


def test_bad_path(tmp_path):
    with pytest.raises(ValueError):
        _store(path=str(tmp_path / "missing" / "principals.json"))
    (tmp_path / "list.json").write_text("[]")
    with pytest.raises(TypeError):
        _store(path=str(tmp_path / "list.json"))


def test_unknown_ids():
    store = _store()
    with pytest.raises(KeyError):
        store.create_key("nobody")
    with pytest.raises(KeyError):
        store.revoke_key("nope")
    with pytest.raises(ValueError):
        store.add_principal(Principal(id="alice"))


def test_config_entries_are_fixed():
    store = _store()
    config_key = store.keys_for("alice")[0]
    with pytest.raises(ValueError):
        store.revoke_key(config_key.key_id)
    with pytest.raises(ValueError):
        store.rotate_key(config_key.key_id)
    with pytest.raises(ValueError):
        store.remove_principal("alice")


def test_config_key_for_unknown_principal():
    with pytest.raises(ValueError):
        PrincipalStore(api_keys=[ApiKey(principal_id="ghost", token="t")])


def test_remove_principal_disables_keys():
    store = _store()
    store.add_principal(Principal(id="tmp"))
    key, token = store.create_key("tmp")
    store.remove_principal("tmp")
    assert store.get("tmp") is None
    assert store.authenticate(token) is None
    assert store.check_key(key.key_id) is None
    assert store.keys_for("tmp") == []


def test_check_key():
    store = _store()
    key, _ = store.create_key("svc")
    assert store.check_key(key.key_id).id == "svc"
    store.revoke_key(key.key_id)
    assert store.check_key(key.key_id) is None
    assert store.check_key("unknown") is None


def test_persistence_roundtrip(tmp_path):
    path = str(tmp_path / "principals.json")
    store = _store(path=path)
    store.add_principal(Principal(id="bot", kind="service", groups=["ops"]))
    key, token = store.create_key("bot")

    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with open(path) as handle:
        text = handle.read()
    assert token not in text
    assert "alice-token" not in text

    reloaded = _store(path=path)
    assert reloaded.get("bot").groups == ["ops"]
    assert reloaded.authenticate(token)[0].id == "bot"
    # Config entries are not written to the file
    assert [p["id"] for p in json.loads(text)["principals"]] == ["bot"]

    reloaded.revoke_key(key.key_id)
    assert _store(path=path).authenticate(token) is None

    # Runtime keys for principals defined in configuration survive a reload
    _, config_principal_token = reloaded.create_key("alice")
    assert _store(path=path).authenticate(config_principal_token)[0].id == "alice"


def test_file_collision_with_config(tmp_path, caplog):
    path = tmp_path / "principals.json"
    stale = {"key_id": "stale", "principal_id": "alice", "hash": _sha256("stale-token"), "created": "2026-01-01T00:00:00Z"}
    path.write_text(json.dumps({"principals": [{"id": "alice", "name": "Impostor"}], "api_keys": [stale]}))
    with caplog.at_level(logging.WARNING):
        store = _store(path=str(path))
    assert store.get("alice").name == ""
    assert "alice" in caplog.text
    # A key that belonged to the ignored principal does not attach to the configured one
    assert store.authenticate("stale-token") is None
    assert "stale" not in [key.key_id for key in store.keys_for("alice")]


ISSUER = "https://auth.example.com"


def test_find_subject():
    store = PrincipalStore(principals=[Principal(id="alice", oidc_subjects=[OidcSubject(issuer=ISSUER, subject="a-1")])])
    assert store.find_subject(ISSUER, "a-1").id == "alice"
    assert store.find_subject(ISSUER, "other") is None
    assert store.find_subject("https://other.example.com", "a-1") is None
    store.find_subject(ISSUER, "a-1").groups.append("admins")
    assert store.get("alice").groups == []
    # Subjects are not part of the identity dict
    assert "oidc_subjects" not in store.get("alice").identity()


def test_subject_links_are_unique(tmp_path, caplog):
    subject = OidcSubject(issuer=ISSUER, subject="a-1")
    with pytest.raises(ValueError, match="a-1"):
        PrincipalStore(principals=[Principal(id="a", oidc_subjects=[subject]), Principal(id="b", oidc_subjects=[subject])])
    store = PrincipalStore(principals=[Principal(id="a", oidc_subjects=[subject])])
    with pytest.raises(ValueError, match="a-1"):
        store.add_principal(Principal(id="b", oidc_subjects=[subject]))
    assert store.get("b") is None

    path = tmp_path / "principals.json"
    path.write_text(json.dumps({"principals": [{"id": "b", "oidc_subjects": [subject.model_dump()]}]}))
    with caplog.at_level(logging.WARNING):
        store = PrincipalStore(principals=[Principal(id="a", oidc_subjects=[subject])], path=str(path))
    assert store.get("b") is None
    assert store.find_subject(ISSUER, "a-1").id == "a"


def test_subjects_persist(tmp_path):
    path = str(tmp_path / "principals.json")
    _store(path=path).add_principal(Principal(id="carol", oidc_subjects=[OidcSubject(issuer=ISSUER, subject="c-1")]))
    assert _store(path=path).find_subject(ISSUER, "c-1").id == "carol"


def test_set_groups_changes_runtime_principal(tmp_path):
    path = str(tmp_path / "principals.json")
    store = _store(path=path)
    store.add_principal(Principal(id="bob", groups=["ops"]))
    _, token = store.create_key("bob")
    updated = store.set_groups("bob", ["ops", "admins"])
    assert updated.groups == ["ops", "admins"]
    assert store.get("bob").groups == ["ops", "admins"]
    principal, _ = store.authenticate(token)
    assert principal.groups == ["ops", "admins"]
    assert _store(path=path).get("bob").groups == ["ops", "admins"]


def test_set_groups_refuses_config_principal():
    with pytest.raises(ValueError):
        _store().set_groups("alice", ["admins"])


def test_set_groups_unknown_principal():
    with pytest.raises(KeyError):
        _store().set_groups("nobody", ["admins"])
