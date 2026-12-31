import json

from sqlalchemy import select, update

from app.config import ORIGIN
from app.database import SessionLocal
from app.limiter import limiter
from app.models import AuditLog, Challenge
from tests.fake_authenticator import b64url, unb64url
from tests.test_honest_flow import register_user

WRONG_CODE = "AAAA-AAAA-AAAA-AAAA"


# Helpers

def last_log_detail():
    with SessionLocal() as db:
        row = db.scalars(select(AuditLog).order_by(AuditLog.id.desc())).first()
        return row.event_type, row.success, row.detail


def login_options(client, username="alice"):
    client.cookies.clear()
    return client.post("/login/options", json={"username": username}).json()


def recover(client, code):
    return client.post("/recovery/verify", json={"username": "alice", "code": code})


def user_with_codes(client, username="alice"):
    auth, _ = register_user(client, username)
    codes = client.post("/recovery/codes").json()["codes"]
    return auth, codes


def client_data(response):
    return unb64url(response["response"]["clientDataJSON"]).decode()


def sign_count(response):
    data = unb64url(response["response"]["authenticatorData"])
    return int.from_bytes(data[33:37], "big")


# Attack scenarios (KB = row in Table 3.3)

def test_kb1_wrong_origin(client):
    auth, _ = register_user(client)
    options = login_options(client)

    # response produced as if the page were a phishing site
    response = auth.login(options, origin="https://evil.example")
    print("clientDataJSON:", client_data(response))
    r = client.post("/login/verify", json=response)

    assert r.status_code == 401
    _, success, detail = last_log_detail()
    assert success is False
    assert detail.startswith("verification failed")


def test_kb3_replay(client):
    auth, _ = register_user(client)
    response = auth.login(login_options(client))

    first = client.post("/login/verify", json=response)
    print("REQUEST 1:", first.request.content.decode())
    assert first.status_code == 200

    # attacker resends the recorded response
    replay = client.post("/login/verify", json=response)
    print("REQUEST 2:", replay.request.content.decode())

    assert first.request.content == replay.request.content
    assert replay.status_code == 401
    assert replay.json() == {"detail": "Login failed"}
    assert last_log_detail() == (
        "login", False, "challenge unknown, used, expired or wrong purpose")


def test_kb4_expired_challenge(client):
    auth, _ = register_user(client)
    options = login_options(client)
    with SessionLocal() as db:
        db.execute(update(Challenge).where(Challenge.purpose == "login")
                   .values(expires_at=Challenge.created_at))
        db.commit()

    r = client.post("/login/verify", json=auth.login(options))

    assert r.status_code == 401
    assert last_log_detail()[1] is False


def test_kb5_credential_of_another_user(client):
    register_user(client, "alice")
    auth_b, _ = register_user(client, "bob")

    # challenge issued for alice, but bob's authenticator signs it
    options = login_options(client, "alice")
    response = auth_b.login(options)
    print("alice's credential id (allowed):", options["allowCredentials"][0]["id"])
    print("bob's credential id (sent):     ", response["id"])
    r = client.post("/login/verify", json=response)

    assert r.status_code == 401
    assert last_log_detail() == (
        "login", False, "credential belongs to a different user")


def test_kb6_counter_rollback(client):
    auth, _ = register_user(client)
    response = auth.login(login_options(client))
    print("original signCount sent:", sign_count(response))
    assert client.post("/login/verify", json=response).status_code == 200

    # a clone with an old counter value signs a new challenge
    options = login_options(client)
    auth.sign_count = 0  # next login() sends 1, equal to the stored value
    response = auth.login(options)
    print("signCount sent:", sign_count(response))
    r = client.post("/login/verify", json=response)

    assert r.status_code == 401
    assert last_log_detail()[1] is False


def test_kb7_tampered_client_data(client):
    auth, _ = register_user(client)
    response = auth.login(login_options(client))

    data = json.loads(client_data(response))
    data["crossOrigin"] = True  # change one field after signing
    response["response"]["clientDataJSON"] = b64url(json.dumps(data).encode())
    print("clientDataJSON:", client_data(response))
    r = client.post("/login/verify", json=response)

    assert r.status_code == 401
    assert last_log_detail()[1] is False


def test_kb8_foreign_origin(client):
    r = client.post("/login/options", json={"username": "alice"},
                    headers={"Origin": "https://evil.example"})
    print("Origin sent:   ", r.request.headers["origin"])
    print("Origin allowed:", ORIGIN)
    print("request body:  ", r.request.content.decode())
    assert r.status_code == 403
    assert r.json() == {"detail": "Forbidden"}


def test_kb9_account_lockout_after_failures(client):
    limiter.enabled = False  # isolate the per-account rule from the per-IP rule
    try:
        _, codes = user_with_codes(client)
        client.cookies.clear()
        for _ in range(10):
            assert recover(client, WRONG_CODE).status_code == 401

        # account is now locked: even a correct code is refused
        assert recover(client, codes[0]).status_code == 401
        assert last_log_detail() == ("recovery", False, "too many failed attempts")
    finally:
        limiter.enabled = True


def test_kb10_ip_rate_limit(client):
    statuses = [recover(client, WRONG_CODE).status_code for _ in range(6)]
    assert statuses[-1] == 429


def test_kb11_recovery_session_is_restricted(client):
    _, codes = user_with_codes(client)
    client.cookies.clear()
    assert recover(client, codes[0]).status_code == 200

    # the recovery session must be refused by every full-session endpoint
    assert client.get("/me").status_code == 403
    assert client.get("/passkeys").status_code == 403
    assert client.post("/recovery/codes").status_code == 403
    assert client.post("/logout").status_code == 403
    assert client.delete("/passkeys/1").status_code == 403
    # the only thing it may do is start adding a passkey
    assert client.post("/passkeys/options", json={"name": "Mới"}).status_code == 200


def test_kb12_recovery_code_single_use(client):
    _, codes = user_with_codes(client)
    client.cookies.clear()
    first = recover(client, codes[0])
    print("original request:", first.request.content.decode())
    assert first.status_code == 200

    client.cookies.clear()
    second = recover(client, codes[0])
    print("reused request:", second.request.content.decode())
    assert second.status_code == 401