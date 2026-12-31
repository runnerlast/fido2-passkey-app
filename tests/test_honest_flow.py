from tests.fake_authenticator import FakeAuthenticator

def register_user(client, username="alice"):
    auth = FakeAuthenticator()
    options = client.post("/register/options", json={"username": username}).json()
    r = client.post("/register/verify", json=auth.register(options))
    return auth, r

def test_honest_registration(client):
    auth, r = register_user(client)
    assert r.status_code == 200
    assert r.json() == {"status": "registered"}

def test_honest_login(client):
    auth, _ = register_user(client)
    client.cookies.clear()
    options = client.post("/login/options", json={"username": "alice"}).json()
    r = client.post("/login/verify", json=auth.login(options))
    assert r.status_code == 200
    assert client.get("/me").json() == {"username": "alice"}