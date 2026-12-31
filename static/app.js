function b64urlToBuffer(value) {
  const pad = "=".repeat((4 - (value.length % 4)) % 4);
  const base64 = (value + pad).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes.buffer;
}

function bufferToB64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let raw = "";
  for (const b of bytes) raw += String.fromCharCode(b);
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function postJson(url, data) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!response.ok) {
    throw new Error("Request failed");
  }
  return response.json();
}

async function register(username) {
  const options = await postJson("/register/options", { username });

  options.challenge = b64urlToBuffer(options.challenge);
  options.user.id = b64urlToBuffer(options.user.id);

  const credential = await navigator.credentials.create({ publicKey: options });

  const payload = {
    id: credential.id,
    rawId: bufferToB64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
      attestationObject: bufferToB64url(credential.response.attestationObject),
      transports: credential.response.getTransports
        ? credential.response.getTransports()
        : [],
    },
  };
  return postJson("/register/verify", payload);
}

async function login(username) {
  const body = username ? { username } : {};
  const options = await postJson("/login/options", body);

  options.challenge = b64urlToBuffer(options.challenge);
  if (options.allowCredentials) {
    options.allowCredentials = options.allowCredentials.map((c) => ({
      ...c,
      id: b64urlToBuffer(c.id),
    }));
  }

  const credential = await navigator.credentials.get({ publicKey: options });

  const payload = {
    id: credential.id,
    rawId: bufferToB64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
      authenticatorData: bufferToB64url(credential.response.authenticatorData),
      signature: bufferToB64url(credential.response.signature),
      userHandle: credential.response.userHandle
        ? bufferToB64url(credential.response.userHandle)
        : null,
    },
  };
  return postJson("/login/verify", payload);
}

async function addPasskey(name) {
  const options = await postJson("/passkeys/options", { name });

  options.challenge = b64urlToBuffer(options.challenge);
  options.user.id = b64urlToBuffer(options.user.id);
  options.excludeCredentials = (options.excludeCredentials || []).map((c) => ({
    ...c,
    id: b64urlToBuffer(c.id),
  }));

  const credential = await navigator.credentials.create({ publicKey: options });

  return postJson("/passkeys/verify", {
    id: credential.id,
    rawId: bufferToB64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
      attestationObject: bufferToB64url(credential.response.attestationObject),
      transports: credential.response.getTransports
        ? credential.response.getTransports()
        : [],
    },
  });
}

function explainError(e) {
  if (e && e.name === "NotAllowedError")
    return "Thao tác bị hủy hoặc hết thời gian chờ. Hãy thử lại và xác nhận trên thiết bị.";
  if (e && e.name === "InvalidStateError")
    return "Thiết bị này đã có passkey cho tài khoản. Hãy dùng thiết bị khác.";
  if (e && e.name === "SecurityError")
    return "Trang không hợp lệ cho passkey. Hãy mở bằng https://localhost:8000.";
  return "Không thực hiện được. Kiểm tra thông tin rồi thử lại.";
}

function show(el, text, kind) {
  el.textContent = text;
  el.className = "msg " + kind;
}