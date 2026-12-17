const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

const storage = new Map();
global.document = {
  createElement() {
    return { type: "", name: "", value: "" };
  }
};
global.window = {
  isSecureContext: true,
  crypto: webcrypto,
  sessionStorage: {
    getItem: key => storage.get(key) || null,
    setItem: (key, value) => storage.set(key, value),
    removeItem: key => storage.delete(key)
  },
  location: {
    hash: "",
    pathname: "/",
    search: "",
    origin: "https://shieldnet.test"
  },
  history: {
    replaceState(_state, _title, url) {
      const location = new URL(url, window.location.origin);
      window.location.pathname = location.pathname;
      window.location.search = location.search;
      window.location.hash = location.hash;
    }
  },
  setTimeout
};

const scriptPath = path.join(__dirname, "..", "app", "static", "js", "e2ee.js");
vm.runInThisContext(fs.readFileSync(scriptPath, "utf8"), { filename: scriptPath });

test("AES-GCM, SHA-256, and creator signatures protect encrypted files", async () => {
  const encryptionKey = await webcrypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  const signingKeys = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const sessionContext = {
    encryptionKey,
    signingPrivateKey: signingKeys.privateKey,
    signingPublicKey: signingKeys.publicKey
  };
  const file = new Blob(["private file contents"], { type: "text/plain" });
  Object.defineProperties(file, {
    name: { value: "private-name.txt" },
    lastModified: { value: 123 }
  });

  const encrypted = await window.ShieldNetCrypto.encryptFile(file, sessionContext);
  assert.equal(Buffer.from(encrypted.slice(0, 8)).toString(), "SNENC002");
  assert.equal(Buffer.from(encrypted).includes(Buffer.from("private-name.txt")), false);

  const decrypted = await window.ShieldNetCrypto.decryptFile(encrypted.buffer, sessionContext);
  assert.equal(decrypted.name, "private-name.txt");
  assert.equal(await decrypted.blob.text(), "private file contents");

  const tampered = encrypted.slice();
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(
    window.ShieldNetCrypto.decryptFile(tampered.buffer, sessionContext),
    /Digital signature verification failed/
  );
});

test("the fragment share key survives join navigation without entering the query", async () => {
  storage.clear();
  let submitHandler;
  const form = {
    dataset: {},
    addEventListener(_event, handler) {
      submitHandler = handler;
    },
    querySelector() {
      return null;
    },
    appendChild() {},
    submit() {
      this.submitted = true;
    }
  };
  window.ShieldNetCrypto.createKeyForForm(form);
  let prevented = false;
  await submitHandler({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(form.submitted, true);

  const senderContext = await window.ShieldNetCrypto.getSessionKey("sender-test");
  const senderLink = new URL(window.ShieldNetCrypto.createShareLink("sender-test", "/lan/join"));
  assert.equal(senderLink.search, "");
  assert.match(senderLink.hash, /^#[A-Za-z0-9_-]+$/);
  assert.ok(senderContext.signingPrivateKey);
  const onlineLink = new URL(window.ShieldNetCrypto.createShareLink(
    "sender-test",
    "/online/join?token=public-session-id"
  ));
  assert.equal(onlineLink.searchParams.get("token"), "public-session-id");
  assert.equal(onlineLink.hash, senderLink.hash);

  window.location.hash = senderLink.hash;
  window.location.pathname = senderLink.pathname;
  window.location.search = senderLink.search;
  assert.equal(await window.ShieldNetCrypto.captureLinkKey(), true);
  assert.equal(window.location.hash, "");
  const receiverContext = await window.ShieldNetCrypto.getSessionKey("receiver-test");
  const receiverLink = window.ShieldNetCrypto.createShareLink("receiver-test", "/lan/join");
  assert.equal(new URL(receiverLink).hash, senderLink.hash);
  assert.ok(receiverContext.encryptionKey);
  assert.equal(receiverContext.signingPrivateKey, null);
  assert.equal(storage.has("shieldnet.e2ee.pending"), false);
});

test("encryption fails closed outside a secure browser context", async () => {
  window.isSecureContext = false;
  await assert.rejects(
    window.ShieldNetCrypto.getSessionKey("insecure-test"),
    /requires HTTPS/
  );
  window.isSecureContext = true;
});

test("uploads fail closed when the local malware scanner is unavailable", async () => {
  const originalFetch = global.fetch;
  global.fetch = async () => {
    throw new Error("helper unavailable");
  };
  await assert.rejects(
    window.ShieldNetCrypto.scanFile(new Blob(["payload"])),
    /Local ClamAV scan failed or is unavailable/
  );
  global.fetch = originalFetch;
});
