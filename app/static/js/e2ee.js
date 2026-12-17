(function () {
  "use strict";

  const MAGIC = new TextEncoder().encode("SNENC002");
  const PENDING_KEY = "shieldnet.e2ee.pending";
  const SESSION_KEY_PREFIX = "shieldnet.e2ee.session.";
  const sessionKeys = new Map();

  function requireSecureContext() {
    if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
      throw new Error("End-to-end encryption requires HTTPS with a trusted certificate on this device.");
    }
  }

  function encodeBase64Url(bytes) {
    let binary = "";
    bytes.forEach(function (byte) {
      binary += String.fromCharCode(byte);
    });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function decodeBase64Url(value) {
    if (!/^[A-Za-z0-9_-]+$/.test(value)) {
      throw new Error("The encryption key in the link is invalid.");
    }
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
    return Uint8Array.from(binary, function (character) {
      return character.charCodeAt(0);
    });
  }

  async function importKey(encodedKey) {
    requireSecureContext();
    const rawKey = decodeBase64Url(encodedKey);
    if (rawKey.byteLength !== 32) {
      throw new Error("The encryption key in the link is invalid.");
    }
    return window.crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  async function importSigningPublicKey(encodedKey) {
    const rawKey = decodeBase64Url(encodedKey);
    return window.crypto.subtle.importKey(
      "spki",
      rawKey,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
  }

  async function importSigningPrivateKey(encodedKey) {
    if (!encodedKey) {
      return null;
    }
    return window.crypto.subtle.importKey(
      "pkcs8",
      decodeBase64Url(encodedKey),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    );
  }

  function encodeSharePayload(payload) {
    return encodeBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  }

  async function decodeSharePayload(encodedPayload) {
    const json = new TextDecoder().decode(decodeBase64Url(encodedPayload));
    const payload = JSON.parse(json);
    if (
      !payload ||
      payload.version !== 2 ||
      typeof payload.encryptionKey !== "string" ||
      typeof payload.signingPublicKey !== "string"
    ) {
      throw new Error("The encrypted share link is invalid or outdated.");
    }
    const key = await importKey(payload.encryptionKey);
    const signingPublicKey = await importSigningPublicKey(payload.signingPublicKey);
    return {
      version: 2,
      encryptionKey: payload.encryptionKey,
      signingPublicKey: payload.signingPublicKey,
      key: key,
      signingPublicCryptoKey: signingPublicKey
    };
  }

  function clearUrlFragment() {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }

  async function captureLinkKey() {
    requireSecureContext();
    const encodedPayload = window.location.hash.slice(1);
    if (!encodedPayload) {
      window.sessionStorage.removeItem(PENDING_KEY);
      return false;
    }
    const payload = await decodeSharePayload(encodedPayload);
    window.sessionStorage.setItem(PENDING_KEY, JSON.stringify({
      version: payload.version,
      encryptionKey: payload.encryptionKey,
      signingPublicKey: payload.signingPublicKey
    }));
    clearUrlFragment();
    return true;
  }

  function createKeyForForm(form, errorElement) {
    form.addEventListener("submit", async function (event) {
      if (form.dataset.encryptionPrepared === "true") {
        return;
      }
      event.preventDefault();
      try {
        requireSecureContext();
        const keyBytes = window.crypto.getRandomValues(new Uint8Array(32));
        const signingKeys = await window.crypto.subtle.generateKey(
          { name: "ECDSA", namedCurve: "P-256" },
          true,
          ["sign", "verify"]
        );
        const signingPrivateKey = encodeBase64Url(
          new Uint8Array(await window.crypto.subtle.exportKey("pkcs8", signingKeys.privateKey))
        );
        const signingPublicKey = encodeBase64Url(
          new Uint8Array(await window.crypto.subtle.exportKey("spki", signingKeys.publicKey))
        );
        const pending = {
          version: 2,
          encryptionKey: encodeBase64Url(keyBytes),
          signingPublicKey: signingPublicKey,
          signingPrivateKey: signingPrivateKey
        };
        window.sessionStorage.setItem(PENDING_KEY, JSON.stringify(pending));
        let publicKeyField = form.querySelector('input[name="signer_public_key"]');
        if (!publicKeyField) {
          publicKeyField = document.createElement("input");
          publicKeyField.type = "hidden";
          publicKeyField.name = "signer_public_key";
          form.appendChild(publicKeyField);
        }
        publicKeyField.value = signingPublicKey;
        form.dataset.encryptionPrepared = "true";
        form.submit();
      } catch (error) {
        if (errorElement) {
          errorElement.textContent = error.message;
        }
      }
    });
  }

  function requireLinkKeyForForm(form, errorElement) {
    form.addEventListener("submit", function (event) {
      if (!window.sessionStorage.getItem(PENDING_KEY)) {
        event.preventDefault();
        if (errorElement) {
          errorElement.textContent = "Open the complete encrypted share link from the sender before joining.";
        }
      }
    });
  }

  async function getSessionKey(sessionId) {
    requireSecureContext();
    if (sessionKeys.has(sessionId)) {
      return sessionKeys.get(sessionId).key;
    }
    const pendingValue = window.sessionStorage.getItem(PENDING_KEY);
    const storedValue = pendingValue || window.sessionStorage.getItem(SESSION_KEY_PREFIX + sessionId);
    if (!storedValue) {
      throw new Error("Encryption key unavailable. Reopen the sender's complete encrypted share link.");
    }
    let payload;
    try {
      payload = JSON.parse(storedValue);
    } catch (error) {
      throw new Error("The session encryption data is invalid. Create a new transfer session.");
    }
    if (
      !payload ||
      payload.version !== 2 ||
      typeof payload.encryptionKey !== "string" ||
      typeof payload.signingPublicKey !== "string"
    ) {
      throw new Error("The session encryption data is invalid. Create a new transfer session.");
    }
    const sessionContext = {
      encryptionKey: await importKey(payload.encryptionKey),
      signingPublicKey: await importSigningPublicKey(payload.signingPublicKey),
      signingPublicKeyEncoded: payload.signingPublicKey,
      signingPrivateKey: await importSigningPrivateKey(payload.signingPrivateKey),
      encodedPayload: encodeSharePayload({
        version: 2,
        encryptionKey: payload.encryptionKey,
        signingPublicKey: payload.signingPublicKey
      })
    };
    if (pendingValue) {
      window.sessionStorage.removeItem(PENDING_KEY);
      window.sessionStorage.setItem(SESSION_KEY_PREFIX + sessionId, storedValue);
    }
    sessionKeys.set(sessionId, sessionContext);
    return sessionContext;
  }

  function createFileId() {
    const bytes = window.crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, function (byte) {
      return byte.toString(16).padStart(2, "0");
    }).join("");
  }

  async function encryptFile(file, sessionContext) {
    if (!sessionContext.signingPrivateKey) {
      throw new Error("Only the session creator can sign and upload files.");
    }
    const content = new Uint8Array(await file.arrayBuffer());
    const digest = new Uint8Array(await window.crypto.subtle.digest("SHA-256", content));
    const metadata = new TextEncoder().encode(JSON.stringify({
      name: file.name,
      type: file.type || "application/octet-stream",
      lastModified: file.lastModified,
      sha256: Array.from(digest, function (byte) {
        return byte.toString(16).padStart(2, "0");
      }).join("")
    }));
    const plaintext = new Uint8Array(4 + metadata.length + content.length);
    new DataView(plaintext.buffer).setUint32(0, metadata.length);
    plaintext.set(metadata, 4);
    plaintext.set(content, 4 + metadata.length);

    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv, additionalData: MAGIC, tagLength: 128 },
      sessionContext.encryptionKey,
      plaintext
    ));
    const unsignedEnvelope = new Uint8Array(MAGIC.length + iv.length + ciphertext.length);
    unsignedEnvelope.set(MAGIC, 0);
    unsignedEnvelope.set(iv, MAGIC.length);
    unsignedEnvelope.set(ciphertext, MAGIC.length + iv.length);
    const signature = new Uint8Array(await window.crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      sessionContext.signingPrivateKey,
      unsignedEnvelope
    ));
    if (signature.length !== 64) {
      throw new Error("This browser returned an unsupported digital signature format.");
    }
    const envelope = new Uint8Array(unsignedEnvelope.length + signature.length);
    envelope.set(unsignedEnvelope, 0);
    envelope.set(signature, unsignedEnvelope.length);
    return envelope;
  }

  async function decryptFile(envelopeBuffer, sessionContext) {
    const envelope = new Uint8Array(envelopeBuffer);
    const signatureLength = 64;
    if (envelope.length < MAGIC.length + 12 + 16 + 4 + signatureLength) {
      throw new Error("This file is not a valid encrypted ShieldNet file.");
    }
    for (let index = 0; index < MAGIC.length; index += 1) {
      if (envelope[index] !== MAGIC[index]) {
        throw new Error("This file is not a valid encrypted ShieldNet file.");
      }
    }

    const signedLength = envelope.length - signatureLength;
    const signatureValid = await window.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      sessionContext.signingPublicKey,
      envelope.slice(signedLength),
      envelope.slice(0, signedLength)
    );
    if (!signatureValid) {
      throw new Error("Digital signature verification failed. This file was not signed by the session creator.");
    }

    const iv = envelope.slice(MAGIC.length, MAGIC.length + 12);
    let plaintext;
    try {
      plaintext = new Uint8Array(await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv, additionalData: MAGIC, tagLength: 128 },
        sessionContext.encryptionKey,
        envelope.slice(MAGIC.length + 12, signedLength)
      ));
    } catch (error) {
      throw new Error("Integrity check failed. The key is wrong or the file was modified.");
    }

    const metadataLength = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0);
    if (metadataLength > plaintext.length - 4) {
      throw new Error("The encrypted file metadata is invalid.");
    }
    let metadata;
    try {
      metadata = JSON.parse(new TextDecoder().decode(plaintext.slice(4, 4 + metadataLength)));
    } catch (error) {
      throw new Error("The encrypted file metadata is invalid.");
    }
    if (!metadata || typeof metadata.name !== "string" || typeof metadata.type !== "string") {
      throw new Error("The encrypted file metadata is invalid.");
    }
    if (!/^[a-f0-9]{64}$/.test(metadata.sha256 || "")) {
      throw new Error("The encrypted file SHA-256 digest is missing or invalid.");
    }
    const fileContent = plaintext.slice(4 + metadataLength);
    const actualDigest = new Uint8Array(await window.crypto.subtle.digest("SHA-256", fileContent));
    const actualDigestHex = Array.from(actualDigest, function (byte) {
      return byte.toString(16).padStart(2, "0");
    }).join("");
    if (actualDigestHex !== metadata.sha256) {
      throw new Error("SHA-256 verification failed. The file contents do not match the signed digest.");
    }
    return {
      blob: new Blob([fileContent], { type: metadata.type }),
      name: metadata.name
    };
  }

  async function uploadFile(file, url, key) {
    await scanFile(file);
    const encrypted = await encryptFile(file, key);
    const fileId = createFileId();
    const formData = new FormData();
    formData.append("file_id", fileId);
    formData.append("signer_public_key", key.signingPublicKeyEncoded);
    formData.append("file", new Blob([encrypted], { type: "application/octet-stream" }), "encrypted.bin");
    const response = await fetch(url, { method: "POST", body: formData, credentials: "same-origin" });
    if (!response.ok) {
      const result = await response.json().catch(function () { return {}; });
      throw new Error(result.error || "Encrypted upload failed.");
    }
    return fileId;
  }

  async function scanFile(file) {
    let response;
    try {
      response = await fetch("http://127.0.0.1:8765/scan", {
        method: "POST",
        mode: "cors",
        credentials: "omit",
        headers: { "Content-Type": "application/octet-stream" },
        body: file
      });
    } catch (error) {
      throw new Error("Local ClamAV scan failed or is unavailable. Start the ShieldNet scan helper before uploading.");
    }
    const result = await response.json().catch(function () { return {}; });
    if (!response.ok || result.status !== "clean") {
      throw new Error(result.error || "The file did not pass the local ClamAV scan.");
    }
  }

  async function downloadFile(url, key) {
    const response = await fetch(url, { credentials: "same-origin" });
    if (!response.ok) {
      throw new Error("Could not download the encrypted file.");
    }
    const result = await decryptFile(await response.arrayBuffer(), key);
    const objectUrl = URL.createObjectURL(result.blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = result.name;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(function () {
      URL.revokeObjectURL(objectUrl);
    }, 1000);
  }

  function forgetSessionKey(sessionId) {
    sessionKeys.delete(sessionId);
    window.sessionStorage.removeItem(SESSION_KEY_PREFIX + sessionId);
  }

  function createShareLink(sessionId, path) {
    const sessionContext = sessionKeys.get(sessionId);
    if (!sessionContext) {
      throw new Error("Encryption key unavailable. Reopen or recreate this session.");
    }
    const shareUrl = new URL(path, window.location.origin);
    shareUrl.hash = sessionContext.encodedPayload;
    return shareUrl.href;
  }

  window.ShieldNetCrypto = {
    captureLinkKey: captureLinkKey,
    createKeyForForm: createKeyForForm,
    requireLinkKeyForForm: requireLinkKeyForForm,
    getSessionKey: getSessionKey,
    encryptFile: encryptFile,
    decryptFile: decryptFile,
    scanFile: scanFile,
    uploadFile: uploadFile,
    downloadFile: downloadFile,
    forgetSessionKey: forgetSessionKey,
    createShareLink: createShareLink
  };
})();
