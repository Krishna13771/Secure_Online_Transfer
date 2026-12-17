# ShieldNet transfer encryption

## What is encrypted

LAN and Online transfers encrypt each file in the browser with a fresh 96-bit
nonce and AES-256-GCM. The encrypted payload includes the original filename
and content type, so the server stores only ciphertext under a random opaque
ID. AES-GCM authenticates both the file and its metadata; a wrong key or any
modified ciphertext fails verification and is not downloaded as a file.

The 256-bit key is generated in the browser. It is shared in the URL fragment
after `#`; browsers do not include fragments in HTTP requests. Treat the full
share link as a secret: anyone who gets it can decrypt the session's files.
The encryption key and creator signing key are held in browser session storage
for that tab and are not stored by the server.

## File verification and scanning

New uploads use the `SNENC002` envelope. Before encryption, the sender's browser
computes a SHA-256 digest of the original file. It encrypts the file and its
metadata with AES-256-GCM, then signs the encrypted envelope with the session
creator's ECDSA P-256 key. The browser verifies the creator signature and
AES-GCM authentication when a receiver downloads a file, then verifies the
plaintext SHA-256 digest before saving it. The server independently checks the
envelope signature and only accepts uploads from the session creator. Receivers
can download but cannot upload. Share the complete link only with the intended
receiver; the link contains the encryption key and signing public key, and the
signature establishes consistency with that key, not the creator's real-world
identity.

The sender's device scans each original file locally with ClamAV before
encryption. This preserves end-to-end encryption because the ShieldNet server
receives ciphertext only. On Windows, install ClamAV once on each sending
device, then start the scanner launcher from the project directory with the
exact HTTPS origin used in the browser:

```powershell
winget install --id Cisco.ClamAV --exact
.\start_scan_helper.ps1 -Origin https://192.168.1.41:5000
```

Replace the example IP with the server's current LAN IP. The launcher updates
ClamAV signatures, starts a loopback-only daemon and helper, and stops the
daemon when the helper exits. Keep its PowerShell window open while uploading.
For other platforms, configure and run ClamAV's `clamd` on
`127.0.0.1:3310`, then run `python scan_helper.py --origin "https://<server-ip>:5000"`.
The helper accepts requests only from the configured HTTPS origin. Uploads fail
closed if the scanner is unavailable, rejects a file, or the file exceeds the
scan limit.

File contents are encrypted before server-side storage, but this does not add
separate disk/database encryption for session metadata or other application
data. Existing uploads made before this format change are not retroactively
signed or digest-verified.

The server can still observe session details, participants, connection
addresses, transfer times, and approximate encrypted file sizes. Existing
files uploaded before this change are not retroactively encrypted.

## HTTPS is required

Browser encryption is disabled unless the page is a secure origin. Do not use
plain `http://<LAN-IP>:5000` for transfers. The sender and every receiver must
open ShieldNet using HTTPS with a certificate they trust. The web application
and its client-side JavaScript must also be trusted; a malicious or compromised
site could serve modified JavaScript that reads the key.

### Trusted HTTPS for a local network

Install `mkcert` on the computer running ShieldNet. In an elevated or
appropriately configured PowerShell terminal, install its local CA and create
a certificate containing the current LAN IP:

```powershell
$certDir = Join-Path $env:LOCALAPPDATA "ShieldNet\certs"
New-Item -ItemType Directory -Force -Path $certDir | Out-Null
mkcert -install
mkcert -cert-file (Join-Path $certDir "shieldnet-cert.pem") -key-file (Join-Path $certDir "shieldnet-key.pem") 192.168.1.41 localhost 127.0.0.1
$env:SHIELDNET_TLS_CERT = (Join-Path $certDir "shieldnet-cert.pem")
$env:SHIELDNET_TLS_KEY = (Join-Path $certDir "shieldnet-key.pem")
$env:SESSION_COOKIE_SECURE = "true"
python app.py
```

Replace `192.168.1.41` with the server computer's current LAN IP. Open the
printed `https://` address from every device. Each receiving device must trust
the mkcert root CA. The public DER certificate is saved as
`%LOCALAPPDATA%\ShieldNet\certs\shieldnet-root-ca.cer`. Copy only that `.cer`
file to each receiving device using a trusted method, then import it into that
device's current-user Trusted Root store from PowerShell:

```powershell
Import-Certificate -FilePath "$HOME\Downloads\shieldnet-root-ca.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

Restart the receiving browser after importing the certificate.
**Never copy or share `rootCA-key.pem`.**
If the LAN IP changes, generate a new certificate for the new IP.

On a trusted home network, mark the Windows Wi-Fi network as Private and allow
TCP port 5000 through Windows Firewall for the Private profile. Do not expose
this development server on public networks.

```powershell
New-NetFirewallRule -DisplayName "ShieldNet HTTPS TCP 5000" -Direction Inbound -LocalPort 5000 -Protocol TCP -Action Allow -Profile Private
```

The certificate and private key are kept under `%LOCALAPPDATA%\ShieldNet\certs`
in this example, outside the project. Keep the private key out of source
control and do not send it to receivers.

### Hosted deployment

Terminate TLS with a valid certificate at the hosting platform or reverse
proxy, and set `SESSION_COOKIE_SECURE=true`. Do not expose Flask's development
server (`debug=True`) directly to the Internet; use a production WSGI server
behind the HTTPS proxy.

## Limitations

This protects file contents and filenames from being read or silently modified
in server-side storage and lets receivers verify the signed upload and plaintext
digest. It does not protect a device/browser that is already compromised, secure
the account/session password, provide independent identity proof for the
creator, or hide traffic metadata. Keep share links private and use HTTPS on
every device.

## Tests

Run the focused checks from the project directory:

```powershell
python -m unittest discover -s tests -v
node --test tests\e2ee.test.cjs
```
