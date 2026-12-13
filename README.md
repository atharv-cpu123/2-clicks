# PKI Pulse Security Sandbox

PKI Pulse scans local X.509 certificates, summarizes risks, and creates an operator-reviewed remediation plan. It runs on macOS, Windows, and Linux with Python 3.11+; Docker is needed for the local Smallstep CA and certificate issuance workflows.

## Requirements

- Python 3.11 or newer
- Docker Desktop (macOS/Windows) or Docker Engine with the Compose plugin (Linux)
- VS Code is optional; the commands below work in any terminal

## Setup

Run these steps from the repository root. Create a virtual environment and install the Python packages:

### macOS and Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(24))" > init-password.txt
docker compose up -d
python configure_ca_lifetime.py
docker compose restart step-ca
python frontend/server.py
```

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
$password = python -c "import secrets; print(secrets.token_urlsafe(24))"
[System.IO.File]::WriteAllText("init-password.txt", $password.Trim())
docker compose up -d
python .\configure_ca_lifetime.py
docker compose restart step-ca
python .\frontend\server.py
```

If PowerShell blocks virtual-environment activation, run the Python commands with `.venv\Scripts\python.exe` instead.

Open [http://localhost:8000](http://localhost:8000). The API docs are at [http://localhost:8000/docs](http://localhost:8000/docs). The sign-in page is a demo screen and accepts any password; it is not authentication.

## Use

- Choose **Run scan & response** in the dashboard to scan the profile folders (`valid`, `expired`, `expiring-soon`, `self-signed`, and `weak`), calculate risk, and build a plan.
- Generate certificates from the **Generate certificate** page.
- Review remediation proposals before approving any replacement action.
- Run `python run_auto_remediation.py` only when you want the command-line scan and medium-risk remediation workflow.

The local CA stores its state under `ca/`; Docker Compose mounts certificate profiles from the repository root into the CA container. `ca/` is local data. Keep Docker running while using CA-issued generation or replacement workflows.

The CA is available on the Mac at `https://localhost:9001`. The host port is 9001 so this project can run alongside another local CA; commands executed inside the CA container use its internal port 9000.

## Local configuration and data

`.env` and `init-password.txt` are local-only files. `.env.example` is a template; database and AI provider credentials are optional. Do not commit passwords, API keys, private keys, or generated reports. The app binds to `127.0.0.1` and is intended for local development, not direct public deployment.

To stop the app, press Ctrl+C in its terminal. Stop the CA with `docker compose down`. Its local state remains in `ca/` so it can be used again next time.

See [backend/README.md](backend/README.md) for API and optional integrations.
