# Backend and API

The FastAPI application serves the frontend and calls the scanner, risk analyst, responder, certificate generator, and local remediation tools. Follow the cross-platform setup in the [project README](../README.md) to install dependencies, initialize the local CA, and start the app.

The API is available at `http://localhost:8000`; interactive API documentation is at `/docs`.

## Optional integrations

PostgreSQL storage is disabled by default. To enable it, add a valid `DATABASE_URL` to the root `.env`, restart the backend, and check `/api/db-health`.

AI explanations are also optional. Set `LLM_PROVIDER` and the matching API key in `.env` (`GEMINI_API_KEY` or `OPENROUTER_API_KEY`). Keys stay on the server and must not be placed in frontend code or committed to Git. The explanation feature does not approve or execute remediation.

## Main routes

- `GET /api/dashboard`, `GET /api/certificates`, `GET /api/certificates/{name}/status`
- `POST /api/certificates/delete` deletes a scanned certificate and its matching local private key after confirmation in the UI
- `POST /api/scan` runs scanner, analyst, and responder plan generation
- `POST /api/analysis` runs the risk analyst
- `POST /api/certificates/generate` accepts a certificate profile
- `POST /api/remediation/approval` records an approval decision
- `POST /api/remediation/auto-medium` runs medium-risk replacement
- `POST /api/remediation/{name}/dry-run` runs the responder's approved dry run

The frontend login is a demo and is not production authentication. The API binds to localhost. General-purpose automatic revocation is not available; revocation is restricted to the dedicated test fixture.
