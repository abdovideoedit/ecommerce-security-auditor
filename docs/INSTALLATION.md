# Installation

## Local, without Docker

Backend (Python 3.11+):

```bash
cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
cp ../.env.example ../.env        # fill ESA_SECRET_KEY
export ESA_DATABASE_URL=sqlite:///./esa.db
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Frontend (Node 20+):

```bash
cd frontend
npm install
API_BASE_URL=http://127.0.0.1:8000 npm run dev
```

Open http://localhost:3000, choose "create account" on the login screen. The first
account becomes the owner of a new organization.

## Local, with Docker

```bash
cp .env.example .env      # set ESA_SECRET_KEY
docker compose up --build
```

Postgres, backend on :8000, frontend on :3000. The isolated lab is a separate profile:

```bash
docker compose --profile lab up juice-shop zap
```

Juice Shop then listens on 127.0.0.1:3001 and ZAP on 127.0.0.1:8080, both bound to
loopback only. Set `ESA_ALLOW_PRIVATE_TARGETS=true` **in that compose environment only**
so the scope guard permits the lab container's private address.

## Render free tier

1. Push the repository to GitHub.
2. New Blueprint from the repository root `render.yaml`, or two web services:
   - backend: root `backend/`, build `pip install -r requirements.txt`,
     start `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - frontend: root `frontend/`, build `npm install && npm run build`,
     start `npm run start`, env `API_BASE_URL=https://<backend>.onrender.com`
3. Environment on the backend: `ESA_ENVIRONMENT=production`, `ESA_SECRET_KEY` (32+ random
   bytes), `ESA_DATABASE_URL` from a Render Postgres instance, `ESA_CORS_ORIGINS` set to
   the frontend URL.
4. Free tier sleeps after inactivity, so the first request after a pause takes ~30s.

What does not run there: Redis, Celery, ZAP. See `ARCHITECTURE.md` for the degradation
table. `/api/v1/capabilities` tells you what the instance thinks it can do.

## Tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest                       # unit + API tests
python3 scripts/smoke_test.py  # live server over a real socket
```

## Troubleshooting: npm install hangs

If `npm install` stalls with no output for minutes on a machine where the home directory
or the project sits on a network mount, the cost is the npm cache, not the registry. Point
the cache at local disk:

```bash
npm install --cache /tmp/npmcache
```

On the build machine used for Release 0.1 this took the install from "never finishes" to
10 seconds, and `next build` then completed in 22 seconds with all 11 routes generated.
