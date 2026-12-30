# Third-party components and licences

Licences read from each project's repository on 30 December 2026. No source code from
these projects is copied into this repository; they are used as running services, as
methodology, or not at all yet.

## OWASP projects

| Project | URL | Licence | How it is used |
| --- | --- | --- | --- |
| OWASP ZAP | https://github.com/zaproxy/zaproxy | Apache-2.0 | Scanner backend, reached over its REST API by `app/scanners/zap.py` (Release 0.2). Not bundled, not modified. |
| OWASP Juice Shop | https://github.com/juice-shop/juice-shop | MIT | Isolated practice target, run from its published container image in the `lab` compose profile. |
| OWASP WSTG | https://github.com/OWASP/wstg | CC BY-SA 4.0 | Methodology reference for the test modules in Release 0.4. No text is reproduced. |
| OWASP ASVS | https://github.com/OWASP/ASVS | CC BY-SA 4.0 | Requirement mapping for findings. No text is reproduced. |
| OWASP Cheat Sheet Series | https://github.com/OWASP/CheatSheetSeries | CC BY-SA 4.0 | Remediation guidance reference. No text is reproduced. |

CC BY-SA material is reference only. If a future release embeds WSTG or ASVS text in
reports, that report inherits the share-alike obligation and this file must say so.

## Runtime libraries

| Component | Licence |
| --- | --- |
| FastAPI | MIT |
| Starlette | BSD-3-Clause |
| Pydantic / pydantic-settings | MIT |
| SQLAlchemy | MIT |
| Alembic | MIT |
| Uvicorn | BSD-3-Clause |
| PyJWT | MIT |
| python-multipart | Apache-2.0 |
| httpx | BSD-3-Clause |
| Next.js, React, React DOM | MIT |
| Tailwind CSS, PostCSS, Autoprefixer | MIT |
| PostgreSQL | PostgreSQL Licence |
| fpdf2 | LGPL-3.0 (used unmodified as a library) |
| uharfbuzz | MIT |
| Amiri font (bundled at `backend/app/reports/assets/Amiri-Regular.ttf`) | SIL Open Font License 1.1 |

Amiri is bundled only to shape and embed Arabic text in PDF reports. It is not modified.
The OFL permits redistribution inside this application; the font keeps its own licence and
its reserved name. Full licence text: https://scripts.sil.org/OFL.

## Nothing else

No vulnerability database, no scraped corpus, no paid data feed. If one is added later
it goes in this table with its licence and its terms of use.
