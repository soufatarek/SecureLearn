# API description and Postman collections (D40)

| File | What it is |
|---|---|
| `openapi.yaml` | OpenAPI 3 description of every `api/v1/` route, generated offline from the code (drf-spectacular, dev dependency only). No schema URL is served in any environment. |
| `SecureLearn.postman_collection.json` | Generated from `openapi.yaml` (see below) with openapi-to-postmanv2 6.4.6 in a Node 22 container on 2026-12-05: 169 requests, schema v2.1.0. Imported by file only; it has not been run request by request (it holds placeholder values). |
| `SecureLearn-security-flows.postman_collection.json` | Hand-written session, token and IDOR checks (16 requests with test scripts). |
| `SecureLearn-local.postman_environment.json` | Variables `base_url`, `email`, `password`, `totp`, `other_student_id`. All blank: **nothing secret is committed**; fill them in Postman only. |

## Regenerate the OpenAPI file

```sh
cd backend
DJANGO_SETTINGS_MODULE=config.settings.schema .venv/Scripts/python manage.py spectacular --file ../docs/api/openapi.yaml --validate
```

`--validate` exits 0. The generator still prints introspection messages because the views are plain `APIView`s without
serializer classes (runtime code carries no `@extend_schema` decorators by decision D40): **174 warnings (115 unique)
and 428 errors (86 unique) at the last run**, all of the kind "unable to guess serializer" or "could not resolve
authenticator". They only mean that those operations have no request or response body schema in the file; the paths,
methods, path parameters and security schemes are complete. `backend/apps/core/tests/test_openapi_schema.py` checks that
every `api/v1/` URL pattern appears as a path. `health/` is a plain Django view, so `config/settings/schema.py` adds it
through a post-processing hook.

## Generate the Postman collection from the OpenAPI file

```sh
npx --yes openapi-to-postmanv2@6.4.6 -s docs/api/openapi.yaml -o docs/api/SecureLearn.postman_collection.json -p
```

## Run the security-flow collection

1. Start the local stack and seed it with TOTP (README.md, quick start). Pick a staff account, for example
   `registrar@demo.securelearn.invalid`; its TOTP secret is printed by the seed command. Put the secret into any
   authenticator (or `python -c "import pyotp; print(pyotp.TOTP('<secret>').now())"`).
2. Import the collection and the environment. Set `base_url` to `https://localhost:8443` (turn off SSL verification
   in Postman settings for the self-signed certificate), `email`, `password`, `totp` (a fresh six-digit code) and
   `other_student_id` (the id of any student other than the signed-in user; the staff account is refused anyway).
3. Run the collection once in the runner, in order. The `totp` code is used twice (steps 3 and 12): a code can only be
   used once, so set a fresh one before step 12 (or run steps 1 to 9 and 10 to 16 as two runs).

What it proves: `me` works with session cookie plus bearer (4); refresh rotates and returns a new token (5, 6);
another student's transcript is refused (7); logout ends the session and the old bearer then gets 401 (8, 9); after a
fresh sign-in, replaying a refresh cookie that is two rotations old revokes the whole token family with
`refresh_reuse` (15) and the newest token is refused too (16). Replaying the immediately previous cookie is a benign
lost-response retry within the 30 s grace window (D32), so the test replays the oldest one.

The pre-request script fetches a fresh CSRF token before every unsafe request (Django rotates it when a session starts
or ends) and sends `Origin: {{base_url}}`; it adds `Authorization: Bearer` everywhere except csrf, login, refresh and
the replay step. The security-flow collection was run headlessly with newman (`postman/newman:6-alpine`) against the isolated load-test project on 2026-12-05; the report is in `docs/evidence/dast/2026-12-05/newman/`. It has not been run inside the Postman desktop application.
