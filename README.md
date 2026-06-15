# Local Event Discovery Backend

This backend matches the React frontend in `FRONTEND11.zip`. The frontend already calls `http://localhost:5000`, so this server uses port `5000` by default.

## Run

```bash
cd outputs/backend
npm start
```

No install step is required because this backend uses only built-in Node.js modules. Use Node.js 18 or newer.

## Frontend connection

Your frontend already has this in `src/services/api.js`:

```js
baseURL: 'http://localhost:5000'
```

Start this backend first, then run the Vite frontend:

```bash
npm run dev
```

## Routes

- `GET /health` - API health check.
- `GET /events` - returns the event list expected by the frontend.
- `GET /events/:id` - returns one event.
- `POST /register` - creates a user and returns `{ token, user }`.
- `POST /login` - logs in and returns `{ token, user }`.
- `GET /profile` - returns `{ user }`, requires `Authorization: Bearer <token>`.
- `POST /events` - creates an event, requires an Organizer token.
- `POST /events/:id/register` - registers the logged-in user for an event.
- `GET /me/registrations` - lists the logged-in user's registrations.
- `POST /events/:id/checkin` - checks in an attendee, requires an Organizer token.

## Example requests

Register:

```bash
curl -X POST http://localhost:5000/register \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"Test User\",\"email\":\"test@example.com\",\"password\":\"secret123\",\"role\":\"User\"}"
```

Login:

```bash
curl -X POST http://localhost:5000/login \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"test@example.com\",\"password\":\"secret123\"}"
```

## Data storage

Runtime data is written to `data-store/` next to this README:

- `users.json`
- `events.json`
- `registrations.json`

For a real production app, replace this JSON storage with MongoDB, PostgreSQL, or another database.
