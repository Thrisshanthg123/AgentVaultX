# AgentVaultX Frontend (Phase 3B Foundation)

Clean, white-and-amber AI-chat-style administrative console for **AgentVaultX** — a secure database access control and audit framework for AI agents.

## Tech Stack

- **React 19** (JavaScript) + **Vite 6**
- **Tailwind CSS 4** (`@tailwindcss/vite`) with centralized theme tokens in `src/index.css`
- **React Router 7**
- **Lucide React** icons & **Recharts**
- **Vitest** + **React Testing Library**

## Getting Started

### 1. Install dependencies

```bash
cd frontend
npm install
```

### 2. Run the development server

Make sure the FastAPI backend is running on `http://localhost:8000`. The Vite development server runs on `http://localhost:5173` and automatically proxies all `/api` requests to `http://localhost:8000`.

```bash
npm run dev
```

### 3. Build for production

```bash
npm run build
```

### 4. Run unit & integration tests

```bash
npm test
```

### 5. Run ESLint

```bash
npm run lint
```

## Security Notes

- **No secrets in the frontend**: All policy evaluations, database credentials, and approval checks are enforced strictly by the FastAPI backend.
- **Session storage**: JWT access tokens are held in memory and mirrored to `sessionStorage` (never `localStorage`) so sessions are scoped to the active browser tab and purged automatically on tab closure, logout, or `401 Unauthorized` responses.
- **Private administrator access**: No public registration or sign-up UI exists. Administrator accounts are provisioned exclusively via the backend bootstrap command (`python -m app.bootstrap_admin`).
