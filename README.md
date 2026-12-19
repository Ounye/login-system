# Login System

A responsive, front-end-only login demo built with plain HTML, CSS, and JavaScript. It includes login, account creation, and a protected dashboard screen, all within one page.

## Features

- Live form validation with field-level error messages.
- Password visibility controls and a live password strength meter.
- Account records stored in `localStorage` with SHA-256 password hashes using the Web Crypto API.
- “Remember me” sessions stored in `localStorage`; temporary sessions use `sessionStorage`.
- Five failed logins trigger a 30-second lockout with a countdown.
- Persistent light/dark mode preference and responsive layout.

## Run it

Open `index.html` in a modern browser. No installation, build step, backend, or network connection is needed. If the browser blocks Web Crypto or storage for local files, serve the folder using a local static web server and open its local URL.

Create an account, then log in with the same email and password. Test “Remember me” by closing and reopening the page; without it, the session ends when the tab closes.

## Important

This is a learning/demo project, not production authentication. A client-side-only app cannot securely protect a dashboard or safely manage user credentials. SHA-256 is used to meet the demo requirements, but production systems should authenticate on a server and store passwords using a dedicated, salted password-hashing algorithm.
