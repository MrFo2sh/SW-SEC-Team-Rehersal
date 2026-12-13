# SW-SEC Team Rehearsal: practice CTF

Five deliberately vulnerable web apps from the software security course (the team CTF rehearsal, December 2026).
Each app hides **15 flags**, connected in a chain: every step is reached from something you found before (a link, the
API docs, a leaked file, a binary). No blind guessing is needed.

| App | Folder | With Docker Compose |
| --- | --- | --- |
| Nimbus | `broken-5-ctfw-nimbus` | http://localhost:4001 |
| Flux | `broken-5-ctfw-flux` | http://localhost:4002 |
| Orbit | `broken-5-ctfw-orbit` | http://localhost:4003 |
| Vertex | `broken-5-ctfw-vertex` | http://localhost:4004 |
| Quill | `broken-5-ctfw-quill` | http://localhost:4005 |

The five apps are built the same way with different data, accounts and secrets: solve one, then try another
without notes.

## Rules

- **Black box.** Do not read the apps' source code: it is the answer key. Attack the running app from your browser
  and your tools, as you would a real target.
- Attack only the app running on your own computer.
- Work alone or as a team (on exam day a team of up to 4 shared one app).

## Start

**With Docker** (recommended):

```sh
git clone https://github.com/MrFo2sh/SW-SEC-Team-Rehersal.git
cd SW-SEC-Team-Rehersal
docker compose up -d --build          # all five; or one: docker compose up -d --build nimbus
```

Stop: `docker compose down`. Start an app over from scratch (all its data back to the start):
`docker compose restart nimbus`.

**Without Docker** (Node.js 18 or later), one app per terminal:

```sh
cd broken-5-ctfw-nimbus
npm install
PORT=4001 node -r ../local-only.js server.js     # Windows PowerShell: $env:PORT=4001; node -r ../local-only.js server.js
```

`-r ../local-only.js` keeps the app on your computer only (127.0.0.1). Without it the app listens on your whole
network, and anyone there could attack it. Stop with Ctrl+C; starting it again resets it.

Then open the app's address and **start at its home page**.

## Wordlists

Where a step needs a wordlist, use these (the ones given on exam day):

- Usernames: https://gist.github.com/MrFo2sh/b94a599aeaacb1c6f51703a65b4d2fa7
- Passwords: https://gist.github.com/MrFo2sh/a91344fd5a612132b14be7980e81dcc5
- Directory lists: https://gist.github.com/MrFo2sh/1a7014ed32375d90dc2a59f0d360785b

A password hash you recover may need a bigger list, such as `rockyou.txt` (Kali: `/usr/share/wordlists/`).

Useful tools: your browser's developer tools, Burp Suite or ZAP, `curl`, `ffuf` or `gobuster`, `hydra`, `sqlmap`,
`hashcat` or `john`, and `file` / `strings` for anything you download.

## Check a flag

Flags look like `FLAG{...}`. Check one, and count it for the app you found it in:

```sh
node check-flag.js nimbus 'FLAG{...}'
node check-flag.js --progress            # your flags per app, e.g. "nimbus  7/15"
node check-flag.js --reset               # start your progress over
```

The checker holds only hashes of the flags, so reading it gives nothing away. Your progress is saved in
`.progress.json` on your computer only.

Run locally, the five apps share the same 15 practice flags (on exam day each student's flags were their own).
That is why the checker asks which app a flag is from.

## Safety

These apps are vulnerable on purpose. Run them only on your own computer or an isolated lab network, never on a
server reachable from the internet.
