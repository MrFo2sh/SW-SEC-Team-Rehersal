# SW-SEC Team Rehearsal

Five deliberately vulnerable web apps from a software security course: the team CTF rehearsal of December 2026.
Each team attacked one app together; each app has 15 connected flags.

| Folder | App |
| --- | --- |
| `broken-5-ctfw-nimbus` | Nimbus |
| `broken-5-ctfw-flux` | Flux |
| `broken-5-ctfw-orbit` | Orbit |
| `broken-5-ctfw-vertex` | Vertex |
| `broken-5-ctfw-quill` | Quill |

## Run one

```sh
cd broken-5-ctfw-nimbus
docker build -t nimbus .
docker run --rm -p 4000:4000 nimbus
```

Then open http://localhost:4000. Without Docker: `npm install` then `node server.js` (Node 18 or later).

Flags are signed per player with a key given at run time (`CTFW_FLAG_KEY`, 32 to 128 hex characters); none is
stored here.

**These apps are vulnerable on purpose.** Run them only on your own machine or an isolated lab network, never on a
server reachable from the internet.
