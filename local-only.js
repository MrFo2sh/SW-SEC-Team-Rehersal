'use strict';
// Preload: the app listens on this computer only (127.0.0.1), never on your network. The apps themselves listen on
// every interface (they run in Docker on exam day). Use it when you run an app without Docker:
//   cd broken-5-ctfw-nimbus && PORT=4001 node -r ../local-only.js server.js
const net = require('net');

const listen = net.Server.prototype.listen;
net.Server.prototype.listen = function (...args) {
  // listen(port[, host][, backlog][, cb]) or listen({ port, host }): the host is always 127.0.0.1
  if (args[0] !== null && typeof args[0] === 'object') args[0] = { ...args[0], host: '127.0.0.1' };
  else if (typeof args[1] === 'string') args[1] = '127.0.0.1';
  else args.splice(1, 0, '127.0.0.1');
  return listen.apply(this, args);
};
