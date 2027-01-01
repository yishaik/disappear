// A local handle grants only the fixed operations in one running broker. The
// Google token stays in that process. No URL, credential or shell command is
// accepted from the agent. TCP is bound to IPv4 loopback on a random port.
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readPrivate, writePrivate } from '../shared/privateFiles.js';

const HOST = '127.0.0.1';
const idPattern = /^[a-f0-9]{24}$/;
const keyPattern = /^[a-f0-9]{64}$/;
const folder = () => path.join(os.homedir(), '.disappear-local');
const fileOf = id => {
  if (typeof id !== 'string' || !idPattern.test(id)) throw new Error('Invalid session ID');
  return path.join(folder(), 'access-' + id + '.json');
};
function readMessage(socket, limit, timeout) {
  return new Promise((resolve, reject) => {
    let received = '';
    const fail = () => { socket.destroy(); reject(new Error('Session connection failed')); };
    const timer = setTimeout(fail, timeout);
    socket.setEncoding('utf8');
    socket.on('error', fail);
    socket.once('close', () => { clearTimeout(timer); reject(new Error('Session closed')); });
    socket.on('data', data => {
      received += data;
      if (received.length > limit) fail();
    });
    socket.once('end', () => {
      clearTimeout(timer);
      try { resolve(JSON.parse(received)); } catch { fail(); }
    });
  });
}

function validate(message, key) {
  if (!message || typeof message.key !== 'string' || !keyPattern.test(message.key) ||
      !timingSafeEqual(Buffer.from(message.key), Buffer.from(key))) return false;
  const keys = message.op === 'run' ? ['op', 'key', 'only', 'live'] : ['op', 'key'];
  return Object.keys(message).every(k => keys.includes(k)) && ['run', 'status', 'stop'].includes(message.op);
}

export async function serveSession(session, log) {
  const id = randomBytes(12).toString('hex');
  const key = randomBytes(32).toString('hex');
  const file = fileOf(id);
  let timer, stopped = false, finish;
  const ended = new Promise(resolve => { finish = resolve; });
  const pending = new Set();
  const server = net.createServer({ allowHalfOpen: true }, async socket => {
    pending.add(socket);
    socket.once('close', () => pending.delete(socket));
    const send = value => socket.end(JSON.stringify(value));
    let message;
    try { message = await readMessage(socket, 1024, 2500); } catch { return socket.destroy(); }
    if (!validate(message, key)) return send({ error: 'access_denied' });
    if (message.op === 'stop') {
      send({ active: false, stopped: true });
      return stop(socket);
    }
    if (message.op === 'status') return send(session.status());
    if (message.live !== true) return send({ error: 'consent_required' });
    const result = await session.run(message.only);
    if (!socket.destroyed) send(result);
    if (!session.status().active && !session.status().busy) stop(socket);
  });
  function stop(reply) {
    if (stopped) return;
    stopped = true;
    session.close();
    clearTimeout(timer);
    server.close();
    for (const socket of pending) if (socket !== reply) socket.destroy();
    let ok = true;
    try { fs.unlinkSync(file); } catch { ok = false; }
    try { log({ event: 'closed' }); } catch { ok = false; }
    finish(ok);
  }
  server.maxConnections = 12;
  server.listen(0, HOST);
  await once(server, 'listening');
  try {
    const port = server.address().port;
    log({ event: 'opened', allowed: session.status().allowed });
    writePrivate(file, { port, key, expiresAt: session.expiresAt });
    timer = setTimeout(stop, Math.max(0, session.expiresAt - Date.now()));
    server.on('error', () => stop());
  } catch {
    session.close();
    server.close();
    throw new Error('Could not create the local session. Check the private directory and audit log.');
  }
  return { id, ended, stop: () => stop() };
}

export async function sessionRequest(id, op, { only, live = false } = {}) {
  if (!['run', 'status', 'stop'].includes(op)) throw new Error('Unknown session operation');
  if (op === 'run' && !live) return { error: 'consent_required' };
  const file = fileOf(id);
  let connection;
  try {
    const data = readPrivate(file);
    if (data && (!process.getuid || !(fs.lstatSync(file).mode & 0o077))) connection = JSON.parse(data);
  } catch { /* Return a uniform response for invalid or missing sessions. */ }
  if (!connection || !Number.isInteger(connection.port) || connection.port < 1 || connection.port > 65535 ||
      typeof connection.key !== 'string' || !keyPattern.test(connection.key) ||
      !Number.isSafeInteger(connection.expiresAt) || connection.expiresAt <= Date.now()) return { error: 'session_unavailable' };
  const socket = net.createConnection({ host: HOST, port: connection.port });
  try {
    const response = readMessage(socket, 8192, op === 'run' ? 180000 : 4000);
    socket.end(JSON.stringify({ op, key: connection.key, ...(op === 'run' && { only, live }) }));
    return await response;
  } catch { return { error: 'session_unavailable' }; }
  finally { socket.destroy(); }
}
