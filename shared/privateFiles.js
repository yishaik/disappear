import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

const owned = (st) => !process.getuid || st.uid === process.getuid();
const noFollow = fs.constants.O_NOFOLLOW || 0;

function checkDirectory(dir, create) {
  if (create) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error('Refusing symlink or non-directory');
  if (process.getuid && (!owned(stat) || (stat.mode & 0o022)) && !(stat.uid === 0 && (stat.mode & 0o1000))) {
    throw new Error('Choose a private output directory');
  }
}

function checkFile(stat) {
  if (stat.isSymbolicLink()) throw new Error('Refusing symlink');
  if (!stat.isFile() || !owned(stat) || stat.nlink !== 1) throw new Error('Expected a regular, unshared file owned by you');
}

function inspect(file) {
  try { checkFile(fs.lstatSync(file)); return true; }
  catch (err) { if (err.code === 'ENOENT') return false; throw err; }
}

export function readPrivate(file) {
  const dest = path.resolve(file);
  if (!inspect(dest)) return null;
  checkDirectory(path.dirname(dest), false);
  const fd = fs.openSync(dest, fs.constants.O_RDONLY | noFollow);
  try {
    checkFile(fs.fstatSync(fd));
    return fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
}

export function writePrivate(file, payload) {
  const dest = path.resolve(file);
  const dir = path.dirname(dest);
  checkDirectory(dir, true);
  inspect(dest);
  const temp = path.join(dir, '.disappear-' + randomUUID());
  const fd = fs.openSync(temp, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | noFollow, 0o600);
  try {
    try {
      fs.writeFileSync(fd, JSON.stringify(payload, null, 2) + '\n');
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    fs.renameSync(temp, dest);
  } catch (err) {
    fs.rmSync(temp, { force: true });
    throw err;
  }
  return dest;
}

export function logDecision(file, record) {
  checkDirectory(path.dirname(file), true);
  inspect(file);
  const fd = fs.openSync(file, fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_WRONLY | noFollow, 0o600);
  try {
    checkFile(fs.fstatSync(fd));
    if (process.getuid) fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, JSON.stringify(record) + '\n');
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}
