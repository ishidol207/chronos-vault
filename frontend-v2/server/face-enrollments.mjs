import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { link, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

// Publish complete files without letting two processes overwrite the first registration.
async function writeOnce(directory, name, bytes) {
  const temporary = join(directory, randomUUID() + '.tmp');
  try {
    await writeFile(temporary, bytes, { mode: 0o600, flag: 'wx', flush: true });
    try {
      await link(temporary, join(directory, name));
      return true;
    } catch (error) {
      if (error.code === 'EEXIST') return false;
      throw error;
    }
  } finally {
    await rm(temporary, { force: true });
  }
}

const keyName = 'enrollment.key';
async function enrollmentKey(directory) {
  const path = join(directory, keyName);
  try {
    return await readFile(path);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  // Do not replace a missing key while other wallets still depend on it.
  if (!(await readdir(directory)).some(name => name.endsWith('.face'))) {
    await writeOnce(directory, keyName, randomBytes(32));
  }
  return readFile(path);
}

export async function saveEnrollment(directory, vaultId, embedding) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const key = await enrollmentKey(directory);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(vaultId));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(Array.from(embedding)), 'utf8'), cipher.final()]);
  return writeOnce(directory, vaultId + '.face', Buffer.concat([iv, cipher.getAuthTag(), ciphertext]));
}

export async function loadEnrollment(directory, vaultId) {
  let record;
  try {
    record = await readFile(join(directory, vaultId + '.face'));
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  const key = await readFile(join(directory, keyName));
  const decipher = createDecipheriv('aes-256-gcm', key, record.subarray(0, 12), { authTagLength: 16 });
  decipher.setAAD(Buffer.from(vaultId));
  decipher.setAuthTag(record.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(record.subarray(28)), decipher.final()]).toString('utf8'));
}
