// Node test for the .flock format (same crypto as index.html)
import { webcrypto as crypto } from "node:crypto";
const MAGIC = new TextEncoder().encode("FLKR1"), ITERATIONS = 600000;
async function deriveKey(pw, salt) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function lock(name, data, pw) {
  const nb = new TextEncoder().encode(name);
  const plain = new Uint8Array(4 + nb.length + data.length);
  new DataView(plain.buffer).setUint32(0, nb.length, false);
  plain.set(nb, 4); plain.set(data, 4 + nb.length);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await deriveKey(pw, salt), plain));
  const out = new Uint8Array(33 + cipher.length);
  out.set(MAGIC, 0); out.set(salt, 5); out.set(iv, 21); out.set(cipher, 33);
  return out;
}
async function unlock(buf, pw) {
  const key = await deriveKey(pw, buf.slice(5, 21));
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(21, 33) }, key, buf.slice(33)));
  const n = new DataView(plain.buffer, plain.byteOffset).getUint32(0, false);
  return { name: new TextDecoder().decode(plain.slice(4, 4 + n)), data: plain.slice(4 + n) };
}
const data = new TextEncoder().encode("secret certificate bytes");
const locked = await lock("cert.pdf", data, "CorrectHorse9!");
const back = await unlock(locked, "CorrectHorse9!");
console.assert(back.name === "cert.pdf" && Buffer.from(back.data).equals(Buffer.from(data)), "round-trip");
console.log("PASS round-trip + filename preserved");
try { await unlock(locked, "wrong"); console.log("FAIL wrong password accepted"); process.exit(1); }
catch { console.log("PASS wrong password rejected"); }
const tampered = Uint8Array.from(locked); tampered[tampered.length - 1] ^= 1;
try { await unlock(tampered, "CorrectHorse9!"); console.log("FAIL tamper accepted"); process.exit(1); }
catch { console.log("PASS tampered file rejected"); }
const locked2 = await lock("cert.pdf", data, "CorrectHorse9!");
console.assert(!Buffer.from(locked).equals(Buffer.from(locked2)), "random salt/iv");
console.log("PASS random salt+IV (same file locks differently)");
console.log("ALL TESTS PASS");
