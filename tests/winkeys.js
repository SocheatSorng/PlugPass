// PlugPass\windows.keys as docs/spec-several-pcs.md describes it, written independently of the helper
// app and the sign-in tile: both must agree with this file.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const ENTRY = 80;
export const listPath = (drive) => join(drive, "PlugPass", "windows.keys");
export const oldPath = (drive) => join(drive, "PlugPass", "windows.key");

export function parseList(bytes) {
  if (bytes.subarray(0, 8).toString("latin1") !== "PPWINKYS") throw new Error("magic");
  if (bytes[8] !== 1) throw new Error("version");
  if (bytes.length !== 16 + ENTRY * bytes[9]) throw new Error("length");
  return Array.from({ length: bytes[9] }, (_, i) => {
    const raw = bytes.subarray(16 + ENTRY * i, 16 + ENTRY * (i + 1));
    return {
      raw,
      id: raw.subarray(0, 16),
      k: raw.subarray(16, 48),
      name: raw.subarray(50, 50 + 2 * raw.readUInt16LE(48)).toString("utf16le"),
    };
  });
}

export function buildList(entries) {
  const head = Buffer.alloc(16);
  head.write("PPWINKYS", "latin1");
  head[8] = 1;
  head[9] = entries.length;
  return Buffer.concat([
    head,
    ...entries.map(({ id, k, name }) => {
      const e = Buffer.alloc(ENTRY);
      Buffer.from(id).copy(e, 0);
      Buffer.from(k).copy(e, 16);
      e.writeUInt16LE(name.length, 48);
      e.write(name, 50, "utf16le");
      return e;
    }),
  ]);
}

export const readList = (drive) => parseList(readFileSync(listPath(drive)));

// Makes `drive` a folder holding exactly these bytes as its list.
export function writeList(drive, bytes) {
  mkdirSync(join(drive, "PlugPass"), { recursive: true });
  writeFileSync(listPath(drive), bytes);
}

// The one-PC file PlugPass 1.1.1 and older write.
export function buildOld({ id, k }) {
  const head = Buffer.alloc(16);
  head.write("PPWINKEY", "latin1");
  head[8] = 1;
  return Buffer.concat([head, id, k]);
}
