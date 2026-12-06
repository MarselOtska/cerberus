// The only way the site reads repository files. A path must sit directly in
// one of the directories the site renders, be a regular file and not a
// symlink, and resolve to that same directory under the real repository
// root, so a symlink committed into docs/ cannot serve a file from elsewhere.
import { lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import path from 'node:path';

export const allowedDirs = [
  'docs',
  'docs/adr',
  'internal/rules/doc',
  'bench/results',
  'site/content',
  'site/schema',
  'site/public/schema',
] as const;

export class RefusedPathError extends Error {
  constructor(rel: string) {
    super(`refused: ${rel} is not a regular file in a directory the site reads`);
    this.name = 'RefusedPathError';
  }
}

// realDir is the directory's real path, refused unless it is the same
// directory under the root's real path, which a symlinked directory is not.
function realDir(root: string, dir: string): string {
  const realRoot = realpathSync(/*turbopackIgnore: true*/ root);
  const want = path.join(/*turbopackIgnore: true*/ realRoot, dir);
  let got: string;
  try {
    got = realpathSync(/*turbopackIgnore: true*/ path.join(/*turbopackIgnore: true*/ root, dir));
  } catch {
    throw new RefusedPathError(dir);
  }
  if (got !== want) throw new RefusedPathError(dir);
  return got;
}

export function readRepoFile(root: string, rel: string): string {
  const norm = path.posix.normalize(rel);
  const dir = path.posix.dirname(norm);
  if (norm !== rel || !(allowedDirs as readonly string[]).includes(dir)) throw new RefusedPathError(rel);
  const realDirPath = realDir(root, dir);
  const full = path.join(/*turbopackIgnore: true*/ realDirPath, path.posix.basename(norm));
  let isFile = false;
  try {
    isFile = lstatSync(/*turbopackIgnore: true*/ full).isFile();
  } catch {
    throw new RefusedPathError(rel);
  }
  if (!isFile || path.dirname(realpathSync(/*turbopackIgnore: true*/ full)) !== realDirPath) {
    throw new RefusedPathError(rel);
  }
  return readFileSync(/*turbopackIgnore: true*/ full, 'utf8');
}

// listRepoDir is the names of the regular files in an allowed directory,
// sorted; symlinks and subdirectories are left out.
export function listRepoDir(root: string, dir: string): string[] {
  if (!(allowedDirs as readonly string[]).includes(dir)) throw new RefusedPathError(dir);
  return readdirSync(/*turbopackIgnore: true*/ realDir(root, dir), { withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => e.name)
    .sort();
}
