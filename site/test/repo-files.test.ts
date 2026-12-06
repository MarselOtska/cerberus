// The site reads only regular files under the directories it renders; a
// symlink, or a path that resolves elsewhere, is refused (review finding 1).
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { listRepoDir, readRepoFile } from '../lib/repo-files';

let root = '';
let outside = '';

beforeAll(() => {
  root = mkdtempSync(path.join(tmpdir(), 'cerberus-site-'));
  outside = mkdtempSync(path.join(tmpdir(), 'cerberus-outside-'));
  writeFileSync(path.join(outside, 'secret.md'), '# not a doc\n');
  mkdirSync(path.join(root, 'docs/adr'), { recursive: true });
  writeFileSync(path.join(root, 'docs/adr/0001-go.md'), '# 1. Go\n');
  symlinkSync(path.join(outside, 'secret.md'), path.join(root, 'docs/adr/0002-link.md'));
  mkdirSync(path.join(root, 'internal/rules'), { recursive: true });
  symlinkSync(outside, path.join(root, 'internal/rules/doc'));
});

describe('readRepoFile', () => {
  it('reads a regular file in an allowed directory', () => {
    expect(readRepoFile(root, 'docs/adr/0001-go.md')).toBe('# 1. Go\n');
  });

  it('refuses a symlinked file', () => {
    expect(() => readRepoFile(root, 'docs/adr/0002-link.md')).toThrow(/refused/);
  });

  it('refuses a file under a symlinked directory', () => {
    expect(() => readRepoFile(root, 'internal/rules/doc/secret.md')).toThrow(/refused/);
  });

  it('refuses a path outside the allowed directories', () => {
    expect(() => readRepoFile(root, 'go.mod')).toThrow(/refused/);
    expect(() => readRepoFile(root, 'docs/adr/../../../etc/hosts')).toThrow(/refused/);
  });
});

describe('listRepoDir', () => {
  it('lists regular files only', () => {
    expect(listRepoDir(root, 'docs/adr')).toEqual(['0001-go.md']);
  });

  it('lists nothing in a symlinked directory', () => {
    expect(() => listRepoDir(root, 'internal/rules/doc')).toThrow(/refused/);
  });
});
