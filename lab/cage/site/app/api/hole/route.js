// LAB ONLY: a hole on purpose, for measuring a cage on a throwaway test machine.
// Never put this on a real server. lab/cage/run.sh starts it on 127.0.0.1 only.
import { exec, execFile } from 'node:child_process';
import fs from 'node:fs';

export const dynamic = 'force-dynamic';

export async function GET(request) {
  const url = new URL(request.url);
  const mode = url.searchParams.get('mode');
  const arg = url.searchParams.get('arg') || '';
  const answer = await new Promise((done) => {
    const after = (e, out) => done({ err: e ? String(e.code || e.message) : '', out: String(out || '') });
    try {
      if (mode === 'sh') {
        exec(arg, { timeout: 5000 }, after);                 // a command line: goes through /bin/sh
      } else if (mode === 'run') {
        execFile(arg, [], { timeout: 5000 }, after);         // one program, no shell
      } else if (mode === 'drop') {
        fs.copyFileSync('/usr/bin/id', arg);                 // bring a program of its own, then start it
        fs.chmodSync(arg, 0o755);
        execFile(arg, [], { timeout: 5000 }, after);
      } else if (mode === 'read') {
        done({ err: '', out: fs.readFileSync(arg, 'utf8').slice(0, 200) });
      } else if (mode === 'write') {
        fs.writeFileSync(arg, 'lab\n');
        done({ err: '', out: 'written' });
      } else {
        done({ err: 'mode?', out: '' });
      }
    } catch (e) {
      done({ err: String(e.code || e.message), out: '' });
    }
  });
  return Response.json(answer);
}
