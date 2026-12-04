// LAB ONLY: a hole on purpose, for measuring a cage on a throwaway test machine.
// Never put this on a real server. lab/cage/run.sh and run2.sh start it on 127.0.0.1 only.
import { exec, execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';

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
      } else if (mode === 'connect') {
        // arg = address:port. A connection is opened and closed again: nothing is sent.
        const at = arg.lastIndexOf(':');
        const s = net.connect({ host: arg.slice(0, at), port: Number(arg.slice(at + 1)), timeout: 4000 });
        s.on('connect', () => { s.destroy(); done({ err: '', out: 'connected' }); });
        s.on('timeout', () => { s.destroy(); done({ err: 'timeout', out: '' }); });
        s.on('error', (e) => done({ err: String(e.code || e.message), out: '' }));
      } else if (mode === 'listen') {
        // arg = a port. It is opened on 127.0.0.1 and closed again at once.
        const srv = net.createServer();
        srv.on('error', (e) => done({ err: String(e.code || e.message), out: '' }));
        srv.listen(Number(arg), '127.0.0.1', () => srv.close(() => done({ err: '', out: 'listening' })));
      } else {
        done({ err: 'mode?', out: '' });
      }
    } catch (e) {
      done({ err: String(e.code || e.message), out: '' });
    }
  });
  return Response.json(answer);
}
