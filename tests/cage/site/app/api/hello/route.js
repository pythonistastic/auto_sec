// TEST ONLY: a normal page of the test site that is made anew on every request.
export const dynamic = 'force-dynamic';

export async function GET() {
  return Response.json({ ok: true, pid: process.pid });
}
